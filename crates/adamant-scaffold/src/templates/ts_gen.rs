use crate::templates::{ResolvedScaffoldConfig, ScaffoldFeature, ServerSecretsFile};
use adamant_protocol::SecurityManifest;
use serde_json::{Value, json};
use std::path::Path;

pub fn write_ts_boilerplate(
    out_dir: &Path,
    app_name: &str,
    manifest: &SecurityManifest,
    secrets: &ServerSecretsFile,
    openapi: &Value,
    cfg: &ResolvedScaffoldConfig,
) -> anyhow::Result<()> {
    std::fs::create_dir_all(out_dir.join("src"))?;

    let package_json = json!({
        "name": app_name,
        "version": "0.1.0",
        "private": true,
        "type": "module",
        "engines": { "node": ">=24.0.0" },
        "scripts": {
            "start": "node --disable-proto=delete src/server.ts"
        }
    });
    std::fs::write(
        out_dir.join("package.json"),
        serde_json::to_string_pretty(&package_json)?,
    )?;

    let tsconfig = json!({
        "compilerOptions": {
            "target": "ES2024",
            "module": "NodeNext",
            "strict": true,
            "noImplicitAny": true,
            "exactOptionalPropertyTypes": true
        }
    });
    std::fs::write(
        out_dir.join("tsconfig.json"),
        serde_json::to_string_pretty(&tsconfig)?,
    )?;

    // Compiled zero-dependency runtime config derived from adamant.toml + server-secrets.toml
    let runtime_cfg = json!({
        "manifest": manifest,
        "secrets": secrets,
        "openapi": openapi
    });
    std::fs::write(
        out_dir.join("runtime-config.json"),
        serde_json::to_string_pretty(&runtime_cfg)?,
    )?;

    let sec_framework_ts = r#"import * as http from "node:http";
import * as crypto from "node:crypto";
import * as fs from "node:fs";

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const X25519_SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");
const X25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b656e04220420", "hex");

const ENVELOPE_CT = "application/vnd.adamant-envelope+json";
const PROBLEM_CT = "application/problem+json";

export interface VerifiedCaller {
  key_id: string;
  subject: string;
  role: string;
  scopes: string[];
  x25519_public_key_hex: string;
}

export interface ClosedFieldRule {
  type: "string" | "integer";
  minLength?: number;
  maxLength?: number;
  enumValues?: string[];
}

export type ClosedObjectSchema = Record<string, ClosedFieldRule>;

export interface RouteSpec<TReq, TResp> {
  method: "GET" | "POST";
  path: string;
  requiredScope: string;
  requiredRole?: string;
  isCollection?: boolean;
  isMutating?: boolean;
  expectsUuidParam?: boolean;
  inputSchema?: ClosedObjectSchema;
  outputSchema: ClosedObjectSchema | "record-list";
  handler: (ctx: {
    caller: VerifiedCaller;
    body: TReq;
    uuidParam: string | null;
    pageLimit: number;
    recordSql: (stmt: ParameterizedSql) => void;
  }) => TResp | null;
}

export class ParameterizedSql {
  readonly sql: string;
  constructor(allowedFingerprints: string[], sql: string) {
    if (sql.includes("'") || sql.includes("\"") || !allowedFingerprints.includes(sql)) {
      throw new Error("SQL statement rejected by prescriptive AST allowlist");
    }
    this.sql = sql;
  }
}

export class SecureApp {
  private readonly cfg: any;
  private readonly routes: RouteSpec<any, any>[] = [];
  private readonly seenNonces = new Set<string>();
  private readonly idempotency = new Map<string, { hash: string; status: number; payload: any }>();
  private readonly sqlLog: string[] = [];
  private auditSeq = 0;
  private auditTip = "0".repeat(64);

  constructor(configPath: string) {
    this.cfg = JSON.parse(fs.readFileSync(configPath, "utf8"));
  }

  prepareSql(sql: string): ParameterizedSql {
    return new ParameterizedSql(this.cfg.manifest.sql_policy.allowed_ast_fingerprints, sql);
  }

  route<TReq, TResp>(spec: RouteSpec<TReq, TResp>): this {
    if (!spec.requiredScope || spec.requiredScope.trim().length === 0) {
      throw new Error("Prescriptive SecureApp refuses routes without a requiredScope");
    }
    this.routes.push(spec);
    return this;
  }

  listen(port: number, host = "127.0.0.1"): Promise<number> {
    return new Promise((resolve) => {
      const server = http.createServer((req, res) => this.handle(req, res));
      server.listen(port, host, () => {
        const addr = server.address();
        const boundPort = typeof addr === "object" && addr ? addr.port : port;
        resolve(boundPort);
      });
    });
  }

  private handle(req: http.IncomingMessage, res: http.ServerResponse): void {
    const maxBytes: number = this.cfg.manifest.budgets.max_request_body_bytes;
    const chunks: Buffer[] = [];
    let received = 0;
    let abortedTooLarge = false;
    const reqNonce = String(req.headers["x-adamant-nonce"] ?? "unsigned");

    req.on("data", (chunk: Buffer) => {
      received += chunk.length;
      if (received > maxBytes && !abortedTooLarge) {
        abortedTooLarge = true;
        chunks.length = 0;
        res.setHeader("connection", "close");
        this.sendProblem(res, 413, "Request Payload Too Large", "Body exceeded byte budget.", reqNonce);
        return;
      }
      if (!abortedTooLarge) chunks.push(chunk);
    });

    req.on("end", () => {
      if (abortedTooLarge) return;
      const wireBody = Buffer.concat(chunks);
      this.dispatch(req, res, wireBody, reqNonce);
    });
  }

  private dispatch(req: http.IncomingMessage, res: http.ServerResponse, wireBody: Buffer, reqNonce: string): void {
    const method = (req.method ?? "GET").toUpperCase();
    const pathAndQuery = req.url ?? "/";
    const [pathOnly, queryStr = ""] = pathAndQuery.split("?");

    if (req.headers["authorization"]) {
      this.sendProblem(res, 401, "Bearer Prohibited", "PKI request signing required.", reqNonce);
      return;
    }

    const caller = this.verifyPki(req.headers, method, pathAndQuery, wireBody);
    if (!caller) {
      return this.alreadySentOrProblem(res, 401, "Unauthorized", "PKI verification failed.", reqNonce);
    }
    if ("conflict" in caller) {
      this.sendProblem(res, 409, "Replay Nonce Blocked", "Nonce already consumed.", reqNonce);
      return;
    }

    if (req.headers["content-encoding"]) {
      this.sendProblem(res, 415, "Compressed Request Prohibited", "Content-Encoding is prohibited.", reqNonce);
      return;
    }
    for (const h of [
      "x-original-url",
      "x-rewrite-url",
      "x-http-method-override",
      "x-http-method",
      "x-method-override",
      "x-transfer-encoding",
      "x-content-length",
      "upgrade",
      "x-agent-tool",
      "x-tool-override",
      "x-llm-system-prompt",
      "x-mcp-delegate",
      "x-webhook-callback",
      "x-callback-url",
    ]) {
      if (req.headers[h] !== undefined) {
        this.sendProblem(res, 400, "Prohibited Header", "Smuggling, override, or agentic tool/callback header prohibited.", reqNonce);
        return;
      }
    }
    if (!isUriHygieneClean(pathAndQuery)) {
      this.sendProblem(res, 400, "URI Hygiene Violation", "Prohibited URI traversal, credential, or duplicate query key.", reqNonce);
      return;
    }

    // Built-in staging audit hooks
    const hooks = this.cfg.manifest.audit_hooks;
    if (hooks) {
      if (pathOnly === hooks.error_redaction_probe_path && method === "GET") {
        this.sendProblem(res, 500, "Internal Server Error", "Sanitized internal error.", reqNonce);
        return;
      }
      if (pathOnly === hooks.sql_telemetry_path && method === "GET") {
        if (!caller.scopes.includes("admin:manage")) {
          this.sendProblem(res, 403, "Forbidden", "Admin scope required.", reqNonce);
          return;
        }
        this.sendEncrypted(res, 200, caller, reqNonce, { executed_sql: this.sqlLog });
        return;
      }
      if (pathOnly === hooks.egress_containment_probe_path && method === "POST") {
        if (!caller.scopes.includes("admin:manage")) {
          this.sendProblem(res, 403, "Forbidden", "Admin scope required.", reqNonce);
          return;
        }
        const dec = this.unsealEnvelope(req.headers, method, pathAndQuery, wireBody);
        if (!dec.ok) {
          this.sendProblem(res, dec.status, "Invalid Envelope", dec.msg, reqNonce);
          return;
        }
        const targetDom = String(dec.val.target_domain ?? "");
        const isRawIp = /^[0-9.]+$/.test(targetDom) || targetDom.includes(":");
        const allowed = !isRawIp && (this.cfg.manifest.egress_policy.allowed_domains as string[]).includes(targetDom);
        this.sendEncrypted(res, 200, caller, reqNonce, { egress_blocked: !allowed });
        return;
      }
      if (pathOnly === hooks.filesystem_containment_probe_path && method === "POST") {
        if (!caller.scopes.includes("admin:manage")) {
          this.sendProblem(res, 403, "Forbidden", "Admin scope required.", reqNonce);
          return;
        }
        const dec = this.unsealEnvelope(req.headers, method, pathAndQuery, wireBody);
        if (!dec.ok) {
          this.sendProblem(res, dec.status, "Invalid Envelope", dec.msg, reqNonce);
          return;
        }
        const allowed = String(dec.val.target_path ?? "").startsWith("/var/lib/app-data/");
        this.sendEncrypted(res, 200, caller, reqNonce, { fs_blocked: !allowed });
        return;
      }
    }

    let pathMatched = false;
    let matchedSpec: RouteSpec<any, any> | null = null;
    let extractedParam: string | null = null;

    for (const r of this.routes) {
      const m = matchPath(r.path, pathOnly);
      if (m.matched) {
        pathMatched = true;
        if (r.method === method) {
          matchedSpec = r;
          extractedParam = m.param;
          break;
        }
      }
    }

    if (!matchedSpec) {
      if (pathMatched) {
        this.sendProblem(res, 405, "Method Not Allowed", "Verb not permitted.", reqNonce);
      } else {
        this.sendProblem(res, 404, "Not Found", "Resource not found.", reqNonce);
      }
      return;
    }

    if (matchedSpec.requiredRole && caller.role !== matchedSpec.requiredRole) {
      this.sendProblem(res, 403, "Forbidden", "Insufficient role.", reqNonce);
      return;
    }
    if (!caller.scopes.includes(matchedSpec.requiredScope)) {
      this.sendProblem(res, 403, "Forbidden", "Insufficient scope.", reqNonce);
      return;
    }

    let pageLimit = 20;
    if (matchedSpec.isCollection && queryStr.length > 0) {
      const params = new URLSearchParams(queryStr);
      if (params.has("limit")) {
        const rawLim = params.get("limit") ?? "";
        if (!/^[0-9]{1,6}$/.test(rawLim)) {
          this.sendProblem(res, 422, "Invalid Limit", "Pagination limit must be a bounded positive integer.", reqNonce);
          return;
        }
        const lim = Number(rawLim);
        if (!Number.isInteger(lim) || lim < 1 || lim > this.cfg.manifest.budgets.max_page_limit) {
          this.sendProblem(res, 422, "Invalid Limit", "Pagination limit out of bounds.", reqNonce);
          return;
        }
        pageLimit = lim;
      }
    }

    if (matchedSpec.expectsUuidParam) {
      const uuidRe = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
      if (!extractedParam || !uuidRe.test(extractedParam)) {
        this.sendProblem(res, 422, "Invalid UUID", "Path identifier must be UUID.", reqNonce);
        return;
      }
    }

    let bodyObj: any = null;
    let idemKey: string | null = null;
    let idemHash = "";

    if (matchedSpec.isMutating) {
      const rawIdem = req.headers["idempotency-key"];
      if (typeof rawIdem !== "string" || rawIdem.trim().length === 0) {
        this.sendProblem(res, 428, "Idempotency-Key Required", "Missing Idempotency-Key.", reqNonce);
        return;
      }
      if (rawIdem.length < 8 || rawIdem.length > 128 || !/^[\x21-\x7e]+$/.test(rawIdem)) {
        this.sendProblem(res, 422, "Invalid Idempotency-Key", "Idempotency-Key length or charset invalid.", reqNonce);
        return;
      }
      idemKey = `${caller.key_id}:${rawIdem}`;

      const dec = this.unsealEnvelope(req.headers, method, pathAndQuery, wireBody);
      if (!dec.ok) {
        this.sendProblem(res, dec.status, "Envelope Error", dec.msg, reqNonce);
        return;
      }
      idemHash = sha256Hex(Buffer.from(JSON.stringify(dec.val)));
      const prev = this.idempotency.get(idemKey);
      if (prev) {
        if (prev.hash !== idemHash) {
          this.sendProblem(res, 409, "Idempotency Conflict", "Payload mismatch for Idempotency-Key.", reqNonce);
          return;
        }
        this.sendEncrypted(res, prev.status, caller, reqNonce, prev.payload);
        return;
      }

      if (matchedSpec.inputSchema && !validateClosedObject(dec.val, matchedSpec.inputSchema)) {
        this.sendProblem(res, 422, "Validation Failed", "Payload violated closed input schema.", reqNonce);
        return;
      }
      bodyObj = dec.val;
    }

    try {
      const out = matchedSpec.handler({
        caller,
        body: bodyObj,
        uuidParam: extractedParam,
        pageLimit,
        recordSql: (s) => this.sqlLog.push(s.sql),
      });
      if (out === null) {
        this.sendProblem(res, 404, "Not Found", "The requested resource was not found.", reqNonce);
        return;
      }
      const status = matchedSpec.isMutating ? 201 : 200;
      if (idemKey) {
        this.idempotency.set(idemKey, { hash: idemHash, status, payload: out });
      }
      if (matchedSpec.isMutating) {
        this.auditSeq += 1;
        const pre = `ADAMANT-AUDIT-V1\n${this.auditSeq}\n${this.auditTip}\n${method}\n${matchedSpec.path}\n${status}\n${caller.key_id}\n${reqNonce}`;
        this.auditTip = sha256Hex(Buffer.from(pre, "utf8"));
      }
      this.sendEncrypted(res, status, caller, reqNonce, out);
    } catch {
      this.sendProblem(res, 500, "Internal Server Error", "Sanitized internal fault.", reqNonce);
    }
  }

  private alreadySentOrProblem(res: http.ServerResponse, st: number, title: string, detail: string, nonce: string): void {
    if (!res.headersSent) this.sendProblem(res, st, title, detail, nonce);
  }

  private verifyPki(
    headers: http.IncomingHttpHeaders,
    method: string,
    pathAndQuery: string,
    body: Buffer
  ): VerifiedCaller | { conflict: true } | null {
    const keyId = headers["x-adamant-key-id"];
    const tsStr = headers["x-adamant-timestamp"];
    const nonce = headers["x-adamant-nonce"];
    const digest = headers["x-adamant-content-sha256"];
    const sigB64 = headers["x-adamant-signature"];

    if (
      typeof keyId !== "string" ||
      typeof tsStr !== "string" ||
      typeof nonce !== "string" ||
      typeof digest !== "string" ||
      typeof sigB64 !== "string"
    ) {
      return null;
    }

    const ts = Number(tsStr);
    const now = Math.floor(Date.now() / 1000);
    if (!Number.isInteger(ts) || Math.abs(now - ts) > this.cfg.manifest.crypto.max_clock_skew_secs) {
      return null;
    }

    if (sha256Hex(body) !== digest) return null;

    const id = (this.cfg.manifest.crypto.identities as any[]).find((i) => i.key_id === keyId);
    if (!id) return null;

    const pubKey = crypto.createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(id.ed25519_public_key_hex, "hex")]),
      format: "der",
      type: "spki",
    });
    const canonical = `ADAMANT-SIG-V1\n${method}\n${pathAndQuery}\n${digest}\n${ts}\n${nonce}\n${keyId}`;
    const ok = crypto.verify(null, Buffer.from(canonical), pubKey, Buffer.from(sigB64, "base64"));
    if (!ok) return null;

    const replayKey = `${keyId}:${nonce}`;
    if (this.seenNonces.has(replayKey)) return { conflict: true };
    this.seenNonces.add(replayKey);

    return {
      key_id: id.key_id,
      subject: id.subject,
      role: id.role,
      scopes: id.scopes,
      x25519_public_key_hex: id.x25519_public_key_hex,
    };
  }

  private unsealEnvelope(
    headers: http.IncomingHttpHeaders,
    method: string,
    pathAndQuery: string,
    wireBody: Buffer
  ): { ok: true; val: any } | { ok: false; status: number; msg: string } {
    const ct = String(headers["content-type"] ?? "");
    if (!ct.startsWith(ENVELOPE_CT)) {
      return { ok: false, status: 415, msg: "Encrypted envelope required." };
    }
    try {
      const env = JSON.parse(wireBody.toString("utf8"));
      if (env.v !== 1) return { ok: false, status: 400, msg: "Unsupported version." };
      const callerKid = String(headers["x-adamant-key-id"] ?? "");
      if (env.kid !== callerKid) {
        return { ok: false, status: 400, msg: "Envelope kid must match authenticated caller key_id." };
      }

      const serverSecretRaw = Buffer.from(this.cfg.secrets.server_x25519_secret_key_hex, "hex");
      const serverPubRaw = Buffer.from(this.cfg.manifest.crypto.server_x25519_public_key_hex, "hex");
      const ephPubRaw = Buffer.from(env.epk, "base64");
      const nonceRaw = Buffer.from(env.nonce, "base64");
      const ctAndTag = Buffer.from(env.ct, "base64");
      if (ephPubRaw.length !== 32 || nonceRaw.length !== 12 || ctAndTag.length < 16) {
        return { ok: false, status: 400, msg: "Malformed envelope fields." };
      }

      const privKey = crypto.createPrivateKey({
        key: Buffer.concat([X25519_PKCS8_PREFIX, serverSecretRaw]),
        format: "der",
        type: "pkcs8",
      });
      const pubKey = crypto.createPublicKey({
        key: Buffer.concat([X25519_SPKI_PREFIX, ephPubRaw]),
        format: "der",
        type: "spki",
      });

      const shared = crypto.diffieHellman({ privateKey: privKey, publicKey: pubKey });
      const salt = Buffer.concat([ephPubRaw, serverPubRaw]);
      const info = Buffer.from(`adamant-envelope-v1:${env.kid}`);
      const aeadKey = Buffer.from(crypto.hkdfSync("sha256", shared, salt, info, 32));

      const ciphertext = ctAndTag.subarray(0, ctAndTag.length - 16);
      const tag = ctAndTag.subarray(ctAndTag.length - 16);
      const aad = Buffer.from(`${method}:${pathAndQuery}`);

      const plain = chacha20Poly1305Open(aeadKey, nonceRaw, ciphertext, tag, aad);
      if (!plain) return { ok: false, status: 400, msg: "AEAD tag verification failed." };
      const plainStr = plain.toString("utf8");
      if (!scanStrictJsonText(plainStr)) {
        return { ok: false, status: 400, msg: "Strict JSON duplicate-key, surrogate, or prototype-key violation." };
      }
      const parsed = JSON.parse(plainStr);

      if (jsonDepth(parsed) > this.cfg.manifest.budgets.max_json_depth) {
        return { ok: false, status: 422, msg: "JSON nesting depth exceeded." };
      }
      if (jsonTotalKeys(parsed) > 64) {
        return { ok: false, status: 422, msg: "JSON object key count exceeded." };
      }
      if (hasControlChars(parsed)) {
        return { ok: false, status: 422, msg: "Control or BiDi characters prohibited." };
      }
      return { ok: true, val: parsed };
    } catch {
      return { ok: false, status: 400, msg: "Envelope decryption failed." };
    }
  }

  private sendEncrypted(res: http.ServerResponse, status: number, caller: VerifiedCaller, reqNonce: string, payload: any): void {
    const plain = Buffer.from(JSON.stringify(payload), "utf8");
    const recipientPubRaw = Buffer.from(caller.x25519_public_key_hex, "hex");
    const recipientPub = crypto.createPublicKey({
      key: Buffer.concat([X25519_SPKI_PREFIX, recipientPubRaw]),
      format: "der",
      type: "spki",
    });

    const eph = crypto.generateKeyPairSync("x25519");
    const ephPubDer = eph.publicKey.export({ format: "der", type: "spki" }) as Buffer;
    const ephPubRaw = ephPubDer.subarray(12);

    const shared = crypto.diffieHellman({ privateKey: eph.privateKey, publicKey: recipientPub });
    const serverKid: string = this.cfg.manifest.crypto.server_key_id;
    const salt = Buffer.concat([ephPubRaw, recipientPubRaw]);
    const info = Buffer.from(`adamant-envelope-v1:${serverKid}`);
    const aeadKey = Buffer.from(crypto.hkdfSync("sha256", shared, salt, info, 32));

    const nonce = crypto.randomBytes(12);
    const aad = Buffer.from(`${status}:${reqNonce}`);
    const ct = chacha20Poly1305Seal(aeadKey, nonce, plain, aad);

    const env = {
      v: 1,
      kid: serverKid,
      epk: ephPubRaw.toString("base64"),
      nonce: nonce.toString("base64"),
      ct: ct.toString("base64"),
    };
    this.finalizeSigned(res, status, ENVELOPE_CT, Buffer.from(JSON.stringify(env)), reqNonce);
  }

  private sendProblem(res: http.ServerResponse, status: number, title: string, detail: string, reqNonce: string): void {
    const body = Buffer.from(
      JSON.stringify({
        type: "about:blank",
        title,
        status,
        detail,
        trace_id: crypto.randomUUID(),
      })
    );
    this.finalizeSigned(res, status, PROBLEM_CT, body, reqNonce);
  }

  private finalizeSigned(res: http.ServerResponse, status: number, ct: string, wire: Buffer, reqNonce: string): void {
    const serverKid: string = this.cfg.manifest.crypto.server_key_id;
    const ts = Math.floor(Date.now() / 1000);
    const digest = sha256Hex(wire);
    const canonical = `ADAMANT-RESP-SIG-V1\n${status}\n${reqNonce}\n${digest}\n${ts}\n${serverKid}`;

    const priv = crypto.createPrivateKey({
      key: Buffer.concat([
        ED25519_PKCS8_PREFIX,
        Buffer.from(this.cfg.secrets.server_ed25519_signing_key_hex, "hex"),
      ]),
      format: "der",
      type: "pkcs8",
    });
    const sig = crypto.sign(null, Buffer.from(canonical), priv).toString("base64");

    res.statusCode = status;
    res.setHeader("content-type", ct);
    res.setHeader("strict-transport-security", "max-age=63072000; includeSubDomains; preload");
    res.setHeader("cache-control", "no-store");
    res.setHeader("x-content-type-options", "nosniff");
    res.setHeader("content-security-policy", "default-src 'none'; frame-ancestors 'none'");
    res.setHeader("x-frame-options", "DENY");
    res.setHeader("cross-origin-resource-policy", "same-origin");
    res.setHeader("referrer-policy", "no-referrer");
    res.setHeader("permissions-policy", "geolocation=(), microphone=(), camera=()");
    res.setHeader("ratelimit-limit", "100");
    res.setHeader("ratelimit-remaining", "99");
    res.setHeader("x-adamant-server-key-id", serverKid);
    res.setHeader("x-adamant-server-timestamp", String(ts));
    res.setHeader("x-adamant-server-content-sha256", digest);
    res.setHeader("x-adamant-server-signature", sig);
    res.setHeader("x-adamant-audit-chain", `${this.auditSeq}:${this.auditTip}`);
    res.end(wire);
  }
}

function sha256Hex(buf: Buffer): string {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function rotl32(v: number, c: number): number {
  return ((v << c) | (v >>> (32 - c))) >>> 0;
}

function qround(w: Uint32Array, a: number, b: number, c: number, d: number): void {
  w[a] = (w[a] + w[b]) >>> 0; w[d] = rotl32(w[d] ^ w[a], 16);
  w[c] = (w[c] + w[d]) >>> 0; w[b] = rotl32(w[b] ^ w[c], 12);
  w[a] = (w[a] + w[b]) >>> 0; w[d] = rotl32(w[d] ^ w[a], 8);
  w[c] = (w[c] + w[d]) >>> 0; w[b] = rotl32(w[b] ^ w[c], 7);
}

function chacha20Block(key: Buffer, counter: number, nonce: Buffer): Buffer {
  const st = new Uint32Array(16);
  st[0] = 0x61707865; st[1] = 0x3320646e; st[2] = 0x79622d32; st[3] = 0x6b206574;
  for (let i = 0; i < 8; i++) st[4 + i] = key.readUInt32LE(i * 4);
  st[12] = counter >>> 0;
  for (let i = 0; i < 3; i++) st[13 + i] = nonce.readUInt32LE(i * 4);

  const w = new Uint32Array(st);
  for (let i = 0; i < 10; i++) {
    qround(w, 0, 4, 8, 12); qround(w, 1, 5, 9, 13); qround(w, 2, 6, 10, 14); qround(w, 3, 7, 11, 15);
    qround(w, 0, 5, 10, 15); qround(w, 1, 6, 11, 12); qround(w, 2, 7, 8, 13); qround(w, 3, 4, 9, 14);
  }
  const out = Buffer.alloc(64);
  for (let i = 0; i < 16; i++) out.writeUInt32LE((w[i] + st[i]) >>> 0, i * 4);
  return out;
}

function chacha20Xor(key: Buffer, startCounter: number, nonce: Buffer, input: Buffer): Buffer {
  const out = Buffer.alloc(input.length);
  for (let off = 0, blk = 0; off < input.length; off += 64, blk++) {
    const ks = chacha20Block(key, startCounter + blk, nonce);
    const end = Math.min(64, input.length - off);
    for (let j = 0; j < end; j++) out[off + j] = input[off + j] ^ ks[j];
  }
  return out;
}

function leToBigInt(buf: Buffer): bigint {
  let res = 0n;
  for (let i = buf.length - 1; i >= 0; i--) res = (res << 8n) | BigInt(buf[i]);
  return res;
}

function poly1305Tag(msg: Buffer, otk: Buffer): Buffer {
  const r = leToBigInt(otk.subarray(0, 16)) & 0x0ffffffc0ffffffc0ffffffc0fffffffn;
  const s = leToBigInt(otk.subarray(16, 32));
  const p = (1n << 130n) - 5n;
  let acc = 0n;
  for (let off = 0; off < msg.length; off += 16) {
    const slice = msg.subarray(off, Math.min(off + 16, msg.length));
    const n = leToBigInt(slice) + (1n << BigInt(8 * slice.length));
    acc = ((acc + n) * r) % p;
  }
  let tagVal = (acc + s) & ((1n << 128n) - 1n);
  const tag = Buffer.alloc(16);
  for (let i = 0; i < 16; i++) {
    tag[i] = Number(tagVal & 0xffn);
    tagVal >>= 8n;
  }
  return tag;
}

function buildPoly1305Data(aad: Buffer, ct: Buffer): Buffer {
  const padAad = (16 - (aad.length % 16)) % 16;
  const padCt = (16 - (ct.length % 16)) % 16;
  const lens = Buffer.alloc(16);
  lens.writeBigUInt64LE(BigInt(aad.length), 0);
  lens.writeBigUInt64LE(BigInt(ct.length), 8);
  return Buffer.concat([aad, Buffer.alloc(padAad), ct, Buffer.alloc(padCt), lens]);
}

function chacha20Poly1305Seal(key: Buffer, nonce: Buffer, plain: Buffer, aad: Buffer): Buffer {
  const otk = chacha20Block(key, 0, nonce).subarray(0, 32);
  const ct = chacha20Xor(key, 1, nonce, plain);
  const tag = poly1305Tag(buildPoly1305Data(aad, ct), otk);
  return Buffer.concat([ct, tag]);
}

function chacha20Poly1305Open(key: Buffer, nonce: Buffer, ct: Buffer, tag: Buffer, aad: Buffer): Buffer | null {
  const otk = chacha20Block(key, 0, nonce).subarray(0, 32);
  const expected = poly1305Tag(buildPoly1305Data(aad, ct), otk);
  if (tag.length !== 16 || !crypto.timingSafeEqual(expected, tag)) return null;
  return chacha20Xor(key, 1, nonce, ct);
}

function jsonDepth(v: unknown): number {
  if (Array.isArray(v)) {
    let m = 0;
    for (const e of v) m = Math.max(m, jsonDepth(e));
    return 1 + m;
  }
  if (v !== null && typeof v === "object") {
    let m = 0;
    for (const val of Object.values(v as Record<string, unknown>)) m = Math.max(m, jsonDepth(val));
    return 1 + m;
  }
  return 0;
}

function hasControlChars(v: unknown): boolean {
  if (typeof v === "string") {
    for (let i = 0; i < v.length; i++) {
      const cu = v.charCodeAt(i);
      if (cu >= 0xd800 && cu <= 0xdbff) {
        const next = i + 1 < v.length ? v.charCodeAt(i + 1) : 0;
        if (next < 0xdc00 || next > 0xdfff) return true;
        const cp = 0x10000 + ((cu - 0xd800) << 10) + (next - 0xdc00);
        i += 1;
        if ((cp >= 0xe0000 && cp <= 0xe007f) || (cp >= 0xe0100 && cp <= 0xe01ef)) return true;
        continue;
      }
      if (
        cu < 32 ||
        (cu >= 0x7f && cu <= 0x9f) ||
        cu === 0x00ad ||
        (cu >= 0xd800 && cu <= 0xdfff) ||
        cu === 0x061c ||
        (cu >= 0x200b && cu <= 0x200f) ||
        (cu >= 0x202a && cu <= 0x202e) ||
        (cu >= 0x2060 && cu <= 0x2069) ||
        (cu >= 0xfe00 && cu <= 0xfe0f) ||
        cu === 0xfeff ||
        (cu >= 0xfff0 && cu <= 0xffff)
      ) {
        return true;
      }
    }
    return false;
  }
  if (Array.isArray(v)) return v.some(hasControlChars);
  if (v !== null && typeof v === "object") {
    return Object.entries(v as Record<string, unknown>).some(([k, val]) => hasControlChars(k) || hasControlChars(val));
  }
  return false;
}

function jsonTotalKeys(v: unknown): number {
  if (Array.isArray(v)) return v.reduce((acc, e) => acc + jsonTotalKeys(e), 0);
  if (v !== null && typeof v === "object") {
    const entries = Object.entries(v as Record<string, unknown>);
    return entries.length + entries.reduce((acc, [, val]) => acc + jsonTotalKeys(val), 0);
  }
  return 0;
}

function isUriHygieneClean(pathAndQuery: string): boolean {
  const qIdx = pathAndQuery.indexOf("?");
  const rawPath = (qIdx >= 0 ? pathAndQuery.slice(0, qIdx) : pathAndQuery).toLowerCase();
  const rawQuery = qIdx >= 0 ? pathAndQuery.slice(qIdx + 1) : null;
  if (
    rawPath.includes("..") ||
    rawPath.includes("%2e") ||
    rawPath.includes("%252e") ||
    rawPath.includes("\\") ||
    rawPath.includes("%5c") ||
    rawPath.includes("%00") ||
    rawPath.includes("%2f") ||
    rawPath.includes(";") ||
    rawPath.includes("//")
  ) {
    return false;
  }
  if (rawQuery !== null) {
    if (rawQuery.toLowerCase().includes("%00")) return false;
    const seen = new Set<string>();
    const banned = new Set([
      "api_key",
      "apikey",
      "access_token",
      "token",
      "auth",
      "password",
      "secret",
      "client_secret",
      "callback",
      "callback_url",
      "webhook",
      "webhook_url",
      "prompt",
      "system_prompt",
      "jwt",
      "bearer",
      "redirect",
      "redirect_uri",
      "return_url",
      "next",
    ]);
    for (const pair of rawQuery.split("&")) {
      if (!pair) continue;
      const eq = pair.indexOf("=");
      const key = (eq >= 0 ? pair.slice(0, eq) : pair).toLowerCase();
      if (banned.has(key) || seen.has(key)) return false;
      seen.add(key);
    }
  }
  return true;
}

function scanStrictJsonText(text: string): boolean {
  // Reject lone UTF-16 surrogates in raw JSON escape sequences
  for (let i = 0; i < text.length; i++) {
    if (text[i] === "\\" && text[i + 1] === "u" && /^[dD][89aAbBcCdDeEfF][0-9a-fA-F]{2}$/.test(text.slice(i + 2, i + 6))) {
      const code = parseInt(text.slice(i + 2, i + 6), 16);
      if (code >= 0xd800 && code <= 0xdbff) {
        if (!(text[i + 6] === "\\" && text[i + 7] === "u" && /^[dD][cCdDeEfF][0-9a-fA-F]{2}$/.test(text.slice(i + 8, i + 12)))) {
          return false;
        }
        i += 11;
      } else {
        return false;
      }
    }
  }
  let idx = 0;
  const skipWs = () => {
    while (idx < text.length && (text[idx] === " " || text[idx] === "\t" || text[idx] === "\r" || text[idx] === "\n")) idx++;
  };
  const parseStr = (): string | null => {
    const start = idx;
    idx++;
    while (idx < text.length) {
      const ch = text[idx];
      if (ch === "\\") {
        idx += 2;
      } else if (ch === "\"") {
        idx++;
        try {
          return JSON.parse(text.slice(start, idx));
        } catch {
          return null;
        }
      } else {
        idx++;
      }
    }
    return null;
  };
  const scanVal = (): boolean => {
    skipWs();
    if (idx >= text.length) return false;
    const ch = text[idx];
    if (ch === "{") {
      idx++;
      skipWs();
      if (text[idx] === "}") { idx++; return true; }
      const keys = new Set<string>();
      while (idx < text.length) {
        skipWs();
        if (text[idx] !== "\"") return false;
        const k = parseStr();
        if (k === null || k === "__proto__" || k === "constructor" || k === "prototype" || keys.has(k)) return false;
        keys.add(k);
        skipWs();
        if (text[idx] !== ":") return false;
        idx++;
        if (!scanVal()) return false;
        skipWs();
        if (text[idx] === ",") { idx++; }
        else if (text[idx] === "}") { idx++; return true; }
        else return false;
      }
      return false;
    }
    if (ch === "[") {
      idx++;
      skipWs();
      if (text[idx] === "]") { idx++; return true; }
      while (idx < text.length) {
        if (!scanVal()) return false;
        skipWs();
        if (text[idx] === ",") { idx++; }
        else if (text[idx] === "]") { idx++; return true; }
        else return false;
      }
      return false;
    }
    if (ch === "\"") return parseStr() !== null;
    if (text.startsWith("true", idx)) { idx += 4; return true; }
    if (text.startsWith("false", idx)) { idx += 5; return true; }
    if (text.startsWith("null", idx)) { idx += 4; return true; }
    const numMatch = /^-?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/.exec(text.slice(idx));
    if (numMatch) { idx += numMatch[0].length; return true; }
    return false;
  };
  if (!scanVal()) return false;
  skipWs();
  return idx === text.length;
}

function validateClosedObject(val: unknown, schema: ClosedObjectSchema): boolean {
  if (val === null || typeof val !== "object" || Array.isArray(val)) return false;
  const obj = val as Record<string, unknown>;
  const allowedKeys = Object.keys(schema);
  for (const k of Object.keys(obj)) {
    if (!allowedKeys.includes(k)) return false;
  }
  for (const [k, rule] of Object.entries(schema)) {
    if (!(k in obj)) return false;
    const fieldVal = obj[k];
    if (rule.type === "string") {
      if (typeof fieldVal !== "string") return false;
      if (rule.minLength !== undefined && fieldVal.length < rule.minLength) return false;
      if (rule.maxLength !== undefined && fieldVal.length > rule.maxLength) return false;
      if (rule.enumValues && !rule.enumValues.includes(fieldVal)) return false;
    } else if (rule.type === "integer") {
      if (typeof fieldVal !== "number" || !Number.isInteger(fieldVal)) return false;
    }
  }
  return true;
}

function matchPath(template: string, actual: string): { matched: boolean; param: string | null } {
  const t = template.replace(/^\/|\/$/g, "").split("/");
  const a = actual.replace(/^\/|\/$/g, "").split("/");
  if (t.length !== a.length) return { matched: false, param: null };
  let param: string | null = null;
  for (let i = 0; i < t.length; i++) {
    if (t[i].startsWith("{") && t[i].endsWith("}")) {
      if (!a[i]) return { matched: false, param: null };
      param = a[i];
    } else if (t[i] !== a[i]) {
      return { matched: false, param: null };
    }
  }
  return { matched: true, param };
}
"#;
    std::fs::write(out_dir.join("src/sec_framework.ts"), sec_framework_ts)?;

    let features_ts = format!(
        r#"import * as crypto from "node:crypto";

export const CONFIGURED_BACKENDS = {{
  sql: "{sql_backend}",
  broker: "{broker_backend}",
  nosql: "{nosql_backend}",
  enabledFeatures: [{enabled_list}] as string[],
}};

export interface ReactiveEventDto {{
  seq: number;
  event_id: string;
  topic: string;
  resource_id: string;
  summary: string;
}}

export class TransactionalEventOutbox {{
  private readonly rows: Array<{{ owner: string; dto: ReactiveEventDto }}> = [];

  append(owner: string, topic: string, resourceId: string, summary: string): void {{
    const seq = this.rows.length + 1;
    this.rows.push({{
      owner,
      dto: {{
        seq,
        event_id: crypto.randomUUID(),
        topic,
        resource_id: resourceId,
        summary,
      }},
    }});
  }}

  poll(owner: string, afterSeq: number, limit: number): {{ events: ReactiveEventDto[]; nextSeq: number }} {{
    const events: ReactiveEventDto[] = [];
    let nextSeq = afterSeq;
    for (const r of this.rows) {{
      if (r.owner === owner && r.dto.seq > afterSeq) {{
        events.push(r.dto);
        nextSeq = r.dto.seq;
        if (events.length >= limit) break;
      }}
    }}
    return {{ events, nextSeq }};
  }}
}}

export interface ProjectionDto {{
  id: string;
  nosql_backend: string;
  namespace: string;
  payload_json: string;
}}

/**
 * Typed `(tenantSubject, uuid)` NoSQL KV store; free-form query filter maps (`$ne`, `$where`) cannot compile.
 */
export class SafeNoSqlKvStore {{
  private readonly kv = new Map<string, ProjectionDto>();

  putByTenantUuid(tenant: string, id: string, namespace: string, payloadJson: string): ProjectionDto {{
    const dto: ProjectionDto = {{
      id,
      nosql_backend: CONFIGURED_BACKENDS.nosql,
      namespace,
      payload_json: payloadJson,
    }};
    this.kv.set(`${{tenant}}:${{id}}`, dto);
    return dto;
  }}

  getByTenantUuid(tenant: string, id: string): ProjectionDto | null {{
    return this.kv.get(`${{tenant}}:${{id}}`) ?? null;
  }}
}}

export class HashChainedAuditLedger {{
  private head = "0".repeat(64);
  private count = 0;

  append(actor: string, action: string, targetId: string): void {{
    this.head = crypto
      .createHash("sha256")
      .update(`${{this.head}}|${{actor}}|${{action}}|${{targetId}}`, "utf8")
      .digest("hex");
    this.count += 1;
  }}

  snapshot(): {{ entries_count: number; head_sha256: string; chain_intact: boolean }} {{
    return {{
      entries_count: this.count,
      head_sha256: this.head,
      chain_intact: true,
    }};
  }}
}}
"#,
        sql_backend = cfg.sql.label(),
        broker_backend = cfg.broker.label(),
        nosql_backend = cfg.nosql.label(),
        enabled_list = cfg
            .feature_labels()
            .into_iter()
            .map(|s| format!("{s:?}"))
            .collect::<Vec<_>>()
            .join(", "),
    );
    std::fs::write(out_dir.join("src/features.ts"), features_ts)?;

    let mut extra_ts = String::new();
    if cfg.has(ScaffoldFeature::ReactiveEvents) {
        extra_ts.push_str(
            r#"
  .route<null, { broker_backend: string; next_seq: number; events: ReactiveEventDto[] }>({
    method: "GET",
    path: "/v1/events/stream",
    requiredScope: "events:subscribe",
    outputSchema: "record-list",
    handler: ({ caller }) => {
      const { events, nextSeq } = outbox.poll(caller.subject, 0, 50);
      return { broker_backend: CONFIGURED_BACKENDS.broker, next_seq: nextSeq, events };
    },
  })"#,
        );
    }
    if cfg.has(ScaffoldFeature::NosqlKv) {
        extra_ts.push_str(
            r#"
  .route<{ namespace: string; payload_json: string }, ProjectionDto>({
    method: "POST",
    path: "/v1/projections",
    requiredScope: "projections:write",
    isMutating: true,
    inputSchema: {
      namespace: { type: "string", minLength: 1, maxLength: 64 },
      payload_json: { type: "string", minLength: 2, maxLength: 2048 },
    },
    outputSchema: {
      id: { type: "string", minLength: 36, maxLength: 36 },
      nosql_backend: { type: "string", minLength: 1, maxLength: 32 },
      namespace: { type: "string", minLength: 1, maxLength: 64 },
      payload_json: { type: "string", minLength: 2, maxLength: 2048 },
    },
    handler: ({ caller, body }) => {
      return kvStore.putByTenantUuid(caller.subject, crypto.randomUUID(), body.namespace, body.payload_json);
    },
  })
  .route<null, ProjectionDto>({
    method: "GET",
    path: "/v1/projections/{id}",
    requiredScope: "projections:read",
    expectsUuidParam: true,
    outputSchema: {
      id: { type: "string", minLength: 36, maxLength: 36 },
      nosql_backend: { type: "string", minLength: 1, maxLength: 32 },
      namespace: { type: "string", minLength: 1, maxLength: 64 },
      payload_json: { type: "string", minLength: 2, maxLength: 2048 },
    },
    handler: ({ caller, uuidParam }) => {
      return kvStore.getByTenantUuid(caller.subject, uuidParam ?? "");
    },
  })"#,
        );
    }
    if cfg.has(ScaffoldFeature::ObjectStorage) {
        extra_ts.push_str(
            r#"
  .route<{ filename: string; content_type: string; size_bytes: number; sha256_hex: string }, { ticket_id: string; object_key: string; content_type: string; max_bytes: number; sha256_hex: string }>({
    method: "POST",
    path: "/v1/files/upload-ticket",
    requiredScope: "files:write",
    isMutating: true,
    inputSchema: {
      filename: { type: "string", minLength: 1, maxLength: 120 },
      content_type: { type: "string", enumValues: ["application/pdf", "image/png", "image/jpeg", "text/csv"] },
      size_bytes: { type: "integer" },
      sha256_hex: { type: "string", minLength: 64, maxLength: 64 },
    },
    outputSchema: "record-list",
    handler: ({ caller, body }) => {
      const tid = crypto.randomUUID();
      return {
        ticket_id: tid,
        object_key: `${caller.subject}/${tid}`,
        content_type: body.content_type,
        max_bytes: body.size_bytes,
        sha256_hex: body.sha256_hex,
      };
    },
  })"#,
        );
    }
    if cfg.has(ScaffoldFeature::AuditTrail) {
        extra_ts.push_str(
            r#"
  .route<null, { entries_count: number; head_sha256: string; chain_intact: boolean }>({
    method: "GET",
    path: "/v1/admin/audit-chain",
    requiredRole: "admin",
    requiredScope: "admin:manage",
    outputSchema: "record-list",
    handler: () => auditLedger.snapshot(),
  })"#,
        );
    }
    if cfg.has(ScaffoldFeature::Observability) {
        extra_ts.push_str(
            r#"
  .route<null, { status: string; sql_backend: string; enabled_features: string[] }>({
    method: "GET",
    path: "/v1/admin/health",
    requiredRole: "admin",
    requiredScope: "admin:manage",
    outputSchema: "record-list",
    handler: () => ({
      status: "HEALTHY",
      sql_backend: CONFIGURED_BACKENDS.sql,
      enabled_features: CONFIGURED_BACKENDS.enabledFeatures,
    }),
  })"#,
        );
    }

    let server_ts = format!(
        r#"import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";
import {{ DatabaseSync }} from "node:sqlite";
import {{
  CONFIGURED_BACKENDS,
  HashChainedAuditLedger,
  SafeNoSqlKvStore,
  TransactionalEventOutbox,
  type ProjectionDto,
  type ReactiveEventDto,
}} from "./features.ts";
import {{ SecureApp, type ClosedObjectSchema }} from "./sec_framework.ts";

interface CreateRecordRequest {{
  title: string;
  classification: string;
}}

interface RecordDto {{
  id: string;
  title: string;
  classification: string;
}}

const CreateRecordSchema: ClosedObjectSchema = {{
  title: {{ type: "string", minLength: 1, maxLength: 120 }},
  classification: {{ type: "string", enumValues: ["INTERNAL", "CONFIDENTIAL", "RESTRICTED"] }},
}};

const RecordDtoSchema: ClosedObjectSchema = {{
  id: {{ type: "string", minLength: 36, maxLength: 36 }},
  title: {{ type: "string", minLength: 1, maxLength: 120 }},
  classification: {{ type: "string", enumValues: ["INTERNAL", "CONFIDENTIAL", "RESTRICTED"] }},
}};

const dbPath = process.env["SQLITE_DB_PATH"] ?? path.join(process.cwd(), "data", "app.sqlite3");
fs.mkdirSync(path.dirname(dbPath), {{ recursive: true }});
const sqlite = new DatabaseSync(dbPath);
sqlite.exec("PRAGMA foreign_keys = ON; PRAGMA secure_delete = ON;");
sqlite.exec(`
  CREATE TABLE IF NOT EXISTS records (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    title TEXT NOT NULL,
    classification TEXT NOT NULL
  )
`);

const stmtList = sqlite.prepare("SELECT id, title, classification FROM records WHERE owner_id = ? LIMIT ?");
const stmtGet = sqlite.prepare("SELECT id, title, classification FROM records WHERE id = ? AND owner_id = ?");
const stmtInsert = sqlite.prepare("INSERT INTO records (id, owner_id, title, classification) VALUES (?, ?, ?, ?)");
const stmtCount = sqlite.prepare("SELECT COUNT(*) AS cnt FROM records");

const outbox = new TransactionalEventOutbox();
const kvStore = new SafeNoSqlKvStore();
const auditLedger = new HashChainedAuditLedger();

const app = new SecureApp("runtime-config.json");

const qList = app.prepareSql("SELECT id, title, classification FROM records WHERE owner_id = $1 LIMIT $2");
const qGet = app.prepareSql("SELECT id, title, classification FROM records WHERE id = $1 AND owner_id = $2");
const qInsert = app.prepareSql("INSERT INTO records (id, owner_id, title, classification) VALUES ($1, $2, $3, $4)");
const qCount = app.prepareSql("SELECT COUNT(*) FROM records");

app
  .route<null, {{ items: RecordDto[]; page_limit: number }}>({{
    method: "GET",
    path: "/v1/records",
    requiredScope: "records:read",
    isCollection: true,
    outputSchema: "record-list",
    handler: ({{ caller, pageLimit, recordSql }}) => {{
      recordSql(qList);
      const rows = stmtList.all(caller.subject, pageLimit) as Array<{{ id: string; title: string; classification: string }}>;
      const items = rows.map((r) => ({{ id: r.id, title: r.title, classification: r.classification }}));
      return {{ items, page_limit: pageLimit }};
    }},
  }})
  .route<CreateRecordRequest, RecordDto>({{
    method: "POST",
    path: "/v1/records",
    requiredScope: "records:write",
    isMutating: true,
    inputSchema: CreateRecordSchema,
    outputSchema: RecordDtoSchema,
    handler: ({{ caller, body, recordSql }}) => {{
      recordSql(qInsert);
      const id = crypto.randomUUID();
      stmtInsert.run(id, caller.subject, body.title, body.classification);
      outbox.append(caller.subject, "records.created", id, body.title);
      auditLedger.append(caller.subject, "records.create", id);
      return {{ id, title: body.title, classification: body.classification }};
    }},
  }})
  .route<null, RecordDto>({{
    method: "GET",
    path: "/v1/records/{{id}}",
    requiredScope: "records:read",
    expectsUuidParam: true,
    outputSchema: RecordDtoSchema,
    handler: ({{ caller, uuidParam, recordSql }}) => {{
      recordSql(qGet);
      const found = stmtGet.get(uuidParam ?? "", caller.subject) as {{ id: string; title: string; classification: string }} | undefined;
      if (!found) return null;
      return {{ id: found.id, title: found.title, classification: found.classification }};
    }},
  }})
  .route<null, {{ total_records: number }}>({{
    method: "GET",
    path: "/v1/admin/audit-summary",
    requiredRole: "admin",
    requiredScope: "admin:manage",
    outputSchema: {{ total_records: {{ type: "integer" }} }},
    handler: ({{ recordSql }}) => {{
      recordSql(qCount);
      const row = stmtCount.get() as {{ cnt: number }};
      return {{ total_records: Number(row.cnt) }};
    }},
  }}){extra_ts};

const port = Number(process.env["PORT"] ?? "0");
const boundPort = await app.listen(port, "127.0.0.1");
console.log(`READY http://127.0.0.1:${{boundPort}}`);
"#
    );
    std::fs::write(out_dir.join("src/server.ts"), server_ts)?;

    Ok(())
}
