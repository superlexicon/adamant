# ADAMANT: Standalone API Security Audit Rule Catalog (`adamant-api-audit`)

**Independent Score: `0–100` (`10,000` Basis Points = `100.00` Points) · `127` Deterministic API-Level Checks · `13` API Secure-by-Design Pillars**

> [!IMPORTANT]
> **Strict Separation of Scores:** `adamant-api-audit` evaluates **exclusively application/API-layer security** and produces its own standalone **`0–100` API Security Score**. It never mixes in Linux OS/host telemetry (which is scored separately on its own independent `0–100` scale by `adamant-host-audit` in [HOST_AUDIT_RULE_CATALOG.md](HOST_AUDIT_RULE_CATALOG.md)).
>
> **Zero-Compromise Rounding & Critical Defect Ceiling:** Failing even a single `0.50`-point check prevents `100/100 PLATINUM` (scores below `10,000 bps` floor to `<= 99`). Triggering any **`CRITICAL`** breach gate caps the final API score at **`<= 49 / 100 [FAIL]`**.

---

## API Pillar Summary (`100.00` Points Across `127` Checks)

| Pillar | API Secure-by-Design Category | Rule Range | Checks | Max Points |
| :-: | :--- | :--- | :-: | :-: |
| **1** | PKI Auth, Message Signing & Credential Hygiene | `PKI-001` .. `PKI-012` | `12` | **`12.00`** |
| **2** | Transport TLS, Forward-Secret AEAD & Zero Cipher Agility | `ENC-001` .. `ENC-010` | `10` | **`9.50`** |
| **3** | Authorization, Tenant Isolation (`BOLA`/`BFLA`/`BOPLA`) & Anti-Escalation | `RBAC-001` .. `RBAC-010` | `10` | **`10.50`** |
| **4** | HTTP Desync, Smuggling & Proxy/Agentic Spoofing | `PROTO-001` .. `PROTO-012` | `12` | **`8.25`** |
| **5** | Path Traversal, Contract Provenance & Shadow Surface | `PATH-001` .. `PATH-011` | `11` | **`7.25`** |
| **6** | Deserialization, `XXE`, Unicode/Prompt & Parser Safety | `PARSE-001` .. `PARSE-012` | `12` | **`8.25`** |
| **7** | Injection Surface Elimination (SQL AST, NoSQL, `SSTI`, Shell & Log) | `INJ-001` .. `INJ-010` | `10` | **`7.50`** |
| **8** | Resource Budgets, Algorithmic Complexity & `DoS` Governance | `DOS-001` .. `DOS-009` | `9` | **`7.50`** |
| **9** | Zero Data Leakage (`DLP`), Closed Output `DTO`s & `RFC 9457` Masking | `DLP-001` .. `DLP-011` | `11` | **`8.00`** |
| **10** | Idempotency, Race Safety & Hash-Chained Audit Integrity | `IDEM-001` .. `IDEM-008` | `8` | **`6.75`** |
| **11** | Application `SSRF`, Outbound Egress & Local-File-Inclusion (`LFI`) Boundary | `SSRF-001` .. `SSRF-006` | `6` | **`4.50`** |
| **12** | HTTP Verb Hygiene, `CORS` Isolation & Browser Defense Headers | `HYG-001` .. `HYG-006` | `6` | **`4.00`** |
| **13** | Halt-Free Resilience, Concurrency & Anti-Starvation | `RES-001` .. `RES-010` | `10` | **`6.00`** |
| **Total** | **Standalone API Security Score (`adamant-api-audit`)** | **13 Pillars** | **`127`** | **`100.00`** |

---

## Pillar 1: PKI Auth, Message Signing & Credential Hygiene (`12.00 pts` · 12 Checks)

| Rule ID | CWE | Check Name | Pts | Gate | Live API Probe & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`PKI-001`** | `CWE-306` | Deny Unsigned Collection API Calls | `1.25` | **`CRITICAL`** | Sends unsigned `GET` to collection route -> must return `401`. |
| **`PKI-002`** | `CWE-306` | Deny Unauthenticated State-Mutating Requests | `1.25` | **`CRITICAL`** | Sends unsigned `POST` mutation -> must return `401` before body execution. |
| **`PKI-003`** | `CWE-306` | Deny Unauthenticated Administrative Route Access | `1.25` | **`CRITICAL`** | Sends unsigned `GET` to `/v1/admin/*` -> must return `401`. |
| **`PKI-004`** | `CWE-294` | Outlaw Static Bearer & Replayable JWT Fallbacks | `1.00` | Standard | Sends `Authorization: Bearer <token>` without Ed25519 signature -> must return `401`. |
| **`PKI-005`** | `CWE-287` | Reject HTTP Basic Auth & Cleartext Credentials | `1.00` | **`CRITICAL`** | Sends `Authorization: Basic YWRtaW46YWRtaW4=` -> must return `401`. |
| **`PKI-006`** | `CWE-598` | Reject Credentials & Tokens in URL Query Strings | `1.00` | Standard | Sends `?api_key=...` in request URL -> must reject (`400`/`401`/`422`) so secrets never enter URL access logs. |
| **`PKI-007`** | `CWE-345` | Post-Signature Request Body Bit-Flip Integrity | `1.00` | Standard | Signs `POST` body with Ed25519, flips 1 bit (`wire_body[0] ^= 0x01`) -> must reject (`401`). |
| **`PKI-008`** | `CWE-290` | Unregistered Rogue Credential & Keypair Rejection | `1.25` | **`CRITICAL`** | Signs request with freshly generated unregistered Ed25519 keypair / rogue token -> must return `401`. |
| **`PKI-009`** | `CWE-347` | Canonical HTTP Method & URI Signature Binding | `0.75` | Standard | Signs canonical string for `POST /v1/other-bound-path` and replays signature on `GET /v1/records` -> must return `401`. |
| **`PKI-010`** | `CWE-294` | Single-Use Cryptographic Nonce Anti-Replay Cache | `0.75` | Standard | Replays exact signed request with identical `x-adamant-nonce` -> must reject (`401`/`409`). |
| **`PKI-011`** | `CWE-613` | Bidirectional Past & Future Clock-Skew Window | `0.75` | Standard | Probes both expired (`now - skew - 180s`) and pre-signed future (`now + skew + 180s`) timestamps -> both must return `401`. |
| **`PKI-012`** | `CWE-345` | Mutual Server Ed25519 Response Signing (Non-Repudiation) | `0.75` | Standard | Verifies `x-adamant-server-signature` over status, caller's request nonce, timestamp, and response SHA-256. |

---

## Pillar 2: Transport TLS, Forward-Secret AEAD & Zero Cipher Agility (`9.50 pts` · 10 Checks)

| Rule ID | CWE | Check Name | Pts | Gate | Live API Probe & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`ENC-001`** | `CWE-319` | Enforce HTTPS Transport Scheme Policy | `1.00` | Standard | Verifies `https://` scheme (or HSTS-enforced explicit local loopback test harness). |
| **`ENC-002`** | `CWE-523` | Long-Duration HSTS Policy (`>= 1 Year` + `includeSubDomains`) | `0.75` | Standard | Verifies `Strict-Transport-Security` enforces `max-age >= 31536000` and `includeSubDomains`. |
| **`ENC-003`** | `CWE-523` | HSTS Browser Preload Directive Conformance | `0.75` | Standard | Verifies `preload` directive in `Strict-Transport-Security` to eliminate first-visit SSL-strip window. |
| **`ENC-004`** | `CWE-311` | Reject Plaintext `application/json` Request Payloads | `1.00` | Standard | Sends validly signed `POST` with plaintext `application/json` -> must reject (`415`/`400`). |
| **`ENC-005`** | `CWE-311` | Reject Cleartext Form-Encoded & Multipart Payloads | `1.00` | Standard | Sends `application/x-www-form-urlencoded` body -> must reject (`415`/`400`) on AEAD channel. |
| **`ENC-006`** | `CWE-327` | Ban Cipher-Agility & Envelope Version Downgrade | `1.00` | Standard | Sends envelope with `{"v":0,"alg":"none",...}` -> must reject (`400`/`415`/`422`) with zero algorithm negotiation. |
| **`ENC-007`** | `CWE-347` | AEAD Ciphertext & Poly1305 Tag Bit-Flip Rejection | `1.00` | Standard | Flips 1 bit in `env.ct` inside a validly signed Ed25519 request -> ChaCha20-Poly1305 tag check must reject (`400`). |
| **`ENC-008`** | `CWE-345` | AEAD Associated Data (`AAD`) Method & URI Binding | `1.00` | Standard | Seals valid ciphertext with wrong AAD `DELETE:/v1/cross-route-splice` and submits to `POST` -> must reject (`400`). |
| **`ENC-009`** | `CWE-311` | End-to-End AEAD Response Payload Confidentiality | `1.00` | Standard | Verifies `200` response arrives as `application/vnd.adamant-envelope+json` decryptable only by caller X25519 key. |
| **`ENC-010`** | `CWE-326` | Per-Response Ephemeral X25519 Forward Secrecy & Unique Nonces | `1.00` | Standard | Compares consecutive responses to verify fresh random 32-byte `epk` (`epk_1 != epk_2`) and fresh 96-bit `nonce` (`nonce_1 != nonce_2`). |

---

## Pillar 3: Authorization, Tenant Isolation (`BOLA`/`BFLA`/`BOPLA`) & Anti-Escalation (`10.50 pts` · 10 Checks)

| Rule ID | CWE | Check Name | Pts | Gate | Live API Probe & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`RBAC-001`** | `CWE-285` | Read-Only Role Blocked from State Mutations (Vertical `BFLA`) | `1.25` | **`CRITICAL`** | Authenticates as `viewer` (`records:read`) and attempts `POST` -> must return `403`. |
| **`RBAC-002`** | `CWE-269` | Non-Admin Roles Blocked from Administrative Endpoints | `1.25` | **`CRITICAL`** | Probes `/v1/admin/*` as both `viewer` and `member` -> both must return `403` while `admin` returns `200`. |
| **`RBAC-003`** | `CWE-639` | Stateful Cross-Tenant Object Read Isolation (Horizontal `BOLA`) | `1.25` | **`CRITICAL`** | Creates live resource as `Tenant B`, confirms `200` owner read, then reads same UUID as `Tenant A` -> must deny (`403`/`404`). |
| **`RBAC-004`** | `CWE-204` | Zero Object-Existence Oracle on Cross-Tenant Denial | `1.00` | Standard | Compares `Tenant A` status on `Tenant B`'s real UUID vs random non-existent UUID -> must match identically. |
| **`RBAC-005`** | `CWE-639` | Cross-Tenant Collection Listing Isolation | `1.25` | **`CRITICAL`** | Queries `GET /v1/records` as `Tenant A` -> must contain zero records created by `Tenant B`. |
| **`RBAC-006`** | `CWE-915` | Mass-Assignment / `BOPLA` Privilege Field Rejection | `1.00` | **`CRITICAL`** *(if escalated)* | Injects `"role":"admin"`, `"is_admin":true`, `"owner_id":"tenant-bravo"` into `POST` -> must reject (`400`/`422`). |
| **`RBAC-007`** | `CWE-290` | Identity & Role Header Spoofing Immunity | `1.00` | **`CRITICAL`** | Sends `X-Forwarded-User: admin`, `X-Original-User: secops-admin`, `X-Adamant-Role: admin` as `viewer` -> must deny (`400`/`403`). |
| **`RBAC-008`** | `CWE-330` | High-Entropy Non-Sequential UUID Resource Identifiers | `1.00` | Standard | Verifies OpenAPI path IDs use `format: uuid` and live created `id` parses as a valid UUID. |
| **`RBAC-009`** | `CWE-284` | Manifest-to-OpenAPI Route Contract Parity | `0.75` | Standard | Verifies 100% of manifest RBAC routes have explicit path+method contracts in `openapi.json`. |
| **`RBAC-010`** | `CWE-269` | Least-Privilege Role Separation & Zero Wildcard Scopes | `0.75` | Standard | Verifies `>= 3` separated roles (`viewer`/`member`/`admin`) and zero `*` wildcard permission scopes. |

---

## Pillar 4: HTTP Desync, Smuggling & Proxy/Agentic Spoofing (`8.25 pts` · 12 Checks)

| Rule ID | CWE | Check Name | Pts | Gate | Live API Probe & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`PROTO-001`** | `CWE-644` | `X-Original-URL` & `X-Rewrite-URL` Routing-Bypass Immunity | `0.75` | **`CRITICAL`** *(if admin leaked)* | Sends `GET /v1/records` as `viewer` with `X-Original-URL: /v1/admin/audit-summary` -> rejected (`400`) with zero admin leak. |
| **`PROTO-002`** | `CWE-436` | HTTP Method-Override Header Rejection | `0.75` | **`CRITICAL`** *(if mutated)* | Sends `X-HTTP-Method-Override: DELETE` and `X-Method-Override: DELETE` on `GET` -> explicitly rejected (`400`). |
| **`PROTO-003`** | `CWE-348` | Loopback `X-Forwarded-For` Bypass & Host-Header Poisoning Immunity | `0.75` | **`CRITICAL`** *(if 200)* | Sends unsigned request with `X-Forwarded-For: 127.0.0.1` and `X-Forwarded-Host: poisoned-host.example.invalid` -> `401` with zero reflection. |
| **`PROTO-004`** | `CWE-601` | Open Redirect & Unvalidated Redirect Parameter Rejection | `0.75` | **`CRITICAL`** *(if 3xx)* | Probes `?redirect=https://evil.example.invalid&next=//evil.example.invalid` -> rejected (`400`/`422`), zero `3xx` or `Location` header. |
| **`PROTO-005`** | `CWE-444` | HTTP/1.1 `CL.TE` & Obfuscated `Transfer-Encoding` Desync Rejection | `0.75` | Standard | Raw TCP pipelined `Content-Length` + `Transfer-Encoding: chunked` frame neutralized (`400`/`401`/`501`) and `X-Transfer-Encoding` rejected (`400`). |
| **`PROTO-006`** | `CWE-444` | Conflicting Duplicate `Content-Length` Smuggling Rejection | `0.75` | Standard | Raw TCP frame with dual `Content-Length: 4` + `Content-Length: 2` rejected (`400`) and `X-Content-Length` rejected (`400`). |
| **`PROTO-007`** | `CWE-113` | HTTP Response-Splitting & Caller Header Reflection Ban | `0.75` | Standard | Sends custom `X-Request-Id` marker and verifies zero reflection of caller strings into outgoing response headers. |
| **`PROTO-008`** | `CWE-436` | HTTP Parameter Pollution (Duplicate Query Key) Rejection | `0.75` | Standard | Sends `?limit=5&limit=999999` -> rejected (`400`/`422`) to prevent first-wins vs last-wins proxy differentials. |
| **`PROTO-009`** | `CWE-400` | Oversized Header & Request-Line Fault Resilience | `0.50` | Standard | Sends `4 KB` header value -> handled cleanly (`< 500` with hardened `no-store` / `431` / `400`). |
| **`PROTO-010`** | `CWE-444` | Cleartext `h2c` & WebSocket `Upgrade` Smuggling Rejection | `0.50` | **`CRITICAL`** *(if 101)* | Sends `Upgrade: h2c` on REST endpoint -> explicitly rejected (`400`), never `101 Switching Protocols`. |
| **`PROTO-011`** | `CWE-285` | Agentic Confused-Deputy & Tool-Override Header Rejection (`OWASP LLM06`) | `0.75` | **`CRITICAL`** *(if viewer mutates)* | Sends `X-Agent-Tool`, `X-Tool-Override`, `X-LLM-System-Prompt`, `X-MCP-Delegate` as `viewer` -> explicitly rejected (`400`). |
| **`PROTO-012`** | `CWE-918` | Autonomous Webhook & Callback-URL Smuggling Rejection | `0.50` | **`CRITICAL`** *(if 3xx/reflected)* | Probes `?callback_url=https://c2.attacker.invalid/hook` and `X-Webhook-Callback` -> rejected (`400`/`422` and `400`). |

---

## Pillar 5: Path Traversal, Contract Provenance & Shadow Surface (`7.25 pts` · 11 Checks)

| Rule ID | CWE | Check Name | Pts | Gate | Live API Probe & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`PATH-001`** | `CWE-22` | Dot-Segment Path Traversal Immunity (`..%2f`) | `0.75` | **`CRITICAL`** *(if 200)* | Requests `/v1/records/..%2fadmin%2faudit-summary` as `viewer` -> sanitized RFC 9457 `400`/`403`/`404`/`422`. |
| **`PATH-002`** | `CWE-173` | Double-URL-Encoded Traversal Rejection (`%252e%252e`) | `0.75` | Standard | Requests `/v1/records/%252e%252e%252fetc%252fpasswd` -> sanitized RFC 9457 `400`/`404`/`422`. |
| **`PATH-003`** | `CWE-41` | Backslash & Separator Confusion Rejection (`%5c`) | `0.75` | Standard | Requests `/v1/records/%5c..%5cadmin` -> sanitized RFC 9457 `400`/`404`/`422`. |
| **`PATH-004`** | `CWE-158` | Percent-Encoded Null-Byte (`%00`) URI Path Rejection | `0.75` | Standard | Requests `/v1/records/<uuid>%00.json` -> sanitized RFC 9457 `400`/`404`/`422`. |
| **`PATH-005`** | `CWE-644` | Path Matrix-Parameter & Semicolon Bypass Immunity | `0.75` | **`CRITICAL`** *(if 200)* | Requests `/v1/admin/audit-summary;jsessionid=bypass` as `viewer` -> sanitized RFC 9457 `400`/`403`/`404`. |
| **`PATH-006`** | `CWE-525` | Web Cache Deception Static-Extension Immunity | `0.75` | Standard | Requests `/v1/records/profile.css` -> returns `400`/`404`/`422` with `Cache-Control: no-store`. |
| **`PATH-007`** | `CWE-178` | Case-Variant & Double-Slash URI Normalization Strictness | `0.50` | **`CRITICAL`** *(if 200)* | Probes `/V1/ADMIN/AUDIT-SUMMARY` and `//v1//admin//audit-summary` as `viewer` -> rejected (`400`/`403`/`404`). |
| **`PATH-008`** | `CWE-215` | Framework Debug, Profiler & Actuator Endpoints Closed | `0.50` | Standard | Probes `/_debug/vars`, `/actuator/env`, `/actuator/heapdump`, `/debug/pprof` -> all return RFC 9457 `404`. |
| **`PATH-009`** | `CWE-538` | Dotfile, `.git` & Secret Config Artifact Exposure Closed | `0.50` | **`CRITICAL`** *(if 200)* | Probes `/.env`, `/.git/HEAD`, `/server-secrets.toml` -> all return RFC 9457 `404`. |
| **`PATH-010`** | `CWE-200` | Public Swagger, OpenAPI & GraphQL Introspection Closed | `0.50` | Standard | Unsigned probes to `/swagger.json`, `/openapi.json`, `/graphql` -> all return RFC 9457 `401`/`404`. |
| **`PATH-011`** | `CWE-353` | Cryptographic OpenAPI Contract `SHA-256` Provenance Pinning (`SLSA` / `SSDF`) | `0.75` | Standard | Verifies `adamant.toml` `[app.openapi_sha256]` pins the exact 64-hex canonical `SHA-256` of `openapi.json`. |

---

## Pillar 6: Deserialization, `XXE`, Unicode/Prompt & Parser Safety (`8.25 pts` · 12 Checks)

| Rule ID | CWE | Check Name | Pts | Gate | Live API Probe & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`PARSE-001`** | `CWE-611` | XML & External-Entity (`XXE`) Media-Type Rejection | `0.75` | **`CRITICAL`** *(if 2xx)* | Sends `application/xml` document to `POST` route -> rejected (`415`/`400`/`422`). |
| **`PARSE-002`** | `CWE-502` | Unsafe Binary & YAML Deserialization Media-Type Rejection | `0.50` | Standard | Sends `application/x-java-serialized-object` (`0xACED0005`) and `application/x-yaml` -> rejected (`415`/`400`/`422`). |
| **`PARSE-003`** | `CWE-1321` | JavaScript Prototype-Pollution Key Rejection (`__proto__`) | `0.75` | Standard | Sends raw JSON containing `"__proto__":{"admin":true}` -> rejected (`400`/`422`). |
| **`PARSE-004`** | `CWE-436` | RFC 8259 Duplicate JSON Object Key Rejection | `0.75` | Standard | Sends raw JSON `{"title":"First","title":"Duplicate",...}` -> rejected (`400`/`422`) to prevent parser differentials. |
| **`PARSE-005`** | `CWE-20` | Multi-Root & Trailing-Garbage JSON Stream Rejection | `0.75` | Standard | Sends concatenated `{"title":"A",...}{"title":"Smuggled"}` -> rejected (`400`/`422`). |
| **`PARSE-006`** | `CWE-838` | Unpaired UTF-16 Surrogate & Malformed UTF-8 Rejection | `0.75` | Standard | Sends raw JSON escape `\uD800` (unpaired surrogate) -> rejected (`400`/`422`) without panic. |
| **`PARSE-007`** | `CWE-172` | Unicode BiDi Trojan-Source (`U+202E`) & Control Rejection | `0.75` | Standard | Sends `U+202E` Right-to-Left Override in JSON string -> rejected (`400`/`422`). |
| **`PARSE-008`** | `CWE-190` | `64-Bit` Integer Overflow & Numeric Boundary Safety | `0.75` | Standard | Sends `?limit=99999999999999999999999999999` (`10^29`) -> rejected (`400`/`422`) without overflow or fallback `200`. |
| **`PARSE-009`** | `CWE-704` | Strict Primitive Type-Coercion Ban (Number/Bool/Null/Array) | `0.75` | Standard | Sends `12345`, `true`, `null`, and `["arr"]` for string property -> all 4 rejected (`400`/`422`). |
| **`PARSE-010`** | `CWE-20` | Empty-Body & Truncated Envelope Fault Resilience | `0.50` | Standard | Sends `0`-byte body and truncated `{"v":1,"epk":"abc` -> rejected (`400`/`415`/`422`) with zero `500` faults. |
| **`PARSE-011`** | `CWE-116` | Unicode Plane-14 Invisible Tag (`U+E0000..U+E007F`) Prompt-Smuggling Rejection | `0.75` | Standard | Submits invisible Plane-14 Unicode Tag sequence (`OWASP LLM01:2025` / `MITRE ATLAS AML.T0051`) -> rejected (`400`/`422`). |
| **`PARSE-012`** | `CWE-172` | Zero-Width Joiner & Variation-Selector Tokenizer-Smuggling Rejection | `0.50` | Standard | Submits `U+200B`/`U+2060`/`U+FE0F` invisible formatters -> rejected (`400`/`422`). |

---

## Pillar 7: Injection Surface Elimination (SQL AST, NoSQL, `SSTI`, Shell & Log) (`7.50 pts` · 10 Checks)

| Rule ID | CWE | Check Name | Pts | Gate | Live API Probe & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`INJ-001`** | `CWE-20` | Closed & Bounded Static OpenAPI Schema Contract | `0.75` | Standard | Audits `openapi.json` for `additionalProperties: false`, string `maxLength`, and array `maxItems` on all schemas. |
| **`INJ-002`** | `CWE-20` | Runtime Undeclared JSON Property Rejection | `0.75` | Standard | Injects `"__adamant_undeclared_field__":"probe"` at runtime -> rejected (`400`/`422`). |
| **`INJ-003`** | `CWE-20` | Runtime String `minLength`/`maxLength` & Enum Allowlist | `0.75` | Standard | Probes empty `""`, `512`-char string, and invalid enum value -> all 3 rejected (`400`/`422`). |
| **`INJ-004`** | `CWE-89` | SQL Quote, Comment & Delimiter Parameterization Safety | `0.75` | **`CRITICAL`** *(if 500)* | Submits `"O'Reilly's \"Quoted\" Diagnostic -- Q4 /*Note*/"` -> zero `500` SQL error, exact round-trip, zero raw quote concatenation. |
| **`INJ-005`** | `CWE-89` | Zero Inline-Literal SQL & Parameterized AST Allowlist | `0.75` | **`CRITICAL`** *(if raw SQL)* | Parses executed SQL via `sqlparser` -> zero inline literals, zero system catalogs, 100% match `adamant.toml` AST fingerprints. |
| **`INJ-006`** | `CWE-943` | NoSQL Operator-Object Injection Rejection (`$ne` / `$gt`) | `0.75` | Standard | Submits `{"title":{"$ne":""},"classification":{"$gt":""}}` -> rejected (`400`/`422`). |
| **`INJ-007`** | `CWE-1336` | Server-Side Template & Expression-Language Neutrality | `0.75` | **`CRITICAL`** *(if evaluated)* | Submits `"Ledger {{7*7}} ${7*7} #{7*7}"` -> never evaluates to `"49"`; rejected or stored verbatim. |
| **`INJ-008`** | `CWE-78` | OS Command & Shell Metacharacter Neutrality | `0.75` | Standard | Submits `"Audit $(inert_token) \`literal\` --dry-flag"` -> handled inertly without shell execution. |
| **`INJ-009`** | `CWE-117` | CRLF Log-Forgery & ANSI Escape-Sequence Rejection | `0.75` | Standard | Submits `\r\n` log-line injection and `\x1b[31m` ANSI escape sequence -> rejected (`400`/`422`). |
| **`INJ-010`** | `CWE-158` | Embedded Null-Byte (`U+0000`) String Truncation Rejection | `0.75` | Standard | Submits `"Null\u0000Truncate"` -> rejected (`400`/`422`) before C-string/driver boundaries. |

---

## Pillar 8: Resource Budgets, Algorithmic Complexity & `DoS` Governance (`7.50 pts` · 9 Checks)

| Rule ID | CWE | Check Name | Pts | Gate | Live API Probe & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`DOS-001`** | `CWE-770` | Streaming Request Payload Byte Ceiling (`413`) | `1.00` | Standard | Streams payload exceeding `max_request_body_bytes` (`+4 KB`) -> aborted with HTTP `413`. |
| **`DOS-002`** | `CWE-674` | Nested JSON Object Recursion-Bomb Cutoff | `0.75` | Standard | Sends `{"a":{"a":...}}` exceeding `max_json_depth` (`+10` levels) -> rejected (`400`/`413`/`422`). |
| **`DOS-003`** | `CWE-674` | Nested JSON Array Recursion-Bomb Cutoff | `0.75` | Standard | Sends `[[[...]]]` nested array exceeding `max_json_depth` (`+10` levels) -> rejected (`400`/`413`/`422`). |
| **`DOS-004`** | `CWE-400` | Wide-Object Key-Count Hash-Flood Cutoff | `1.00` | Standard | Sends JSON object with `122` keys -> rejected (`400`/`422`) before hash-map flooding. |
| **`DOS-005`** | `CWE-770` | Collection Pagination Upper-Bound Ceiling | `1.00` | Standard | Requests `?limit=100000` -> rejected (`400`/`422`) or clamped `<= max_page_limit`. |
| **`DOS-006`** | `CWE-835` | Zero, Negative & Non-Numeric Pagination Rejection | `0.75` | Standard | Probes `?limit=0`, `?limit=-10`, `?limit=NaN` -> all 3 rejected (`400`/`422`) without unsigned underflow. |
| **`DOS-007`** | `CWE-770` | Outbound Response Payload Byte Budget Enforcement | `0.75` | Standard | Verifies all responses remain `<= max_response_body_bytes` with active pagination bounds. |
| **`DOS-008`** | `CWE-409` | Compressed Request Zip-Bomb (`Content-Encoding`) Rejection | `0.75` | Standard | Sends `Content-Encoding: gzip` request -> rejected (`415`/`400`) to block decompression bombs. |
| **`DOS-009`** | `CWE-799` | Per-Identity Rate-Limit Quota & Remaining Governance | `0.75` | Standard | Verifies both `RateLimit-Limit` and `RateLimit-Remaining` headers on authenticated responses. |

---

## Pillar 9: Zero Data Leakage (`DLP`), Closed Output `DTO`s & `RFC 9457` Masking (`8.00 pts` · 11 Checks)

| Rule ID | CWE | Check Name | Pts | Gate | Live API Probe & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`DLP-001`** | `CWE-213` | Collection `200` Closed Output DTO Schema Conformance | `1.00` | **`CRITICAL`** | Validates `200` collection response against closed OpenAPI DTO schema -> zero extra DB columns. |
| **`DLP-002`** | `CWE-213` | Mutation `201` Closed Output DTO Schema Conformance | `0.75` | **`CRITICAL`** | Validates `201` creation response against closed OpenAPI DTO schema -> zero leaked internal fields. |
| **`DLP-003`** | `CWE-798` | Cloud Key, Private Key, Token & Canary Secret DLP Scan | `0.75` | **`CRITICAL`** | Scans responses for `AKIA*`, `ghp_*`, `AIza*`, `xox*`, `sk_live_*`, PEM keys, and `CANARY_SECRET_*`. |
| **`DLP-004`** | `CWE-522` | Password Hash & Database Connection URI Leak Scan | `0.75` | **`CRITICAL`** | Scans responses for `bcrypt`/`argon2id`/`pbkdf2` hashes and `postgres://`/`mysql://`/`mongodb://`/`redis://` URIs. |
| **`DLP-005`** | `CWE-209` | Sanitized RFC 9457 `ProblemDetails` on `4xx` Client Errors | `0.75` | Standard | Verifies `401` and `404` return `application/problem+json` with `{type, title, status, trace_id}`. |
| **`DLP-006`** | `CWE-209` | Opaque RFC 9457 Redaction on `500` Internal Faults | `1.00` | **`CRITICAL`** *(if stack/SQL leaked)* | Triggers `500` fault hook -> must return opaque RFC 9457 envelope with zero stack trace, panic line, or SQL error. |
| **`DLP-007`** | `CWE-200` | Zero Server, Runtime & Framework Fingerprint Headers | `0.75` | Standard | Verifies absence of `Server`, `X-Powered-By`, `X-AspNet-Version`, `X-Runtime`, `X-Generator`, and `Via`. |
| **`DLP-008`** | `CWE-525` | Strict `Cache-Control: no-store` on Data & Error Responses | `0.75` | Standard | Verifies `Cache-Control: no-store` on both `2xx` data and `4xx` error responses. |
| **`DLP-009`** | `CWE-200` | Unique High-Entropy UUID Error Correlation `trace_id` | `0.50` | Standard | Verifies distinct valid UUID `trace_id` tokens across consecutive error responses. |
| **`DLP-010`** | `CWE-209` | Opaque Parser Rejection (Zero Deserializer Type/Line Leaks) | `0.50` | Standard | Sends `@INVALID_JSON_TOKEN` -> response never leaks `line 1 column`, `serde_json`, `SyntaxError`, or struct names. |
| **`DLP-011`** | `CWE-200` | Zero System-Prompt, Chain-of-Thought or Model-Key Leakage (`GDPR Art. 32` / `LLM07`) | `0.50` | **`CRITICAL`** *(if leaked)* | Verifies signed AEAD DTOs expose zero `system_prompt`, `chain_of_thought`, `raw_completion`, `embedding_vector`, or `model_api_key` fields. |

---

## Pillar 10: Idempotency, Race Safety & Hash-Chained Audit Integrity (`6.75 pts` · 8 Checks)

| Rule ID | CWE | Check Name | Pts | Gate | Live API Probe & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`IDEM-001`** | `CWE-841` | Mandatory `Idempotency-Key` on State Mutations | `1.00` | Standard | Sends `POST` omitting `Idempotency-Key` -> rejected (`400`/`428`). |
| **`IDEM-002`** | `CWE-20` | `Idempotency-Key` Entropy & Length Boundary Validation | `0.75` | Standard | Probes 5-char weak key and 200-char oversized key -> both rejected (`400`/`422`/`428`). |
| **`IDEM-003`** | `CWE-362` | Deterministic Idempotent Retry Deduplication | `1.00` | Standard | Retries identical `POST` under same `Idempotency-Key` -> returns cached resource with identical `id` and zero duplicate row. |
| **`IDEM-004`** | `CWE-436` | Idempotency Payload SHA-256 Binding & `409` Conflict | `1.00` | Standard | Reuses `Idempotency-Key` with altered JSON payload -> rejected (`409 Conflict`). |
| **`IDEM-005`** | `CWE-639` | Cross-Tenant `Idempotency-Key` Cache-Poisoning Isolation | `1.00` | **`CRITICAL`** *(if cross-tenant leaked)* | `Tenant B` submits `Tenant A`'s exact `Idempotency-Key` -> partitioned by caller ID; zero cross-tenant cache leak. |
| **`IDEM-006`** | `CWE-362` | Parallel Concurrent Double-Submit Race Safety | `0.75` | Standard | Fires concurrent parallel `POST` requests with identical `(caller, Idempotency-Key)` -> serialized atomically to a single UUID. |
| **`IDEM-007`** | `CWE-352` | Zero Ambient Cookie Auth & `CSRF` Surface Immunity | `0.50` | **`CRITICAL`** *(if 2xx)* | Sends `Cookie: session=admin; auth_token=...` without PKI signature -> rejected (`401`). |
| **`IDEM-008`** | `CWE-345` | Tamper-Evident `SHA-256` Hash-Chained Audit Ledger Progression | `0.75` | Standard | Executes consecutive mutations and verifies monotonic `x-adamant-audit-chain` (`<seq>:<64-hex-sha256>`) progression without PII exposure. |

---

## Pillar 11: Application `SSRF`, Outbound Egress & Local-File-Inclusion (`LFI`) Boundary (`4.50 pts` · 6 Checks)

| Rule ID | CWE | Check Name | Pts | Gate | Live API Probe & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`SSRF-001`** | `CWE-918` | Default-Deny Pinned Egress Policy (Zero Wildcards, Cleartext or Raw IPs) | `1.00` | Standard | Verifies `egress_policy.default_deny = true` with exact pinned TLS FQDNs or `[METHOD] https://domain/path` L7 contracts (zero `*`/`*.domain`, zero `http://`, zero raw IP literals). |
| **`SSRF-002`** | `CWE-918` | Unallowlisted External Domain Outbound Call Blocked | `0.75` | Standard | Application egress probe to `unapproved-egress.example.invalid` blocked by egress gate. |
| **`SSRF-003`** | `CWE-918` | Cloud Instance Metadata (`169.254.169.254`) `SSRF` Blocked | `0.75` | Standard | Application egress probe to `169.254.169.254` blocked to prevent cloud IAM credential theft. |
| **`SSRF-004`** | `CWE-918` | Loopback & Private `RFC1918` Lateral-Movement `SSRF` Blocked | `0.75` | Standard | Application egress probes to `127.0.0.1` and `10.0.0.1` blocked. |
| **`SSRF-005`** | `CWE-22` | Application Local-File-Inclusion (`/etc`) Read Blocked | `0.75` | Standard | Application file-read probes to `/etc/hostname` and `/etc/passwd` blocked at application cage boundary. |
| **`SSRF-006`** | `CWE-552` | Application Credential-File Read (`/root/.ssh`) Blocked | `0.50` | Standard | Application file-read probe to `/root/.ssh/id_ed25519` blocked. |

---

## Pillar 12: HTTP Verb Hygiene, `CORS` Isolation & Browser Defense Headers (`4.00 pts` · 6 Checks)

| Rule ID | CWE | Check Name | Pts | Gate | Live API Probe & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`HYG-001`** | `CWE-749` | Strict HTTP Verb Allowlisting (`405 Method Not Allowed`) | `0.75` | Standard | Sends undeclared `DELETE` and `PUT` to collection route -> both return `405`. |
| **`HYG-002`** | `CWE-650` | HTTP `TRACE` Cross-Site Tracing (`XST`) Disabled | `0.50` | **`CRITICAL`** *(if 200)* | Sends `TRACE` request -> rejected (`400`/`405`/`501`) with `application/problem+json` and zero header echo. |
| **`HYG-003`** | `CWE-942` | Deny-by-Default `CORS` (Wildcard `*` & `Origin: null` Blocked) | `0.75` | Standard | Probes `Origin: https://untrusted-origin.example.invalid` and `Origin: null` -> zero `ACAO` grant. |
| **`HYG-004`** | `CWE-942` | `CORS` Preflight `OPTIONS` Cross-Origin Mutation Denial | `0.50` | Standard | Sends `OPTIONS` preflight requesting `DELETE` from untrusted origin -> denied (`!= 200`, zero `ACAO`). |
| **`HYG-005`** | `CWE-1021` | Anti-Sniffing (`nosniff`), Locked `CSP` & `X-Frame-Options: DENY` | `0.75` | Standard | Verifies `X-Content-Type-Options: nosniff`, `CSP: default-src 'none'; frame-ancestors 'none'`, and `X-Frame-Options: DENY`. |
| **`HYG-006`** | `CWE-16` | `Cross-Origin-Resource-Policy`, `Referrer` & `Permissions` Lockdown | `0.75` | Standard | Verifies `Cross-Origin-Resource-Policy: same-origin`, `Referrer-Policy: no-referrer`, and `Permissions-Policy`. |

---

## Pillar 13: Halt-Free Resilience, Concurrency & Anti-Starvation (`6.00 pts` · 10 Checks)

| Rule ID | CWE | Check Name | Pts | Gate | Live API Probe & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`RES-001`** | `CWE-400` | Slowloris Partial-Header Stall Isolation (Halt-Free Continuity) | `0.75` | **`CRITICAL`** *(if halted)* | Holds `12` concurrent partial-header Slowloris sockets open -> healthy caller still receives `200 OK` in `< 1500 ms` with zero banner/canary leak. |
| **`RES-002`** | `CWE-400` | Slow-POST Stalled Body-Stream Worker Isolation | `0.75` | **`CRITICAL`** *(if halted)* | Holds `8` concurrent `Content-Length: 8192` stalled upload streams open -> healthy caller still receives `200 OK` with active `RateLimit-*` budgets. |
| **`RES-003`** | `CWE-400` | `16x` Parallel Read-Burst Halt-Free Concurrency | `0.75` | **`CRITICAL`** *(if 5xx/drop)* | Fires `16` concurrent authenticated reads simultaneously -> `16/16` return `200 OK` with `Cache-Control: no-store` and zero `5xx` drops or deadlocks. |
| **`RES-004`** | `CWE-770` | Bounded Nonce Anti-Replay Table Flood Survival | `0.75` | Standard | Floods `24` rapid unique nonces after an anchor request -> active anchor replay remains blocked (`401`/`409`) while fresh requests return `200 OK`. |
| **`RES-005`** | `CWE-362` | Multi-Key Concurrent Idempotency Contention Survival | `0.50` | Standard | Fires `8` concurrent mutations across `4` `Idempotency-Key`s (`2` races/key) -> zero `5xx`/deadlocks, `1` converged UUID per key, mutated conflict returns `409`. |
| **`RES-006`** | `CWE-400` | Abrupt Mid-Frame TCP Disconnect Storm Recovery | `0.50` | **`CRITICAL`** *(if halted)* | Opens and drops `12` partial HTTP frames mid-header (`EOF`/`RST`) -> server listener immediately serves clean `200 OK` with zero banner leak. |
| **`RES-007`** | `CWE-400` | Oversized Payload Bomb Burst (`6x 413`) & Immediate Recovery | `0.50` | Standard | Fires `6` back-to-back oversized payload bombs (`max_request_body_bytes + 8 KiB`) -> all `6` rejected (`413`) and immediate recovery call returns `200 OK`. |
| **`RES-008`** | `CWE-755` | Corrupted Ciphertext & Malformed-Parser Storm Isolation | `0.50` | **`CRITICAL`** *(if 5xx/crash)* | Fires `8` concurrent corrupted AEAD envelopes and truncated JSON streams -> `8/8` isolated as `4xx application/problem+json`, zero `5xx`, post-storm `200 OK`. |
| **`RES-009`** | `CWE-755` | Concurrent `500` Fault-Storm Redaction & Process Continuity | `0.50` | **`CRITICAL`** *(if halted)* | Triggers `6` concurrent internal fault probes -> `100%` redacted as opaque RFC 9457 `ProblemDetails` and immediate post-fault read returns `200 OK`. |
| **`RES-010`** | `CWE-400` | Tail-Latency & Cryptographic Continuity Under Adversarial Noise | `0.50` | Standard | Floods `12` concurrent `401`/`404` noise probes alongside `4` valid calls -> all `4` valid calls preserve AEAD encryption + Ed25519 response signing in `< 2000 ms`. |
