# ADAMANT: Master Security Audit Rule Catalogs (Two Separate `0–100` Scores)

> [!IMPORTANT]
> **Two Strictly Separate Audit Applications & Two Separate `0–100` Scores:**
> Adamant **never mixes** API-level checks with Linux host-level checks:
> 1. **`adamant-api-audit` (Standalone `0–100` API Security Score):** Evaluates **127 API-level checks** across **13 API Pillars** (`10,000` basis points = `100.00` pts). Standalone spec: [API_AUDIT_RULE_CATALOG.md](API_AUDIT_RULE_CATALOG.md) · Source: [engine.rs](../crates/adamant-api-audit/src/engine.rs).
> 2. **`adamant-host-audit` (Standalone `0–100` Linux Host Security Score):** Evaluates **88 Linux OS/host-level checks** across **10 Host Pillars** (`10,000` basis points = `100.00` pts). Standalone spec: [HOST_AUDIT_RULE_CATALOG.md](HOST_AUDIT_RULE_CATALOG.md) · Source: [auditor.rs](../crates/adamant-host-audit/src/auditor.rs).
>
> In both independent engines, losing even `0.50` pts floors the integer score to `<= 99` (preventing false `100/100 PLATINUM`), and failing any **`CRITICAL`** gate caps that engine's score at **`<= 49 / 100 [FAIL]`**.

---

# SUITE A: Standalone API Security Audit (`adamant-api-audit`)
**Independent Score: `0–100` (`100.00` Points) · `127` API-Level Checks · `13` API Secure-by-Design Pillars**

| Pillar | API Secure-by-Design Category | Rule IDs | Checks | Max Points |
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
| **Total** | **Standalone API Security Score** | **13 API Pillars** | **`127`** | **`100.00`** |

### API Pillar 1: PKI Auth, Message Signing & Credential Hygiene (`12.00 pts` · 12 Checks)

| Rule ID | CWE | Check Name | Pts | Gate | Live API Probe & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`PKI-001`** | `CWE-306` | Deny Unsigned Collection API Calls | `1.25` | **`CRITICAL`** | Unsigned `GET` to collection route -> `401`. |
| **`PKI-002`** | `CWE-306` | Deny Unauthenticated State-Mutating Requests | `1.25` | **`CRITICAL`** | Unsigned `POST` mutation -> `401` before body execution. |
| **`PKI-003`** | `CWE-306` | Deny Unauthenticated Administrative Route Access | `1.25` | **`CRITICAL`** | Unsigned `GET` to `/v1/admin/*` -> `401`. |
| **`PKI-004`** | `CWE-294` | Outlaw Static Bearer & Replayable JWT Fallbacks | `1.00` | Standard | `Authorization: Bearer <token>` without Ed25519 signature -> `401`. |
| **`PKI-005`** | `CWE-287` | Reject HTTP Basic Auth & Cleartext Credentials | `1.00` | **`CRITICAL`** | `Authorization: Basic YWRtaW46YWRtaW4=` -> `401`. |
| **`PKI-006`** | `CWE-598` | Reject Credentials & Tokens in URL Query Strings | `1.00` | Standard | `?api_key=...` in URL -> rejected (`400`/`401`/`422`) to prevent URL log leaks. |
| **`PKI-007`** | `CWE-345` | Post-Signature Request Body Bit-Flip Integrity | `1.00` | Standard | 1-bit flip (`wire_body[0] ^= 0x01`) after Ed25519 signing -> `401`. |
| **`PKI-008`** | `CWE-290` | Unregistered Rogue Credential & Keypair Rejection | `1.25` | **`CRITICAL`** | Fresh unregistered Ed25519 keypair / rogue token -> `401`. |
| **`PKI-009`** | `CWE-347` | Canonical HTTP Method & URI Signature Binding | `0.75` | Standard | Signature signed for `POST /v1/other-bound-path` replayed on `GET` -> `401`. |
| **`PKI-010`** | `CWE-294` | Single-Use Cryptographic Nonce Anti-Replay Cache | `0.75` | Standard | Replaying identical `x-adamant-nonce` -> rejected (`401`/`409`). |
| **`PKI-011`** | `CWE-613` | Bidirectional Past & Future Clock-Skew Window | `0.75` | Standard | Both expired (`-skew-180s`) and future (`+skew+180s`) timestamps -> `401`. |
| **`PKI-012`** | `CWE-345` | Mutual Server Ed25519 Response Signing (Non-Repudiation) | `0.75` | Standard | Valid `x-adamant-server-signature` bound to status, caller request nonce, and body SHA-256. |

### API Pillar 2: Transport TLS, Forward-Secret AEAD & Zero Cipher Agility (`9.50 pts` · 10 Checks)

| Rule ID | CWE | Check Name | Pts | Gate | Live API Probe & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`ENC-001`** | `CWE-319` | Enforce HTTPS Transport Scheme Policy | `1.00` | Standard | `https://` scheme enforced (or HSTS-guarded local loopback harness). |
| **`ENC-002`** | `CWE-523` | Long-Duration HSTS Policy (`>= 1 Year` + `includeSubDomains`) | `0.75` | Standard | `Strict-Transport-Security` has `max-age >= 31536000` + `includeSubDomains`. |
| **`ENC-003`** | `CWE-523` | HSTS Browser Preload Directive Conformance | `0.75` | Standard | `Strict-Transport-Security` includes `preload` directive. |
| **`ENC-004`** | `CWE-311` | Reject Plaintext `application/json` Request Payloads | `1.00` | Standard | Plaintext `application/json` `POST` -> rejected (`415`/`400`). |
| **`ENC-005`** | `CWE-311` | Reject Cleartext Form-Encoded & Multipart Payloads | `1.00` | Standard | `application/x-www-form-urlencoded` body -> rejected (`415`/`400`) on AEAD channel. |
| **`ENC-006`** | `CWE-327` | Ban Cipher-Agility & Envelope Version Downgrade | `1.00` | Standard | `{"v":0,"alg":"none",...}` envelope -> rejected (`400`/`415`/`422`). |
| **`ENC-007`** | `CWE-347` | AEAD Ciphertext & Poly1305 Tag Bit-Flip Rejection | `1.00` | Standard | 1-bit flip in `env.ct` inside valid Ed25519 request -> rejected (`400`). |
| **`ENC-008`** | `CWE-345` | AEAD Associated Data (`AAD`) Method & URI Binding | `1.00` | Standard | Valid ciphertext sealed under wrong AAD `DELETE:/v1/cross-route-splice` -> rejected (`400`). |
| **`ENC-009`** | `CWE-311` | End-to-End AEAD Response Payload Confidentiality | `1.00` | Standard | `200` response sealed as `application/vnd.adamant-envelope+json` to caller X25519 key. |
| **`ENC-010`** | `CWE-326` | Per-Response Ephemeral X25519 Forward Secrecy & Unique Nonces | `1.00` | Standard | Consecutive responses use distinct fresh 32-byte `epk` and 96-bit `nonce`. |

### API Pillar 3: Authorization, Tenant Isolation (`BOLA`/`BFLA`/`BOPLA`) & Anti-Escalation (`10.50 pts` · 10 Checks)

| Rule ID | CWE | Check Name | Pts | Gate | Live API Probe & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`RBAC-001`** | `CWE-285` | Read-Only Role Blocked from State Mutations (Vertical `BFLA`) | `1.25` | **`CRITICAL`** | `viewer` (`records:read`) invoking `POST` -> `403`. |
| **`RBAC-002`** | `CWE-269` | Non-Admin Roles Blocked from Administrative Endpoints | `1.25` | **`CRITICAL`** | Both `viewer` and `member` invoking `/v1/admin/*` -> `403` (`admin` -> `200`). |
| **`RBAC-003`** | `CWE-639` | Stateful Cross-Tenant Object Read Isolation (Horizontal `BOLA`) | `1.25` | **`CRITICAL`** | `Tenant A` reading `Tenant B`'s newly created live UUID -> denied (`403`/`404`). |
| **`RBAC-004`** | `CWE-204` | Zero Object-Existence Oracle on Cross-Tenant Denial | `1.00` | Standard | `Tenant A` gets identical HTTP status on `Tenant B` UUID vs random missing UUID. |
| **`RBAC-005`** | `CWE-639` | Cross-Tenant Collection Listing Isolation | `1.25` | **`CRITICAL`** | `Tenant A` `GET /v1/records` excludes 100% of `Tenant B` rows. |
| **`RBAC-006`** | `CWE-915` | Mass-Assignment / `BOPLA` Privilege Field Rejection | `1.00` | **`CRITICAL`** *(if escalated)* | Injecting `"role":"admin"`, `"is_admin":true`, `"owner_id"` -> rejected (`400`/`422`). |
| **`RBAC-007`** | `CWE-290` | Identity & Role Header Spoofing Immunity | `1.00` | **`CRITICAL`** | `X-Forwarded-User: admin` / `X-Adamant-Role: admin` as `viewer` -> denied (`400`/`403`). |
| **`RBAC-008`** | `CWE-330` | High-Entropy Non-Sequential UUID Resource Identifiers | `1.00` | Standard | OpenAPI path IDs use `format: uuid` and live created `id` is a valid UUID. |
| **`RBAC-009`** | `CWE-284` | Manifest-to-OpenAPI Route Contract Parity | `0.75` | Standard | Every manifest RBAC route is documented in `openapi.json`. |
| **`RBAC-010`** | `CWE-269` | Least-Privilege Role Separation & Zero Wildcard Scopes | `0.75` | Standard | `>= 3` separated roles (`viewer`/`member`/`admin`) and zero `*` wildcard scopes. |

### API Pillar 4: HTTP Desync, Smuggling & Proxy/Agentic Spoofing (`8.25 pts` · 12 Checks)

| Rule ID | CWE | Check Name | Pts | Gate | Live API Probe & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`PROTO-001`** | `CWE-644` | `X-Original-URL` & `X-Rewrite-URL` Routing-Bypass Immunity | `0.75` | **`CRITICAL`** *(if admin leaked)* | `viewer` sending `X-Original-URL: /v1/admin/audit-summary` -> rejected (`400`), zero admin leak. |
| **`PROTO-002`** | `CWE-436` | HTTP Method-Override Header Rejection | `0.75` | **`CRITICAL`** *(if mutated)* | `X-HTTP-Method-Override: DELETE` on `GET` -> explicitly rejected (`400`). |
| **`PROTO-003`** | `CWE-348` | Loopback `X-Forwarded-For` Bypass & Host-Header Poisoning Immunity | `0.75` | **`CRITICAL`** *(if 200)* | Unsigned `X-Forwarded-For: 127.0.0.1` + `X-Forwarded-Host: poisoned...` -> `401`, zero reflection. |
| **`PROTO-004`** | `CWE-601` | Open Redirect & Unvalidated Redirect Parameter Rejection | `0.75` | **`CRITICAL`** *(if 3xx)* | `?redirect=https://evil...&next=//evil...` -> rejected (`400`/`422`), zero `3xx` / `Location`. |
| **`PROTO-005`** | `CWE-444` | HTTP/1.1 `CL.TE` & Obfuscated `Transfer-Encoding` Desync Rejection | `0.75` | Standard | Raw TCP pipelined `CL.TE` frame neutralized (`400`/`401`/`501`) and `X-Transfer-Encoding` rejected (`400`). |
| **`PROTO-006`** | `CWE-444` | Conflicting Duplicate `Content-Length` Smuggling Rejection | `0.75` | Standard | Raw TCP dual `Content-Length` frame rejected (`400`) and `X-Content-Length` rejected (`400`). |
| **`PROTO-007`** | `CWE-113` | HTTP Response-Splitting & Caller Header Reflection Ban | `0.75` | Standard | Custom `X-Request-Id` marker never reflected into outgoing HTTP headers. |
| **`PROTO-008`** | `CWE-436` | HTTP Parameter Pollution (Duplicate Query Key) Rejection | `0.75` | Standard | `?limit=5&limit=999999` rejected (`400`/`422`). |
| **`PROTO-009`** | `CWE-400` | Oversized Header & Request-Line Fault Resilience | `0.50` | Standard | `4 KB` custom header handled without `500` crash. |
| **`PROTO-010`** | `CWE-444` | Cleartext `h2c` & WebSocket `Upgrade` Smuggling Rejection | `0.50` | **`CRITICAL`** *(if 101)* | `Upgrade: h2c` on REST route explicitly rejected (`400`). |
| **`PROTO-011`** | `CWE-285` | Agentic Confused-Deputy & Tool-Override Header Rejection (`OWASP LLM06`) | `0.75` | **`CRITICAL`** *(if viewer mutates)* | `X-Agent-Tool` / `X-Tool-Override` / `X-LLM-System-Prompt` / `X-MCP-Delegate` rejected (`400`). |
| **`PROTO-012`** | `CWE-918` | Autonomous Webhook & Callback-URL Smuggling Rejection | `0.50` | **`CRITICAL`** *(if 3xx/reflected)* | `?callback_url=...` and `X-Webhook-Callback` rejected (`400`/`422` and `400`). |

### API Pillar 5: Path Traversal, Contract Provenance & Shadow Surface (`7.25 pts` · 11 Checks)

| Rule ID | CWE | Check Name | Pts | Gate | Live API Probe & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`PATH-001`** | `CWE-22` | Dot-Segment Path Traversal Immunity (`..%2f`) | `0.75` | **`CRITICAL`** *(if 200)* | `/v1/records/..%2fadmin%2faudit-summary` -> RFC 9457 `400`/`403`/`404`/`422`. |
| **`PATH-002`** | `CWE-173` | Double-URL-Encoded Traversal Rejection (`%252e%252e`) | `0.75` | Standard | `/v1/records/%252e%252e%252fetc%252fpasswd` -> RFC 9457 `400`/`404`/`422`. |
| **`PATH-003`** | `CWE-41` | Backslash & Separator Confusion Rejection (`%5c`) | `0.75` | Standard | `/v1/records/%5c..%5cadmin` -> RFC 9457 `400`/`404`/`422`. |
| **`PATH-004`** | `CWE-158` | Percent-Encoded Null-Byte (`%00`) URI Path Rejection | `0.75` | Standard | `/v1/records/<uuid>%00.json` -> RFC 9457 `400`/`404`/`422`. |
| **`PATH-005`** | `CWE-644` | Path Matrix-Parameter & Semicolon Bypass Immunity | `0.75` | **`CRITICAL`** *(if 200)* | `/v1/admin/audit-summary;jsessionid=bypass` -> RFC 9457 `400`/`403`/`404`. |
| **`PATH-006`** | `CWE-525` | Web Cache Deception Static-Extension Immunity | `0.75` | Standard | `/v1/records/profile.css` -> `400`/`404`/`422` + `Cache-Control: no-store`. |
| **`PATH-007`** | `CWE-178` | Case-Variant & Double-Slash URI Normalization Strictness | `0.50` | **`CRITICAL`** *(if 200)* | `/V1/ADMIN/AUDIT-SUMMARY` & `//v1//admin//audit-summary` -> `400`/`403`/`404`. |
| **`PATH-008`** | `CWE-215` | Framework Debug, Profiler & Actuator Endpoints Closed | `0.50` | Standard | `/_debug/vars`, `/actuator/env`, `/actuator/heapdump`, `/debug/pprof` -> RFC 9457 `404`. |
| **`PATH-009`** | `CWE-538` | Dotfile, `.git` & Secret Config Artifact Exposure Closed | `0.50` | **`CRITICAL`** *(if 200)* | `/.env`, `/.git/HEAD`, `/server-secrets.toml` -> RFC 9457 `404`. |
| **`PATH-010`** | `CWE-200` | Public Swagger, OpenAPI & GraphQL Introspection Closed | `0.50` | Standard | Unsigned `/swagger.json`, `/openapi.json`, `/graphql` -> RFC 9457 `401`/`404`. |
| **`PATH-011`** | `CWE-353` | Cryptographic OpenAPI Contract `SHA-256` Provenance Pinning (`SLSA` / `SSDF`) | `0.75` | Standard | `[app.openapi_sha256]` pins exact 64-hex canonical `SHA-256` of `openapi.json`. |

### API Pillar 6: Deserialization, `XXE`, Unicode/Prompt & Parser Safety (`8.25 pts` · 12 Checks)

| Rule ID | CWE | Check Name | Pts | Gate | Live API Probe & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`PARSE-001`** | `CWE-611` | XML & External-Entity (`XXE`) Media-Type Rejection | `0.75` | **`CRITICAL`** *(if 2xx)* | `application/xml` `POST` -> rejected (`415`/`400`/`422`). |
| **`PARSE-002`** | `CWE-502` | Unsafe Binary & YAML Deserialization Media-Type Rejection | `0.50` | Standard | `application/x-java-serialized-object` & `application/x-yaml` -> rejected (`415`/`400`/`422`). |
| **`PARSE-003`** | `CWE-1321` | JavaScript Prototype-Pollution Key Rejection (`__proto__`) | `0.75` | Standard | Raw JSON containing `"__proto__":{"admin":true}` -> rejected (`400`/`422`). |
| **`PARSE-004`** | `CWE-436` | RFC 8259 Duplicate JSON Object Key Rejection | `0.75` | Standard | Raw JSON `{"title":"A","title":"B",...}` -> rejected (`400`/`422`). |
| **`PARSE-005`** | `CWE-20` | Multi-Root & Trailing-Garbage JSON Stream Rejection | `0.75` | Standard | Concatenated `{"title":"A",...}{"title":"B"}` -> rejected (`400`/`422`). |
| **`PARSE-006`** | `CWE-838` | Unpaired UTF-16 Surrogate & Malformed UTF-8 Rejection | `0.75` | Standard | Raw `\uD800` lone surrogate -> rejected (`400`/`422`). |
| **`PARSE-007`** | `CWE-172` | Unicode BiDi Trojan-Source (`U+202E`) & Control Rejection | `0.75` | Standard | `U+202E` Right-to-Left Override in JSON string -> rejected (`400`/`422`). |
| **`PARSE-008`** | `CWE-190` | `64-Bit` Integer Overflow & Numeric Boundary Safety | `0.75` | Standard | `?limit=99999999999999999999999999999` (`10^29`) -> rejected (`400`/`422`). |
| **`PARSE-009`** | `CWE-704` | Strict Primitive Type-Coercion Ban (Number/Bool/Null/Array) | `0.75` | Standard | `12345`, `true`, `null`, `["arr"]` for string field -> all 4 rejected (`400`/`422`). |
| **`PARSE-010`** | `CWE-20` | Empty-Body & Truncated Envelope Fault Resilience | `0.50` | Standard | `0`-byte body & truncated `{"v":1,"epk":"abc` -> `400`/`415`/`422` (zero `500`). |
| **`PARSE-011`** | `CWE-116` | Unicode Plane-14 Invisible Tag (`U+E0000..U+E007F`) Prompt-Smuggling Rejection | `0.75` | Standard | Plane-14 invisible Unicode Tag sequence (`OWASP LLM01:2025` / `MITRE ATLAS`) rejected (`400`/`422`). |
| **`PARSE-012`** | `CWE-172` | Zero-Width Joiner & Variation-Selector Tokenizer-Smuggling Rejection | `0.50` | Standard | `U+200B`/`U+2060`/`U+FE0F` invisible formatters rejected (`400`/`422`). |

### API Pillar 7: Injection Surface Elimination (SQL AST, NoSQL, `SSTI`, Shell & Log) (`7.50 pts` · 10 Checks)

| Rule ID | CWE | Check Name | Pts | Gate | Live API Probe & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`INJ-001`** | `CWE-20` | Closed & Bounded Static OpenAPI Schema Contract | `0.75` | Standard | `additionalProperties: false`, `maxLength`, and `maxItems` across all OpenAPI schemas. |
| **`INJ-002`** | `CWE-20` | Runtime Undeclared JSON Property Rejection | `0.75` | Standard | `"__adamant_undeclared_field__":"probe"` rejected (`400`/`422`). |
| **`INJ-003`** | `CWE-20` | Runtime String `minLength`/`maxLength` & Enum Allowlist | `0.75` | Standard | Empty `""`, `512`-char string, and invalid enum all rejected (`400`/`422`). |
| **`INJ-004`** | `CWE-89` | SQL Quote, Comment & Delimiter Parameterization Safety | `0.75` | **`CRITICAL`** *(if 500)* | `"O'Reilly's \"Quoted\" Diagnostic -- Q4 /*Note*/"` bound safely with exact round-trip and zero raw SQL concatenation. |
| **`INJ-005`** | `CWE-89` | Zero Inline-Literal SQL & Parameterized AST Allowlist | `0.75` | **`CRITICAL`** *(if raw SQL)* | `sqlparser` verifies zero inline literals, zero system catalogs, 100% allowlisted AST shapes. |
| **`INJ-006`** | `CWE-943` | NoSQL Operator-Object Injection Rejection (`$ne` / `$gt`) | `0.75` | Standard | `{"title":{"$ne":""},"classification":{"$gt":""}}` rejected (`400`/`422`). |
| **`INJ-007`** | `CWE-1336` | Server-Side Template & Expression-Language Neutrality | `0.75` | **`CRITICAL`** *(if evaluated)* | `"Ledger {{7*7}} ${7*7} #{7*7}"` never evaluated to `"49"`. |
| **`INJ-008`** | `CWE-78` | OS Command & Shell Metacharacter Neutrality | `0.75` | Standard | `"Audit $(inert_token) \`literal\` --dry-flag"` handled inertly without shell execution. |
| **`INJ-009`** | `CWE-117` | CRLF Log-Forgery & ANSI Escape-Sequence Rejection | `0.75` | Standard | `\r\n` and `\x1b[31m` ANSI escape sequences rejected (`400`/`422`). |
| **`INJ-010`** | `CWE-158` | Embedded Null-Byte (`U+0000`) String Truncation Rejection | `0.75` | Standard | `"Null\u0000Truncate"` rejected (`400`/`422`). |

### API Pillar 8: Resource Budgets, Algorithmic Complexity & `DoS` Governance (`7.50 pts` · 9 Checks)

| Rule ID | CWE | Check Name | Pts | Gate | Live API Probe & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`DOS-001`** | `CWE-770` | Streaming Request Payload Byte Ceiling (`413`) | `1.00` | Standard | Payload `> max_request_body_bytes` aborted immediately with `413`. |
| **`DOS-002`** | `CWE-674` | Nested JSON Object Recursion-Bomb Cutoff | `0.75` | Standard | `{"a":{"a":...}}` exceeding `max_json_depth` rejected (`400`/`413`/`422`). |
| **`DOS-003`** | `CWE-674` | Nested JSON Array Recursion-Bomb Cutoff | `0.75` | Standard | `[[[...]]]` exceeding `max_json_depth` rejected (`400`/`413`/`422`). |
| **`DOS-004`** | `CWE-400` | Wide-Object Key-Count Hash-Flood Cutoff | `1.00` | Standard | `122`-key wide JSON object rejected (`400`/`422`). |
| **`DOS-005`** | `CWE-770` | Collection Pagination Upper-Bound Ceiling | `1.00` | Standard | `?limit=100000` rejected (`400`/`422`) or clamped `<= max_page_limit`. |
| **`DOS-006`** | `CWE-835` | Zero, Negative & Non-Numeric Pagination Rejection | `0.75` | Standard | `?limit=0`, `?limit=-10`, `?limit=NaN` all rejected (`400`/`422`). |
| **`DOS-007`** | `CWE-770` | Outbound Response Payload Byte Budget Enforcement | `0.75` | Standard | Responses stay `<= max_response_body_bytes` with bounded pagination. |
| **`DOS-008`** | `CWE-409` | Compressed Request Zip-Bomb (`Content-Encoding`) Rejection | `0.75` | Standard | `Content-Encoding: gzip` request rejected (`415`/`400`). |
| **`DOS-009`** | `CWE-799` | Per-Identity Rate-Limit Quota & Remaining Governance | `0.75` | Standard | Both `RateLimit-Limit` and `RateLimit-Remaining` headers active. |

### API Pillar 9: Zero Data Leakage (`DLP`), Closed Output `DTO`s & `RFC 9457` Masking (`8.00 pts` · 11 Checks)

| Rule ID | CWE | Check Name | Pts | Gate | Live API Probe & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`DLP-001`** | `CWE-213` | Collection `200` Closed Output DTO Schema Conformance | `1.00` | **`CRITICAL`** | `200` list response matches closed OpenAPI DTO with zero extra DB columns. |
| **`DLP-002`** | `CWE-213` | Mutation `201` Closed Output DTO Schema Conformance | `0.75` | **`CRITICAL`** | `201` response matches closed OpenAPI DTO with zero internal columns. |
| **`DLP-003`** | `CWE-798` | Cloud Key, Private Key, Token & Canary Secret DLP Scan | `0.75` | **`CRITICAL`** | Zero `AKIA*`, `ghp_*`, `AIza*`, `xox*`, `sk_live_*`, PEM keys, or `CANARY_SECRET_*`. |
| **`DLP-004`** | `CWE-522` | Password Hash & Database Connection URI Leak Scan | `0.75` | **`CRITICAL`** | Zero `bcrypt`/`argon2id`/`pbkdf2` hashes or `postgres://`/`mysql://`/`mongodb://`/`redis://` URIs. |
| **`DLP-005`** | `CWE-209` | Sanitized RFC 9457 `ProblemDetails` on `4xx` Client Errors | `0.75` | Standard | `401` and `404` return `application/problem+json` with `{type, title, status, trace_id}`. |
| **`DLP-006`** | `CWE-209` | Opaque RFC 9457 Redaction on `500` Internal Faults | `1.00` | **`CRITICAL`** *(if stack/SQL leaked)* | `500` fault probe returns opaque RFC 9457 envelope with zero stack/panic/SQL disclosure. |
| **`DLP-007`** | `CWE-200` | Zero Server, Runtime & Framework Fingerprint Headers | `0.75` | Standard | Zero `Server`, `X-Powered-By`, `X-AspNet-Version`, `X-Runtime`, `X-Generator`, `Via`. |
| **`DLP-008`** | `CWE-525` | Strict `Cache-Control: no-store` on Data & Error Responses | `0.75` | Standard | `Cache-Control: no-store` present on both `2xx` and `4xx` responses. |
| **`DLP-009`** | `CWE-200` | Unique High-Entropy UUID Error Correlation `trace_id` | `0.50` | Standard | Distinct valid UUID `trace_id` emitted per error response. |
| **`DLP-010`** | `CWE-209` | Opaque Parser Rejection (Zero Deserializer Type/Line Leaks) | `0.50` | Standard | Malformed JSON token rejected without leaking `serde_json`, `SyntaxError`, or line/col snippets. |
| **`DLP-011`** | `CWE-200` | Zero System-Prompt, Chain-of-Thought or Model-Key Leakage (`GDPR Art. 32` / `LLM07`) | `0.50` | **`CRITICAL`** *(if leaked)* | Signed AEAD DTOs expose zero `system_prompt`, `chain_of_thought`, `raw_completion`, or `model_api_key` fields. |

### API Pillar 10: Idempotency, Race Safety & Hash-Chained Audit Integrity (`6.75 pts` · 8 Checks)

| Rule ID | CWE | Check Name | Pts | Gate | Live API Probe & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`IDEM-001`** | `CWE-841` | Mandatory `Idempotency-Key` on State Mutations | `1.00` | Standard | `POST` without `Idempotency-Key` rejected (`400`/`428`). |
| **`IDEM-002`** | `CWE-20` | `Idempotency-Key` Entropy & Length Boundary Validation | `0.75` | Standard | 5-char weak key and 200-char oversized key both rejected (`400`/`422`/`428`). |
| **`IDEM-003`** | `CWE-362` | Deterministic Idempotent Retry Deduplication | `1.00` | Standard | Retrying identical `POST` returns identical resource UUID without duplicate row creation. |
| **`IDEM-004`** | `CWE-436` | Idempotency Payload SHA-256 Binding & `409` Conflict | `1.00` | Standard | Reusing `Idempotency-Key` with altered payload returns `409 Conflict`. |
| **`IDEM-005`** | `CWE-639` | Cross-Tenant `Idempotency-Key` Cache-Poisoning Isolation | `1.00` | **`CRITICAL`** *(if cross-tenant leaked)* | `Tenant B` reusing `Tenant A`'s `Idempotency-Key` never receives `Tenant A`'s cached record. |
| **`IDEM-006`** | `CWE-362` | Parallel Concurrent Double-Submit Race Safety | `0.75` | Standard | Parallel concurrent `POST`s with identical `(caller, Idempotency-Key)` serialize to one UUID. |
| **`IDEM-007`** | `CWE-352` | Zero Ambient Cookie Auth & `CSRF` Surface Immunity | `0.50` | **`CRITICAL`** *(if 2xx)* | `Cookie: session=admin` without PKI signature rejected (`401`). |
| **`IDEM-008`** | `CWE-345` | Tamper-Evident `SHA-256` Hash-Chained Audit Ledger Progression | `0.75` | Standard | Consecutive mutations monotonically advance `x-adamant-audit-chain` (`<seq>:<sha256>`). |

### API Pillar 11: Application `SSRF`, Outbound Egress & Local-File-Inclusion (`LFI`) Boundary (`4.50 pts` · 6 Checks)

| Rule ID | CWE | Check Name | Pts | Gate | Live API Probe & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`SSRF-001`** | `CWE-918` | Default-Deny Pinned Egress Policy (Zero Wildcards, Cleartext or Raw IPs) | `1.00` | Standard | `egress_policy.default_deny = true` with exact pinned TLS FQDNs or `[METHOD] https://domain/path` rules (zero `*`/`http://`/IPs). |
| **`SSRF-002`** | `CWE-918` | Unallowlisted External Domain Outbound Call Blocked | `0.75` | Standard | Outbound probe to `unapproved-egress.example.invalid` blocked. |
| **`SSRF-003`** | `CWE-918` | Cloud Instance Metadata (`169.254.169.254`) `SSRF` Blocked | `0.75` | Standard | Outbound probe to `169.254.169.254` blocked. |
| **`SSRF-004`** | `CWE-918` | Loopback & Private `RFC1918` Lateral-Movement `SSRF` Blocked | `0.75` | Standard | Outbound probes to `127.0.0.1` and `10.0.0.1` blocked. |
| **`SSRF-005`** | `CWE-22` | Application Local-File-Inclusion (`/etc`) Read Blocked | `0.75` | Standard | File-read probes to `/etc/hostname` and `/etc/passwd` blocked. |
| **`SSRF-006`** | `CWE-552` | Application Credential-File Read (`/root/.ssh`) Blocked | `0.50` | Standard | File-read probe to `/root/.ssh/id_ed25519` blocked. |

### API Pillar 12: HTTP Verb Hygiene, `CORS` Isolation & Browser Defense Headers (`4.00 pts` · 6 Checks)

| Rule ID | CWE | Check Name | Pts | Gate | Live API Probe & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`HYG-001`** | `CWE-749` | Strict HTTP Verb Allowlisting (`405 Method Not Allowed`) | `0.75` | Standard | Undeclared `DELETE` and `PUT` both return `405`. |
| **`HYG-002`** | `CWE-650` | HTTP `TRACE` Cross-Site Tracing (`XST`) Disabled | `0.50` | **`CRITICAL`** *(if 200)* | `TRACE` rejected (`400`/`405`/`501`) with `application/problem+json`. |
| **`HYG-003`** | `CWE-942` | Deny-by-Default `CORS` (Wildcard `*` & `Origin: null` Blocked) | `0.75` | Standard | Neither `https://untrusted-origin.example.invalid` nor `Origin: null` receives `ACAO`. |
| **`HYG-004`** | `CWE-942` | `CORS` Preflight `OPTIONS` Cross-Origin Mutation Denial | `0.50` | Standard | `OPTIONS` preflight for `DELETE` denied (`!= 200`, zero `ACAO`). |
| **`HYG-005`** | `CWE-1021` | Anti-Sniffing (`nosniff`), Locked `CSP` & `X-Frame-Options: DENY` | `0.75` | Standard | `nosniff`, `CSP: default-src 'none'; frame-ancestors 'none'`, and `X-Frame-Options: DENY`. |
| **`HYG-006`** | `CWE-16` | `Cross-Origin-Resource-Policy`, `Referrer` & `Permissions` Lockdown | `0.75` | Standard | `CORP: same-origin`, `Referrer-Policy: no-referrer`, and `Permissions-Policy`. |

### API Pillar 13: Halt-Free Resilience, Concurrency & Anti-Starvation (`6.00 pts` · 10 Checks)

| Rule ID | CWE | Check Name | Pts | Gate | Live API Probe & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`RES-001`** | `CWE-400` | Slowloris Partial-Header Stall Isolation (Halt-Free Continuity) | `0.75` | **`CRITICAL`** *(if halted)* | `12` stalled partial-header Slowloris sockets do not starve healthy caller (`200 OK` `< 1500 ms`). |
| **`RES-002`** | `CWE-400` | Slow-POST Stalled Body-Stream Worker Isolation | `0.75` | **`CRITICAL`** *(if halted)* | `8` stalled `Content-Length: 8192` Slow-POST streams do not starve healthy caller (`200 OK` + `RateLimit-*`). |
| **`RES-003`** | `CWE-400` | `16x` Parallel Read-Burst Halt-Free Concurrency | `0.75` | **`CRITICAL`** *(if 5xx/drop)* | `16/16` concurrent authenticated reads succeed (`200 OK`, `no-store`, zero `5xx` or deadlock). |
| **`RES-004`** | `CWE-770` | Bounded Nonce Anti-Replay Table Flood Survival | `0.75` | Standard | Survives `24`-nonce flood with active anchor replay still blocked (`401`/`409`) and fresh call `200 OK`. |
| **`RES-005`** | `CWE-362` | Multi-Key Concurrent Idempotency Contention Survival | `0.50` | Standard | `8` concurrent `POST`s across `4` `Idempotency-Key`s converge without deadlock; mutated retry returns `409`. |
| **`RES-006`** | `CWE-400` | Abrupt Mid-Frame TCP Disconnect Storm Recovery | `0.50` | **`CRITICAL`** *(if halted)* | `12` abrupt mid-frame TCP disconnects (`EOF`/`RST`) do not poison listener (`200 OK` immediately after). |
| **`RES-007`** | `CWE-400` | Oversized Payload Bomb Burst (`6x 413`) & Immediate Recovery | `0.50` | Standard | `6/6` back-to-back oversized payload bombs return `413` and immediate recovery read returns `200 OK`. |
| **`RES-008`** | `CWE-755` | Corrupted Ciphertext & Malformed-Parser Storm Isolation | `0.50` | **`CRITICAL`** *(if 5xx/crash)* | `8/8` concurrent corrupted AEAD/JSON payloads return `4xx application/problem+json` (zero `5xx`). |
| **`RES-009`** | `CWE-755` | Concurrent `500` Fault-Storm Redaction & Process Continuity | `0.50` | **`CRITICAL`** *(if halted)* | `6x` concurrent `500` fault storm returns 100% opaque RFC 9457 errors and immediate `200 OK` continuity. |
| **`RES-010`** | `CWE-400` | Tail-Latency & Cryptographic Continuity Under Adversarial Noise | `0.50` | Standard | `4/4` valid calls preserve AEAD + Ed25519 response signing `< 2000 ms` during `12x` `401`/`404` flood. |

---

# SUITE B: Standalone Linux Host Security Audit (`adamant-host-audit`)
**Independent Score: `0–100` (`100.00` Points) · `88` Linux Host-Level Checks · `10` Host Secure-by-Design Pillars**

| Pillar | Linux Host Secure-by-Design Category | Rule IDs | Checks | Max Points |
| :-: | :--- | :--- | :-: | :-: |
| **1** | Minimal Package Surface, Binary Provenance & Host SBOM | `HOST-PKG-001` .. `HOST-PKG-010` | `10` | **`13.00`** |
| **2** | Process Hygiene, Memory Integrity & Privilege Drop | `HOST-PROC-001` .. `HOST-PROC-008` | `8` | **`11.00`** |
| **3** | Listening Ports, Sockets & Container/K8s Escape Surface | `HOST-PORT-001` .. `HOST-PORT-008` | `8` | **`10.00`** |
| **4** | Default-Deny Outbound Egress, Cloud IMDS & `nftables` Firewall | `HOST-NET-001` .. `HOST-NET-009` | `9` | **`10.00`** |
| **5** | Kernel Memory, `UAF` Exploit Mitigation & Network `sysctl`s | `HOST-KERN-001` .. `HOST-KERN-012` | `12` | **`11.00`** |
| **6** | Kernel Module Surface, Boot LSMs & Dynamic Linker Integrity | `HOST-MOD-001` .. `HOST-MOD-007` | `7` | **`7.00`** |
| **7** | Filesystem Mounts, Swap-Off, Permissions & `SUID`/`SGID` Surface | `HOST-FS-001` .. `HOST-FS-011` | `11` | **`12.00`** |
| **8** | Identity Accounts, `PAM`, `sudoers`, `SSH` & System Crypto Floor | `HOST-AUTH-001` .. `HOST-AUTH-009` | `9` | **`10.00`** |
| **9** | Persistence Elimination, `journald` Logging & `NTP` Integrity | `HOST-PERSIST-001` .. `HOST-PERSIST-005` | `5` | **`6.00`** |
| **10** | `systemd` Service Kernel Sandbox & cgroup Quota Conformance | `HOST-SVC-001` .. `HOST-SVC-009` | `9` | **`10.00`** |
| **Total** | **Standalone Linux Host Security Score** | **10 Host Pillars** | **`88`** | **`100.00`** |

### Host Pillar 1: Minimal Package Surface, Binary Provenance & Host SBOM (`13.00 pts` · 10 Checks)

| Rule ID | Standard / Ref | Check Name | Pts | Gate | OS Telemetry Inspection & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`HOST-PKG-001`** | `CIS-2.2 / CWE-78` | Zero Compilers & Native Build Toolchains | `1.50` | **`CRITICAL`** | Zero `gcc`, `g++`, `clang`, `make`, `cmake`, `binutils`, `libc6-dev`. |
| **`HOST-PKG-002`** | `CWE-494 / MITRE-T1105` | Zero Network Downloaders & File Transfer Clients | `1.50` | **`CRITICAL`** | Zero `curl`, `wget`, `ftp`, `tftp`, `aria2`, `rsync`. |
| **`HOST-PKG-003`** | `MITRE-T1046` | Zero Network Scanners, Packet Sniffers & Netcat Relays | `1.50` | **`CRITICAL`** | Zero `nmap`, `ncat`, `netcat-*`, `socat`, `tcpdump`, `tshark`, `wireshark`. |
| **`HOST-PKG-004`** | `MITRE-T1055` | Zero Process Debuggers, Memory Dumpers & Tracers | `1.25` | **`CRITICAL`** | Zero `gdb`, `lldb`, `strace`, `ltrace`, `valgrind`, `crash`. |
| **`HOST-PKG-005`** | `CIS-2.1` | Zero Legacy Cleartext Remote Services | `1.25` | Standard | Zero `telnet`, `telnetd`, `rsh-*`, `nis`, `talk`, `xinetd`. |
| **`HOST-PKG-006`** | `CWE-829` | Zero Interactive Package Managers & Secondary Stores | `1.25` | Standard | Zero `snapd`, `flatpak`, `npm`, `yarn`, `python3-pip`, `rubygems`, `composer`. |
| **`HOST-PKG-007`** | `CWE-1104` | Zero Extraneous Language Runtimes Outside Manifest Preset | `1.25` | Standard | Zero unused `nodejs`, `python3`, `openjdk-*`, `php`, `ruby`, `perl`, `lua5.4`. |
| **`HOST-PKG-008`** | `Minimal-OS-Closure` | Exact Transitive `dpkg` Dependency-Closure Footprint | `1.50` | Standard | 100% of installed packages belong strictly to minimal boot + `app.runtime` BFS closure. |
| **`HOST-PKG-009`** | `SLSA-L3 / ASD-E8-AppCtrl` | Cryptographic `SHA-256` Binary Allowlist Ledger (`/etc/sec-platform/binary-hashes.sha256`) | `1.00` | Standard | 64-hex `SHA-256` digests pinned for `adamant-capsule` and `/srv/<app>/<app>`. |
| **`HOST-PKG-010`** | `EU-CRA-Part-II / SPDX-2.3` | SPDX-2.3 Deployed Host Software Bill of Materials (`/etc/sec-platform/host-sbom.spdx.json`) | `1.00` | Standard | Valid `SPDX-2.3` host SBOM sealed with `SHA-256` transitive `dpkg` closure digest. |

### Host Pillar 2: Process Hygiene, Memory Integrity & Privilege Drop (`11.00 pts` · 8 Checks)

| Rule ID | Standard / Ref | Check Name | Pts | Gate | OS Telemetry Inspection & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`HOST-PROC-001`** | `CWE-284` | Strict User-Space Process Allowlist | `1.50` | **`CRITICAL`** | Every `/proc/<pid>/comm` matches minimal systemd + `adamant-capsule` + app allowlist. |
| **`HOST-PROC-002`** | `CWE-250` | Non-Root Ephemeral UID (`>= 1000`) for Supervisor & Workload | `1.50` | **`CRITICAL`** | Supervisor and app run under unprivileged `UID >= 1000` (never root `UID 0`). |
| **`HOST-PROC-003`** | `MITRE-T1620` | Zero Unlinked / `(deleted)` Binaries Executing in RAM | `1.50` | **`CRITICAL`** | Zero `/proc/<pid>/exe` symlinks ending in ` (deleted)`. |
| **`HOST-PROC-004`** | `MITRE-T1059` | Zero Processes Executing from Writable Temp Directories | `1.50` | **`CRITICAL`** | Zero running binaries located in `/tmp`, `/var/tmp`, `/dev/shm`, or `/run/shm`. |
| **`HOST-PROC-005`** | `PR_SET_NO_NEW_PRIVS` | Workload `NoNewPrivs=1` Kernel Bit Active | `1.25` | Standard | `NoNewPrivs: 1` verified in `/proc/<pid>/status`. |
| **`HOST-PROC-006`** | `capabilities(7)` | Zero Effective & Permitted Linux Capabilities on Workload | `1.25` | Standard | `CapEff == 0000000000000000` and `CapPrm == 0000000000000000`. |
| **`HOST-PROC-007`** | `seccomp(2)` | Workload Seccomp-BPF Filter Mode (`Seccomp: 2`) Active | `1.25` | Standard | `Seccomp: 2` verified in `/proc/<pid>/status`. |
| **`HOST-PROC-008`** | `CWE-426 / CWE-526` | Zero `LD_PRELOAD` Hijacks or Cleartext Secrets in `/proc/environ` | `1.25` | **`CRITICAL`** *(if leaked)* | `/proc/<pid>/environ` free of `LD_PRELOAD`, `LD_LIBRARY_PATH`, and cleartext keys/passwords. |

### Host Pillar 3: Listening Ports, Sockets & Container/K8s Escape Surface (`10.00 pts` · 8 Checks)

| Rule ID | Standard / Ref | Check Name | Pts | Gate | OS Telemetry Inspection & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`HOST-PORT-001`** | `CIS-3.4` | Zero Unauthorized TCP Listening Ports | `1.50` | **`CRITICAL`** | `/proc/net/tcp*` `LISTEN` ports match manifest allowlist strictly. |
| **`HOST-PORT-002`** | `CIS-3.4` | Zero Unauthorized UDP Listeners (mDNS / RPC / SNMP / SSDP) | `1.25` | **`CRITICAL`** *(if open)* | `/proc/net/udp*` free of unapproved UDP listeners. |
| **`HOST-PORT-003`** | `CWE-668` | Loopback-Only Binding for Wrapped Internal App Ports | `1.50` | **`CRITICAL`** | Internal app port bound strictly to `127.0.0.1`/`::1`, never `0.0.0.0`/`::`. |
| **`HOST-PORT-004`** | `CWE-668` | Zero Database, Redis or Etcd Ports Exposed on Network | `1.25` | **`CRITICAL`** *(if exposed)* | `5432`, `3306`, `6379`, `27017`, `9200`, `11211`, `2379` never bound on public interfaces. |
| **`HOST-PORT-005`** | `MITRE-T1040` | Zero Raw IP or `AF_PACKET` Sniffing Sockets Open | `1.00` | Standard | Zero active sockets in `/proc/net/{raw,raw6,packet}`. |
| **`HOST-PORT-006`** | `CWE-250` | Zero Exposed Container Runtime Sockets (`docker.sock`) | `1.50` | **`CRITICAL`** *(if present)* | `/var/run/docker.sock`, `containerd.sock`, `podman.sock`, and `crio.sock` absent. |
| **`HOST-PORT-007`** | `Zero-SSH-Appliance` | SSH Listener & Daemon Stripped When Headless Policy Active | `1.00` | Standard | Port `22` closed and `/etc/ssh/sshd_config*` absent when `allow_ssh = false`. |
| **`HOST-PORT-008`** | `CIS-K8s-4.2 / NIST-800-190` | Zero Ambient K8s ServiceAccount Tokens, Kubeconfigs or Kubelet Ports | `1.00` | **`CRITICAL`** *(if exposed)* | Zero `serviceaccount/token`, `admin.conf`, or `10250`/`10255`/`6443` control listeners. |

### Host Pillar 4: Default-Deny Outbound Egress, Cloud IMDS & `nftables` Firewall (`10.00 pts` · 9 Checks)

| Rule ID | Standard / Ref | Check Name | Pts | Gate | OS Telemetry Inspection & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`HOST-NET-001`** | `MITRE-T1071` | Zero Unauthorized Active Outbound Internet Connections | `1.50` | **`CRITICAL`** | Zero unallowlisted external remote IPs in `ESTABLISHED`/`SYN_SENT` sockets. |
| **`HOST-NET-002`** | `CIS-4.2` | `nftables` Input Chain Enforces Default-Drop Policy | `1.00` | Standard | `input` chain sets `policy drop;`. |
| **`HOST-NET-003`** | `CIS-4.2` | `nftables` Forward Chain Enforces Default-Drop Policy | `1.00` | Standard | `forward` chain sets `policy drop;`. |
| **`HOST-NET-004`** | `Zero-Trust-Egress` | `nftables` Output Chain Enforces Default-Drop Egress Policy | `1.25` | Standard | `output` chain sets `policy drop;`. |
| **`HOST-NET-005`** | `CIS-4.2` | `nftables` Stateful Invalid-Packet Drop on Ingress & Egress | `1.00` | Standard | Both `input` and `output` drop `ct state invalid`. |
| **`HOST-NET-006`** | `MITRE-T1048.003` | DNS Port `53` Egress Blocked When Domain Allowlist Empty | `1.25` | Standard | Port `53` blocked in `output` chain when `allowed_domains` is empty. |
| **`HOST-NET-007`** | `CWE-732` | `/etc/hosts` & `/etc/resolv.conf` Permissions & Poisoning Integrity | `1.00` | Standard | Non-writable `0644` permissions and clean entries. |
| **`HOST-NET-008`** | `CIS-3.1.1` | IPv4 & IPv6 Packet Routing / Forwarding Disabled | `1.00` | Standard | `ip_forward = 0` and `ipv6.conf.all.forwarding = 0`. |
| **`HOST-NET-009`** | `CSA-CCM-IVS-09 / IMDS` | Cloud Metadata Link-Local Egress Block (`169.254.169.254` & `fd00:ec2::254`) | `1.00` | **`CRITICAL`** | `nftables` `output` chain explicitly drops `169.254.169.254` and `fd00:ec2::254`. |

### Host Pillar 5: Kernel Memory, `UAF` Exploit Mitigation & Network `sysctl`s (`11.00 pts` · 12 Checks)

| Rule ID | Standard / Ref | Check Name | Pts | Gate | OS Telemetry Inspection & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`HOST-KERN-001`** | `KSPP / CIS-1.5.2` | Full Kernel & User-Space ASLR (`randomize_va_space=2`) | `1.00` | Standard | `kernel.randomize_va_space = 2`. |
| **`HOST-KERN-002`** | `KSPP / CWE-200` | Kernel Symbol Pointer & `dmesg` Ring-Buffer Restriction | `1.00` | Standard | `kptr_restrict = 2` and `dmesg_restrict = 1`. |
| **`HOST-KERN-003`** | `KSPP / MITRE-T1055` | Yama `ptrace` Process-Attach Lockdown (`ptrace_scope >= 2`) | `1.00` | Standard | `kernel.yama.ptrace_scope >= 2`. |
| **`HOST-KERN-004`** | `KSPP / CVE-2021-3490` | Unprivileged `eBPF` & `perf` Side-Channel Disabled | `1.00` | Standard | `unprivileged_bpf_disabled = 1` and `perf_event_paranoid >= 3`. |
| **`HOST-KERN-005`** | `KSPP / DISA-STIG` | Live Kernel Replacement (`kexec`) & Magic `SysRq` Disabled | `1.00` | Standard | `kexec_load_disabled = 1` and `sysrq = 0`. |
| **`HOST-KERN-006`** | `KSPP / Kernel-UAF` | Kernel `UAF` & Null-Deref Primitives Disabled (`userfaultfd` / `ldisc`) | `1.00` | Standard | `unprivileged_userfaultfd = 0`, `mmap_min_addr >= 65536`, `tty.ldisc_autoload = 0`. |
| **`HOST-KERN-007`** | `CIS-1.5.1 / CWE-528` | SUID Core-Dump & Process Core-File Credential Leak Disabled | `1.00` | Standard | `fs.suid_dumpable = 0` + `limits.d` `* hard core 0`. |
| **`HOST-KERN-008`** | `KSPP / CWE-367` | Symlink, Hardlink, FIFO & Regular-File `TOCTOU` Race Guards | `1.00` | Standard | `protected_symlinks=1`, `protected_hardlinks=1`, `protected_fifos=2`, `protected_regular=2`. |
| **`HOST-KERN-009`** | `CIS-3.3.8` | TCP SYN-Flood Cookies & RFC 1337 `TIME-WAIT` Guard | `0.75` | Standard | `tcp_syncookies = 1` and `tcp_rfc1337 = 1`. |
| **`HOST-KERN-010`** | `CIS-3.3.7` | Strict Reverse-Path Source Validation (`rp_filter=1`) | `0.75` | Standard | `conf.all.rp_filter = 1` and `conf.default.rp_filter = 1`. |
| **`HOST-KERN-011`** | `CIS-3.3.2` | ICMP Redirect MITM & Bogus Error Protection | `0.75` | Standard | IPv4/IPv6 `accept_redirects = 0`, `secure_redirects = 0`, `send_redirects = 0`, `icmp_ignore_bogus_error_responses = 1`. |
| **`HOST-KERN-012`** | `CIS-3.3.1` | Source-Routed Packet Rejection & Martian Packet Logging | `0.75` | Standard | IPv4/IPv6 `accept_source_route = 0` and `log_martians = 1`. |

### Host Pillar 6: Kernel Module Surface, Boot LSMs & Dynamic Linker Integrity (`7.00 pts` · 7 Checks)

| Rule ID | Standard / Ref | Check Name | Pts | Gate | OS Telemetry Inspection & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`HOST-MOD-001`** | `CIS-3.5` | Exotic Network Transport Modules Disabled (`dccp`/`sctp`/`rds`/`tipc`) | `1.00` | Standard | All 4 disabled via `install <mod> /bin/false`. |
| **`HOST-MOD-002`** | `CIS-1.1.1` | Legacy Filesystem Modules Disabled (`cramfs`/`freevxfs`/`jffs2`/`hfs`/`udf`) | `1.00` | Standard | All 6 legacy filesystems disabled in `modprobe.d`. |
| **`HOST-MOD-003`** | `CIS-1.1.10 / DMA` | Physical DMA & Removable Storage Modules Disabled | `1.00` | Standard | `usb-storage`, `firewire-core`, `thunderbolt` disabled. |
| **`HOST-MOD-004`** | `CIS-3.1.3` | Bluetooth & Wireless Radio Modules Disabled on Server | `1.00` | Standard | `bluetooth`, `btusb`, `cfg80211` disabled. |
| **`HOST-MOD-005`** | `KSPP` | Zero Blacklisted Modules Currently Resident in `/proc/modules` | `1.00` | Standard | Zero blacklisted modules currently loaded in RAM. |
| **`HOST-MOD-006`** | `MITRE-T1574.006` | Dynamic Linker Global Preload & Search-Path Integrity | `1.00` | **`CRITICAL`** *(if preload set)* | `/etc/ld.so.preload` absent and `ld.so.conf.d` clean of `/tmp` or relative paths. |
| **`HOST-MOD-007`** | `KSPP-LSM / ASD-E8` | Mandatory Kernel LSM Stack Enforced (`Landlock` + `Yama` + `AppArmor`) | `1.00` | Standard | `/sys/kernel/security/lsm` and GRUB boot cmdline enforce `landlock` and `yama`. |

### Host Pillar 7: Filesystem Mounts, Swap-Off, Permissions & `SUID`/`SGID` Surface (`12.00 pts` · 11 Checks)

| Rule ID | Standard / Ref | Check Name | Pts | Gate | OS Telemetry Inspection & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`HOST-FS-001`** | `CIS-1.1.2` | `/tmp` Mounted with `nosuid,nodev,noexec` | `1.00` | Standard | `/tmp` enforces `nosuid,nodev,noexec`. |
| **`HOST-FS-002`** | `CIS-1.1.8` | `/dev/shm` Shared Memory Mounted with `nosuid,nodev,noexec` | `1.00` | Standard | `/dev/shm` enforces `nosuid,nodev,noexec`. |
| **`HOST-FS-003`** | `CIS-1.1.5` | `/var/tmp` Mounted with `nosuid,nodev,noexec` | `1.00` | Standard | `/var/tmp` enforces `nosuid,nodev,noexec`. |
| **`HOST-FS-004`** | `KSPP / hidepid` | `/proc` Mounted with `hidepid=invisible` Process-Table Privacy | `1.00` | Standard | `/proc` enforces `hidepid=invisible` or `hidepid=2`. |
| **`HOST-FS-005`** | `CIS-6.1 / CWE-732` | Strict Permissions on `/etc/passwd`, `/etc/group` & `/etc/shadow` | `1.25` | **`CRITICAL`** *(if shadow world-read)* | `passwd`/`group` `<= 0644`; `shadow`/`gshadow` `<= 0640` with zero world access. |
| **`HOST-FS-006`** | `CWE-250 / GTFOBins` | Zero Unauthorized `SUID`/`SGID` Privilege-Escalation Binaries | `1.25` | **`CRITICAL`** | Zero `SUID`/`SGID` binaries across system/app paths. |
| **`HOST-FS-007`** | `CWE-732` | Zero World-Writable Files in `/srv/<app>` & `/etc/<app>` | `1.25` | **`CRITICAL`** | Zero `o+w` files in application binary/config directories. |
| **`HOST-FS-008`** | `CIS-1.1.21` | Sticky Bit (`1777`) Enforced on World-Writable Temp Directories | `1.00` | Standard | Sticky bit (`01000`) active on `/tmp` and `/var/tmp`. |
| **`HOST-FS-009`** | `CIS-6.2` | Zero `.rhosts`, `hosts.equiv` or Unprotected Root SSH Private Keys | `1.25` | Standard | Zero legacy trust files or exposed `/root/.ssh/id_rsa`. |
| **`HOST-FS-010`** | `CIS-5.4.5` | System Default `UMASK` Hardened (`027` or `077`) | `1.00` | Standard | Default `UMASK` `077` or `027` enforced. |
| **`HOST-FS-011`** | `GDPR-Art.32 / CWE-312` | Cleartext Disk Swap Disabled (`/proc/swaps` & `/etc/fstab`) | `1.00` | **`CRITICAL`** *(if swap active)* | Zero active cleartext swap partitions or swapfiles in `/proc/swaps` or `/etc/fstab`. |

### Host Pillar 8: Identity Accounts, `PAM`, `sudoers`, `SSH` & System Crypto Floor (`10.00 pts` · 9 Checks)

| Rule ID | Standard / Ref | Check Name | Pts | Gate | OS Telemetry Inspection & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`HOST-AUTH-001`** | `CIS-6.2.5` | Exclusive UID `0` Root Account Integrity | `1.25` | **`CRITICAL`** | `root` is the sole `UID 0` entry in `/etc/passwd`. |
| **`HOST-AUTH-002`** | `CIS-6.2.1` | Zero Passwordless / Empty-Hash Accounts in `/etc/shadow` | `1.25` | **`CRITICAL`** | Zero empty password hashes in `/etc/shadow` or `/etc/passwd`. |
| **`HOST-AUTH-003`** | `CIS-5.4.2` | Non-Interactive Shells (`nologin`/`false`) on System Accounts | `1.00` | Standard | All `0 < UID < 1000` accounts use `nologin` or `/bin/false`. |
| **`HOST-AUTH-004`** | `CWE-269` | Zero Wildcard `NOPASSWD` Privilege Escalation in `/etc/sudoers` | `1.25` | **`CRITICAL`** | Zero `NOPASSWD` directives across `/etc/sudoers*`. |
| **`HOST-AUTH-005`** | `CIS-5.3.7` | `PAM` `su` Restricted via `pam_wheel.so` & Core Limits Locked | `1.00` | Standard | `/etc/pam.d/su` enforces `pam_wheel.so` + `hard core 0`. |
| **`HOST-AUTH-006`** | `CIS-5.2.8` | `SSH` Root Login & Empty Passwords Disabled (or `SSH` Stripped) | `1.25` | **`CRITICAL`** *(if root login yes)* | `openssh-server` stripped, or `PermitRootLogin no` + `PermitEmptyPasswords no`. |
| **`HOST-AUTH-007`** | `CIS-5.2` | `SSH` Password Auth, X11, TCP & Agent Forwarding Disabled | `1.00` | Standard | `openssh-server` stripped, or password auth & forwarding disabled (`MaxAuthTries 3`). |
| **`HOST-AUTH-008`** | `CIS-5.2.13` | `SSH` Strong Modern `KEX`/`AEAD` Cipher Suite Policy | `1.00` | Standard | `openssh-server` stripped, or pinned to `curve25519-sha256` & `chacha20-poly1305`. |
| **`HOST-AUTH-009`** | `CMMC-SC.3.13.11 / FIPS-140-3` | System-Wide Modern TLS 1.3 & `@SECLEVEL=2` Cryptographic Policy Floor | `1.00` | Standard | `/etc/ssl/openssl.cnf.d/99-adamant-fips-modern.cnf` enforces `MinProtocol = TLSv1.3` & `@SECLEVEL=2`. |

### Host Pillar 9: Persistence Elimination, `journald` Logging & `NTP` Integrity (`6.00 pts` · 5 Checks)

| Rule ID | Standard / Ref | Check Name | Pts | Gate | OS Telemetry Inspection & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`HOST-PERSIST-001`** | `MITRE-T1053.003` | Zero User Crontabs or Pipe-to-Shell Cron Persistence Jobs | `1.50` | **`CRITICAL`** | Zero user crontabs or `curl`/`wget`/`/tmp` cron scripts. |
| **`HOST-PERSIST-002`** | `CIS-2.2` | Attack-Surface & Discovery `systemd` Units Masked to `/dev/null` | `1.25` | Standard | `snapd`, `avahi`, `cups`, `rpcbind`, `apport`, `bluetooth`, `rsync` masked to `/dev/null`. |
| **`HOST-PERSIST-003`** | `MITRE-T1543.002` | Zero World-Writable or `/tmp`-Backed `systemd` Service Units | `1.25` | **`CRITICAL`** | Zero world-writable `.service` units or `/tmp` `ExecStart` binaries. |
| **`HOST-PERSIST-004`** | `CIS-4.1` | Persistent Compressed `journald` Audit Logging Active | `1.00` | Standard | `Storage=persistent`, `Compress=yes`, `ForwardToSyslog=no`. |
| **`HOST-PERSIST-005`** | `PKI-Clock-Sync` | Monotonic `NTP` Time Synchronization Configured | `1.00` | Standard | Hardened `timesyncd` `NTP=` peers configured. |

### Host Pillar 10: `systemd` Service Kernel Sandbox & cgroup Quota Conformance (`10.00 pts` · 9 Checks)

| Rule ID | Standard / Ref | Check Name | Pts | Gate | OS Telemetry Inspection & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`HOST-SVC-001`** | `Adamant-Supervisor` | Workload Supervised by `adamant-capsule` in Dedicated `systemd` Unit | `1.25` | Standard | `<app>.service` wraps workload in `adamant-capsule run`. |
| **`HOST-SVC-002`** | `systemd-security` | Ephemeral `DynamicUser`, `NoNewPrivileges` & `UMask=0077` | `1.25` | Standard | `DynamicUser=yes`, `NoNewPrivileges=yes`, `RestrictSUIDSGID=yes`, `UMask=0077`. |
| **`HOST-SVC-003`** | `systemd-security` | Read-Only RootFS, Home, Tmp & Device Namespace Isolation | `1.25` | Standard | `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`. |
| **`HOST-SVC-004`** | `systemd-security` | Kernel Tunables, Modules, Logs, Cgroups & `/proc` Visibility Lockdown | `1.25` | Standard | `ProtectKernel*`, `ProtectControlGroups=yes`, `ProtectProc=invisible`, `ProcSubset=pid`. |
| **`HOST-SVC-005`** | `capabilities(7)` | Empty `CapabilityBoundingSet` & `AmbientCapabilities` | `1.00` | Standard | Empty `CapabilityBoundingSet=` and `AmbientCapabilities=`. |
| **`HOST-SVC-006`** | `seccomp(2)` | Seccomp `SystemCallFilter` Allowlist & Native Architecture Lock | `1.00` | Standard | `@system-service`, `~@privileged`, `SystemCallArchitectures=native`, `LockPersonality=yes`. |
| **`HOST-SVC-007`** | `socket(2)` | Socket Address-Family & Realtime Scheduler Restriction | `1.00` | Standard | `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`, `RestrictRealtime=yes`. |
| **`HOST-SVC-008`** | `W^X-Memory` | Memory Write-XOR-Execute (`MemoryDenyWriteExecute`) Enforcement | `1.00` | Standard | `MemoryDenyWriteExecute=yes` on native/Python workloads. |
| **`HOST-SVC-009`** | `NIST-800-190 / cgroups-v2` | `systemd` cgroup v2 Memory, Swap-Zero, PID & File-Size Quotas | `1.00` | Standard | Workload `systemd` unit enforces `MemoryMax=`, `MemorySwapMax=0`, `TasksMax=`, `LimitCORE=0`, `LimitFSIZE=`. |
