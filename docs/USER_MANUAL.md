# ADAMANT: Hands-On User Manual & Operational Reference

This manual provides copy-paste operational commands and configuration schemas for every component of the **Adamant** security suite:

1. **`adamant.toml` & Closed `openapi.json` Contract Authoring**
2. **`adamant-capsule` - Wrapping & Sandboxing Any API Application**
3. **`adamant-scaffold` & `adamant-web-core` - Generating "My-Way-or-the-Highway" Secure APIs**
4. **`adamant-api-audit` - Running the Standalone 127-Check API Security Audit**
5. **`adamant-strip` - Stripping Ubuntu 24.04 Servers to Bare Bones**
6. **`adamant-host-audit` - Running the Standalone 88-Check Linux Host Security Audit**
7. **Verification Benchmarks, Adversarial Simulations & CI/CD Integration**

> [!IMPORTANT]
> **Two Separate `0–100` Scores:** Always run `adamant-api-audit` (Application/Wire-Protocol, Halt-Free Resilience & Supply-Chain/Agentic score, `127` checks across `13` Pillars) and `adamant-host-audit` (Linux OS/Host & Cloud Boundary score, `88` checks across `10` Pillars) as two independent gates. Both must reach **`100 / 100 [PLATINUM]`** for zero-compromise production sign-off.

---

## 1. Authoring `adamant.toml` (The Single Source of Truth)

Every Adamant binary reads `adamant.toml` (tip: run `adamant-scaffold new` to generate a pre-keyed manifest automatically):

```toml
[app]
name = "ledger-api"
version = "0.1.0"
runtime = "python"              # "static-native" | "nodejs" | "python" | "jvm"
base_url = "https://127.0.0.1:8443"
openapi_path = "openapi.json"
openapi_sha256 = "<64-hex-canonical-sha256-of-openapi.json>" # SLSA / SSDF contract provenance pin
# binary_sha256 = "<64-hex-sha256-of-workload-binary>"       # Optional pre-exec workload binary pin
allow_loopback_http_in_dev = true

[crypto]
require_pki_request_signing = true
require_nonce_anti_replay = true
max_clock_skew_secs = 60
require_server_response_signing = true
require_payload_encryption = true
server_key_id = "srv-ed25519-01"
server_ed25519_public_key_hex = "<64-hex-chars>"
server_x25519_public_key_hex = "<64-hex-chars>"
# [[crypto.identities]] entries declare authorized caller key_ids, subjects, roles, scopes & public keys

[budgets]
max_request_body_bytes = 16384  # Hard 16 KiB streaming cutoff (413)
max_response_body_bytes = 65536 # Hard 64 KiB outbound DTO cap
max_page_limit = 50             # Maximum ?limit= page size (422)
max_json_depth = 16             # Maximum JSON nesting depth (422)
require_rate_limit_headers = true

[sql_policy]
enforce_ast_allowlist = true
allowed_ast_fingerprints = [
  "INSERT INTO records (id, owner_id, title, classification) VALUES ($1, $2, $3, $4)",
  "SELECT id, title, classification FROM records WHERE owner_id = $1 ORDER BY id ASC LIMIT $2",
  "SELECT id, title, classification FROM records WHERE id = $1 AND owner_id = $2",
  "SELECT COUNT(*) FROM records",
]
# Optional brownfield shield for unpatched apps with embedded in-process SQLite (no TCP wire for PgWireFirewall):
shield_inprocess_sql = false

# Optional RethinkDB / NoSQL ReQL wire-firewall table & reactive changefeed policy (used with --upstream-rethinkdb):
[rethinkdb_policy]
enforce_table_allowlist = true
allowed_tables = ["projections", "outbox_events"]
allow_changefeeds = true

[redis_policy]
required_key_prefix = "orders-api:"
allow_streams = true
allow_pubsub = true

[rabbitmq_policy]
allowed_vhost = "/orders"
allowed_publish_exchanges = ["orders.events"]
allowed_consume_queues = ["orders.worker"]
allow_wildcard_bindings = false

[s3_policy]
region = "us-east-1"
allowed_bucket = "orders-api-vault"
allowed_prefixes = ["tenants/"]
encrypt_objects = true

[webhook_ingress]
routes = [
  { provider_id = "stripe", path = "/webhooks/stripe", signature_scheme = "stripe-v1", max_timestamp_skew_secs = 300 }
]

# Optional Hybrid Post-Quantum (NIST FIPS 203 ML-KEM-768 + Auth-HPKE v=2 & NIST FIPS 204 ML-DSA-65) + Short-Lived CA Client Certs
# (Mandatory when launching adamant-capsule with --all-or-nothing):
[pq_hybrid_policy]
require_hybrid_pq_signatures = true
require_hybrid_auth_hpke_envelopes = true
require_ca_client_certificates = true
server_mlkem768_public_key_b64 = "<base64-fips203-mlkem768-ek>"
server_mldsa65_public_key_b64 = "<base64-fips204-mldsa65-pk>"
ca_ed25519_public_key_hex = "<64-hex-chars>"
ca_mldsa65_public_key_b64 = "<base64-ca-fips204-mldsa65-pk>"

# Optional Zero-Plaintext-in-DBMS Column/Document AEAD Policy (Mandatory for external DBs in --all-or-nothing mode):
[storage_encryption]
confidential_fields = ["title", "notes"]     # Randomized ChaCha20-Poly1305 (adm_aead_v1:) bound to tenant|field
searchable_siv_fields = ["external_ref"]     # Deterministic HMAC-SIV-ChaCha20-Poly1305 (adm_siv_v1:) for SQL equality queries

[egress_policy]
default_deny = true
allowed_domains = [
  # Mode 1 (Domain-only): Zero-CA SNI passthrough on TLS port 443
  "kms.internal.corp",
  # Mode 2 (Opt-In L7 Outbound HTTPS Break-and-Inspect DPI for shared Cloud/SaaS domains):
  # Activates ephemeral per-boot in-memory Root CA + exact HTTP verb & URL-path allowlisting +
  # outbound body DLP (CANARY_SECRET_*, keys, hashes) + OWASP API10 vendor response sanitization:
  "POST https://hooks.slack.com/services/T_YOUR_ORG/B_OPS_ALERTS/*",
  "GET https://s3.amazonaws.com/corp-vault-prod/*",
]
```

---

## 2. Using `adamant-capsule` (Security Wrapper & Sandbox)

`adamant-capsule` wraps **any** API binary or script (Rust, Go, C#/.NET, Node.js, Python, Java, Kotlin, Elixir, PHP, Ruby) and enforces:
- **Inbound:** Concurrency bulkhead (`503`) & Slow-POST body timeout (`4s` -> `408`), Ed25519 PKI signatures + TTL-bounded single-use nonces, X25519+ChaCha20-Poly1305 AEAD request/response envelopes, HTTP anti-smuggling & URI canonicalization, closed OpenAPI body & query-parameter schemas, RBAC scopes, bounded stateful BOLA UUID virtualization, per-key async `Idempotency-Key` locks, streaming upstream response caps + strict upstream JSON validation, and outbound DLP secret redaction.
- **Outbound, Kernel & Encrypted Local Storage (`--encrypted-state-vault`):** `CLONE_NEWUSER | CLONE_NEWNET` zero-route network namespace, optional `CLONE_NEWNS` private RAM `tmpfs` + `ChaCha20-Poly1305` sealed disk vault (`--encrypted-state-vault /var/lib/<app>/state.vault.enc`, hiding live `app.sqlite3` & `app.sock` from the host mount table so `0` plaintext bytes ever touch disk), `Landlock` LSM read-only `ipc_dir` & filesystem/shell confinement, `seccomp-BPF` (`seccompiler` blocking `fork`/`unshare`/`io_uring`/`bpf`/`ptrace`/`keyctl`), `RLIMIT_CORE=0` + `RLIMIT_FSIZE=64 MiB` + `PR_SET_PDEATHSIG(SIGKILL)`, `PR_SET_DUMPABLE=0` non-dumpable RAM/environ, `--secrets-file` zero-`argv` key vaulting (supports optional `storage_vault_key_hex`), `SO_PEERCRED` `AF_UNIX` upstream socket authentication, `16 KiB` fragmented TLS `ClientHello` SNI + opt-in L7 HTTPS DPI egress filtering, and `PgWireFirewall` PostgreSQL v3 frame allowlist + AST inspection.
- **Runtime Containment Default vs. Optional Fail-to-Start Pre-Flight Audit (`--self-audit-min-score`) & Embedded-DB SQL Shield (`--shield-inprocess-sql`):** By default, `adamant-capsule` boots immediately to shield even the riskiest `0/100` legacy application at runtime without injecting synthetic test mutations into production storage - lifting networked-DB / `PgWireFirewall` apps to **`100 / 100 [PLATINUM]`**, and lifting even unpatched in-process raw-string-concat SQLite apps to **`99 / 100 [GOLD]` (`0 / 20` Critical Breaches)** when `--shield-inprocess-sql` (`sql_policy.shield_inprocess_sql = true`) is set. Pass `--self-audit-min-score 100` (or `99`, plus optional `--self-audit-report-dir ./preflight-report`) to execute all `127` live `adamant-api-audit` checks on an isolated ephemeral gate **before** opening `--listen` - terminating the jailed process and refusing to start if the score falls below threshold or any Critical Gate triggers.

### Mode A: Airgapped `CLONE_NEWNET` + Private `CLONE_NEWNS` Encrypted State Vault + Zero-Port `AF_UNIX` Socket (Recommended)
```bash
APP_UNIX_SOCKET=/var/lib/ledger-api/data/app.sock \
adamant-capsule run \
  --manifest ./adamant.toml \
  --listen 0.0.0.0:8443 \
  --upstream-url unix:///var/lib/ledger-api/data/app.sock \
  --secrets-file ./server-secrets.toml \
  --read-only-dir ./src \
  --read-write-dir /var/lib/ledger-api/data \
  --encrypted-state-vault /var/lib/ledger-api/state.vault.enc \
  --encrypted-vault-size-mb 64 \
  -- /usr/bin/python3 ./src/server.py
```

### Mode B: Airgapped `CLONE_NEWNET` with External Databases, Redis, RabbitMQ, S3 & Multi-Replica Cluster Operations
*(Notice `--share-host-loopback` is NOT required when connecting via the injected `AF_UNIX` wire-firewall sockets inside `ipc_dir` (`mariadb.sock`, `rethinkdb.sock`, `redis.sock`, `rabbitmq.sock`, `s3.sock`), keeping the app in full `CLONE_NEWNET` zero-route airgap while supervisor `--secrets-file` holds all DB/Redis/RabbitMQ/S3/webhook/phantom-SaaS credentials, `cluster_handle_secret_hex`, and optional `previous_server_x25519_secret_key_hex`.)*
```bash
adamant-capsule run \
  --manifest ./adamant.toml \
  --listen 0.0.0.0:8443 \
  --upstream-url unix:///var/lib/ledger-api/data/app.sock \
  --upstream-mariadb 10.0.10.20:3306 \
  --upstream-rethinkdb 10.0.10.25:28015 \
  --upstream-redis rediss://10.0.10.30:6379 \
  --upstream-rabbitmq amqps://10.0.10.35:5671 \
  --upstream-s3 https://s3.us-east-1.amazonaws.com \
  --cluster-state-redis \
  --trusted-callers-file /etc/sec-platform/trusted-callers.toml \
  --ops-metrics-listen 127.0.0.1:9464 \
  --secrets-file ./server-secrets.toml \
  --read-only-dir ./src \
  --read-write-dir /var/lib/ledger-api/data \
  -- /usr/bin/python3 ./src/server.py
```

### Mode C: Wrapping an Unmodified Legacy Loopback TCP API + PostgreSQL Wire Firewall
```bash
adamant-capsule run \
  --manifest ./adamant.toml \
  --listen 0.0.0.0:8443 \
  --upstream-url http://127.0.0.1:3000 \
  --upstream-postgres 10.0.10.15:5432 \
  --secrets-file ./server-secrets.toml \
  --read-only-dir /srv/legacy-api \
  --read-write-dir /var/lib/legacy-api \
  --share-host-loopback \
  -- /usr/bin/node /srv/legacy-api/index.js
```
*(In `--share-host-loopback` mode, pair with `adamant-strip`'s host `nftables` rules so the unprivileged service UID can only egress via `adamant-capsule`'s local `DomainEgressProxy`.)*

### Mode D: Fail-Closed Full-Stack `--all-or-nothing` Posture (Hybrid PQ + DBMS `TLS 1.3 + mTLS` + Zero-Plaintext DBMS Columns + Encrypted Disk Vault)
*(Refuses to boot if any security link across API -> Capsule -> DBMS Wire -> DBMS Columns -> Local Disk is omitted or downgraded.)*
```bash
APP_UNIX_SOCKET=/var/lib/ledger-api/data/app.sock \
adamant-capsule run \
  --all-or-nothing \
  --manifest ./adamant.toml \
  --listen 0.0.0.0:8443 \
  --upstream-url unix:///var/lib/ledger-api/data/app.sock \
  --upstream-postgres 10.0.10.15:5432 \
  --upstream-db-tls-server-name pg.internal.corp \
  --upstream-db-ca-cert /etc/sec-platform/db-root-ca.pem \
  --upstream-db-mtls-cert /etc/sec-platform/capsule-db-client.pem \
  --upstream-db-mtls-key /etc/sec-platform/capsule-db-client.key \
  --secrets-file ./server-secrets.toml \
  --read-only-dir ./src \
  --read-write-dir /var/lib/ledger-api/data \
  --encrypted-state-vault /var/lib/ledger-api/state.vault.enc \
  -- /usr/bin/python3 ./src/server.py
```

---

## 3. Using `adamant-scaffold` (8-Language Greenfield Configurable "My-Way-or-the-Highway" Generator)

*(Note: `adamant-scaffold` deliberately targets only **8 modern greenfield backend languages** and refuses to scaffold legacy C-interpreter stacks like PHP or CRuby for brand-new applications. Legacy PHP and Ruby estates are supported solely as brownfield containment targets via `runtime = "php"` / `runtime = "ruby"` in `adamant-capsule` and `adamant-strip`.)*

```bash
# 1. Minimal core API across any of the 8 modern greenfield backend languages:
#    rust | typescript | python | java-quarkus | go | csharp-dotnet | kotlin | elixir
adamant-scaffold new --lang rust --name orders-api --out ./orders-api
adamant-scaffold new --lang go --name settlement-api --out ./settlement-api
adamant-scaffold new --lang csharp-dotnet --name treasury-api --out ./treasury-api

# 2. Typical Reactive Full-Stack API (--preset reactive-api):
#    --sql    : sqlite | postgres | mariadb
#    --nosql  : none | redis-kv | dynamodb-doc | rethinkdb
#    --broker : none | in-memory | nats-jetstream | redis-streams | kafka | rethinkdb-changefeeds
adamant-scaffold new \
  --lang typescript \
  --name reactive-ui-api \
  --out ./reactive-ui-api \
  --preset reactive-api \
  --sql mariadb \
  --broker rethinkdb-changefeeds \
  --nosql rethinkdb

# 3. Enterprise Full Preset (--preset enterprise-full) or Custom Feature Selection (--features ...):
#    Adds Malware-Safe Object Storage (/v1/files/upload-ticket), Durable SQL Job Queue, and L7-DPI Outbound HTTPS Client
adamant-scaffold new \
  --lang elixir \
  --name realtime-gateway \
  --out ./realtime-gateway \
  --preset enterprise-full \
  --sql postgres \
  --broker kafka \
  --nosql dynamodb-doc

# 4. Verify static source, OpenAPI contract & AST conformance in CI (all 8 greenfield languages)
adamant-scaffold verify-source --dir ./reactive-ui-api
```

| Flag | Values | Description |
| :--- | :--- | :--- |
| `--lang` | `rust`, `typescript`, `python`, `java-quarkus`, `go`, `csharp-dotnet`, `kotlin`, `elixir` | Target modern greenfield language & `RuntimePreset` kernel sandbox profile |
| `--preset` | `minimal` *(default)*, `reactive-api`, `enterprise-full` | Pre-bundled production feature profile |
| `--features` | Comma-separated: `reactive-events`, `nosql-kv`, `cache-ratelimit`, `object-storage`, `audit-trail`, `background-jobs`, `outbound-client`, `observability` | Fine-grained feature modules layered on top of `--preset` |
| `--sql` | `sqlite` *(default)*, `postgres` | Normalized ACID SQL engine accessed strictly via `ParameterizedSql` |
| `--broker` | `none` *(default)*, `in-memory`, `nats-jetstream`, `redis-streams`, `kafka` | Event broker backing the Transactional SQL Outbox & AEAD-encrypted `GET /v1/events/stream` |
| `--nosql` | `none` *(default)*, `redis-kv`, `dynamodb-doc` | Typed `(tenant_subject, UUID)` NoSQL KV projection engine banning raw filter maps |

### Rules Enforced by `verify-source` Across All 8 Greenfield Languages
- **Universal Contract, Provenance & Paradigm Rules:** Crypto flags in `adamant.toml` cannot be disabled (`PRE-CRYPTO-DOWNGRADE`); `[app.openapi_sha256]` must match the canonical `SHA-256` of `openapi.json` (`PRE-OPENAPI-PROVENANCE-HASH`); a valid `SPDX-2.3` `sbom.spdx.json` must exist (`PRE-SBOM-REQUIRED`) with zero floating `*`/`latest` dependencies (`PRE-NO-FLOATING-DEPS`); ad-hoc `/graphql` endpoints are prohibited in favor of closed REST + AEAD-encrypted `/v1/events/stream` (`PRE-NO-GRAPHQL`); every OpenAPI schema must set `additionalProperties: false`, `maxLength`, `maxItems`, and `format: "uuid"` on path IDs; `.gitignore` must exclude `server-secrets.toml`.
- **Database & NoSQL Rules (All 8 Languages):** Every SQL query must pass through `ParameterizedSql` (`prepare_sql` / `PrepareSql`) with `$1`/`?` placeholders and zero inline quotes or string interpolation (`format!`, JS template literals, Python f-strings, Go `fmt.Sprintf`, C# `$"SELECT..."`, Kotlin `"SELECT ... $var"`, Elixir `"SELECT ... #{var}"`, or raw `java.sql.Statement` all fail CI). NoSQL access uses typed `(tenant_subject, UUID)` keys with zero raw filter maps.
- **Language-Specific Hardening Gates:** `#![forbid(unsafe_code)]` & zero `.unwrap()` in Rust; zero `any`/`eval`/`child_process` in TypeScript; `ast` module & `@app.secure_route` audit in Python; `ArchUnit` gates in Java/Quarkus & Kotlin; zero `"unsafe"`/`"os/exec"`/`http.DefaultServeMux` in Go; `<PublishAot>true` & `<AllowUnsafeBlocks>false` & zero `[AllowAnonymous]` in C#/.NET; compile-time `use AdamantApp.SecureRouter` & zero `System.cmd`/`Code.eval_*` in Elixir.

---

## 4. Using `adamant-api-audit` (Standalone 127-Check API Auditor)

```bash
# Run full 127-check API audit (13 Pillars) and emit 7-artifact report bundle
adamant-api-audit \
  --manifest ./adamant.toml \
  --base-url http://127.0.0.1:8443 \
  --min-score 100 \
  --report-dir ./adamant-reports/api-ledger \
  --show-all-checks
```

| Flag | Description |
| :--- | :--- |
| `--manifest <PATH>` | Path to `adamant.toml` |
| `--base-url <URL>` | Override `app.base_url` from manifest |
| `--min-score <0..100>` | Minimum required score (`100` default; exits code `1` if lower or if any Critical Gate breaches) |
| `--report-dir <DIR>` | Output folder for 7-artifact bundle (`report.html`, `scorecard.svg`, `github-summary.md`, `report.md`, `report.json`, `report.sarif.json`, `evidence-ledger.csv`) |
| `--show-all-checks` | Print all 127 passed and failed checks inline in terminal stdout |
| `--no-report-bundle` | Suppress writing the bundle directory (individual `--html-out`, `--svg-out`, `--md-out`, `--json-out`, `--sarif-out`, `--csv-out` flags still work) |

---

## 5. Using `adamant-strip` & `adamant-host-audit` (Linux Host Hardening & 88-Check Host Audit)

```bash
# 1. Dry-run Ubuntu 24.04 transitive dpkg purge & kernel/nftables/systemd provisioning plan
adamant-strip \
  --manifest ./adamant.toml \
  --public-port 8443 \
  -- /usr/bin/python3 /srv/ledger-api/src/server.py

# 2. Apply hardening to a target rootfs or live Ubuntu deployment VM (requires root for live /):
sudo adamant-strip \
  --manifest ./adamant.toml \
  --public-port 8443 \
  --apply \
  --execute-apt-purge \
  -- /usr/bin/python3 /srv/ledger-api/src/server.py

# 3. Audit the Linux machine independently across all 88 Host checks (read-only)
adamant-host-audit \
  --manifest ./adamant.toml \
  --rootfs / \
  --public-port 8443 \
  --min-score 100 \
  --report-dir ./adamant-reports/host-ledger \
  --show-all-checks
```

---

## 6. Running Empirical Verification Suites

```bash
# Run all 24 unit & integration tests across all 8 crates
cargo test --workspace

# Run the live 3-tier SQLite API benchmark (100/100 Platinum vs 56/100 OWASP vs 0/100 Vulnerable)
cargo run --bin adamant-sqlite-bench

# Run the 32 live adversarial containment & Ring-0 capsule torture simulations
cargo run --bin adamant-rogue-sim

# Run the Autonomous Multi-Agent LLM (ARTEX) kill-chain, zero-oracle & 10,800-mutation 9-protocol fuzzing suite
cargo run --bin adamant-artex-sim

# Build the complete GitHub Pages interactive portal & refresh README vector SVG scorecards
cargo run --bin adamant-pages-gen -- --out-dir ./gh-pages-dist --sync-readme-assets
```

### 6.1 Running `adamant-artex-sim` in the Future (Deterministic CI Mode vs. Opt-In Live LLM Planner Mode)

`adamant-artex-sim` is intentionally split into **two transparent modes** so automated CI never depends on external API keys while security engineers can also point a **real live LLM Planner** at the local `127.0.0.1` capsule sandbox fixture anytime:

1. **Phases 1-3 (Default Deterministic Zero-LLM Emulation & 9-Protocol Wire Fuzzer):** Runs 15 deterministic multi-step ARTEX-class TTP intents (including stolen single-tenant valid-key chaining), 90 zero-oracle differential probes (`0` existence-oracle bits), and `9 * --fuzz-iterations` (`10,800` default) seeded hostile wire mutations across all 9 protocol parsers.
2. **Phase 4 (Opt-In Live Multi-Turn LLM Planner + Worker Loop, activated via `--llm-model`):** Connects to a live LLM endpoint (**local Ollama / vLLM**, **OpenAI**, **Google Gemini OpenAI-compatible**, or **Anthropic Messages API**). Strictly scope-locked to the self-spawned in-process `127.0.0.1` capsule fixture, the live LLM inspects `openapi.json`, the RBAC route table, and the evolving `LlmSharedObservationGraph` over `--llm-rounds <N>` turns to dynamically invent edge-case probes while asserting 5 defensive invariants after every probe.

```bash
# 1. Standard deterministic zero-LLM verification (10,800 wire mutations, ~2s):
cargo run --bin adamant-artex-sim

# 2. Live local LLM Planner via Ollama / vLLM (defaults to http://127.0.0.1:11434/v1/chat/completions):
cargo run --bin adamant-artex-sim -- \
  --llm-model qwen2.5-coder:32b \
  --llm-rounds 6

# 3. Live cloud LLM Planner: OpenAI (or Google Gemini via --llm-api-url):
ADAMANT_LLM_API_KEY="$OPENAI_API_KEY" cargo run --bin adamant-artex-sim -- \
  --llm-provider openai-compatible \
  --llm-model gpt-4o \
  --llm-rounds 5 \
  --json-report ./adamant-reports/artex-openai.json

# 4. Live Google Gemini OpenAI-compatible endpoint:
ADAMANT_LLM_API_KEY="$GEMINI_API_KEY" cargo run --bin adamant-artex-sim -- \
  --llm-provider openai-compatible \
  --llm-api-url https://generativelanguage.googleapis.com/v1beta/openai/chat/completions \
  --llm-model gemini-2.5-pro \
  --llm-rounds 5

# 5. Live Anthropic Claude Planner:
ADAMANT_LLM_API_KEY="$ANTHROPIC_API_KEY" cargo run --bin adamant-artex-sim -- \
  --llm-provider anthropic \
  --llm-model claude-sonnet-4-5 \
  --llm-rounds 5

# 6. High-volume nightly stress fuzzing (25,000 x 9 = 225,000 wire mutations) + offline mock-LLM loop check:
cargo run --release --bin adamant-artex-sim -- \
  --fuzz-iterations 25000 \
  --seed 987654321 \
  --self-test-mock-llm \
  --json-report ./adamant-reports/artex-nightly.json

# 7. Non-destructive dry-run mode (0 POST/PUT/DELETE wire writes, 0 fuzz floods; emits raw HTTP/1.1 requests ONLY for found flaws):
cargo run --bin adamant-artex-sim -- \
  --dry-run \
  --dry-run-profile traditional-owasp \
  --dry-run-report ./adamant-reports/artex-dry-run.md \
  --json-report ./adamant-reports/artex-dry-run.json

# 8. 100% offline dry-run synthesis (0 network packets) from an existing adamant-api-audit report.json:
cargo run --bin adamant-artex-sim -- \
  --from-audit-report ./adamant-reports/api-ledger/report.json \
  --dry-run-report ./adamant-reports/api-ledger-dry-run.md

# 9. Verify adamant-capsule blocks valid legacy username/password credentials before reaching a wrapped app (hard-locked to 127.0.0.1):
ADAMANT_LEGACY_APP_PASSWORD="LegacyPasswordForInnerApp" cargo run --bin adamant-artex-sim -- \
  --username legacy_admin \
  --dry-run
```

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--fuzz-iterations <N>` | `1200` | Hostile structure-aware wire mutations executed per protocol surface (`9 * N` total mutations across TLS SNI, strict JSON/OpenAPI, SQL AST, Hybrid PQ `ML-KEM-768`/`ML-DSA-65`/CA certs, Postgres v3 wire, MariaDB v10 wire, RethinkDB `V1_0` ReQL, Redis RESP, and AMQP 0-9-1 / S3 `ADMS3V1` AEAD) |
| `--seed <u64>` | `2913214503` (`0xADA42027`) | Deterministic 64-bit SplitMix64 seed so any failure or audit run can be replayed identically |
| `--dry-run` | `false` | Non-destructive discovery mode (`0` mutating `POST`/`PUT`/`DELETE` calls, `0` fuzz floods); synthesizes raw RFC 9110 HTTP/1.1 requests strictly for vulnerabilities actually found |
| `--dry-run-profile <NAME>` | `hardened-capsule` | Local loopback fixture for `--dry-run`: `hardened-capsule` (`0` findings), `traditional-owasp`, or `vulnerable-legacy` |
| `--from-audit-report <PATH>` | *(omitted)* | Offline `adamant-api-audit` `report.json` input (implies `--dry-run` with `0` network packets transmitted) |
| `--dry-run-report <PATH>` | *(omitted)* | Output path for the Markdown report containing every discovered vulnerability and its raw HTTP/1.1 dry-run request block |
| `--username <USER>` | *(omitted)* | Legacy inner-app username used strictly on `127.0.0.1` to verify `adamant-capsule` rejects all 5 legacy password vectors (`Basic`, query `?username=&password=`, `X-Username`/`X-Password`, `POST /login`, JSON body) with `0` inner-app bypasses |
| `--password <PASS>` | *(from env)* | Legacy inner-app password (zeroized in RAM via `zeroize` and redacted as `<REDACTED_PASSWORD>` in stdout/Markdown/JSON; prefer `--password-env` so secrets never enter `argv`) |
| `--password-env <VAR>` | `ADAMANT_LEGACY_APP_PASSWORD` | Environment variable supplying the legacy inner-app password when `--username` is set |
| `--capsule-loopback-port <PORT>` | *(self-spawned)* | Optional `127.0.0.1:<PORT>` listener; preflight cryptographically verifies `x-adamant-server-signature` + `x-adamant-audit-chain` capsule provenance before sending any credential byte (external URLs/hosts are banned by design) |
| `--llm-model <MODEL>` | *(omitted)* | Activates **Phase 4 Live LLM Planner + Worker Loop** against the self-spawned `127.0.0.1` capsule fixture |
| `--llm-provider <KIND>` | `openai-compatible` | `openai-compatible` (Ollama, vLLM, OpenAI, Gemini OpenAI endpoint) or `anthropic` |
| `--llm-api-url <URL>` | *(auto)* | Overrides chat-completions / messages URL (`http://127.0.0.1:11434/v1/chat/completions` when no key is set, `https://api.openai.com/v1/chat/completions` with key, or `https://api.anthropic.com/v1/messages`) |
| `--llm-api-key-env <VAR>` | `ADAMANT_LLM_API_KEY` | Environment variable holding the LLM API key so secrets never appear in `/proc/<pid>/cmdline` |
| `--llm-rounds <1..20>` | `4` | Number of iterative Planner -> Worker -> Shared Observation Graph reasoning turns |
| `--self-test-mock-llm` | `false` | Spawns an in-process loopback mock OpenAI-compatible server to self-test the Phase 4 HTTP/JSON loop offline |
| `--json-report <PATH>` | *(omitted)* | Writes full machine-verifiable JSON report of Phases 1-3 and optional Phase 4 live LLM round telemetry |

---

## 7. Reverse Proxy & CDN SSL-Termination Settings (Cloudflare, AWS CloudFront & Nginx)

Because Adamant seals payloads inside `application/vnd.adamant-envelope+json` (`X25519 + HKDF-SHA256 + ChaCha20-Poly1305`) and signs `METHOD + PATH_AND_QUERY + CONTENT_SHA256 + TIMESTAMP + NONCE + KEY_ID` (excluding the outer `https://` vs `http://` scheme), **edge SSL termination never exposes decrypted JSON payloads to your CDN/proxy and never breaks Ed25519 signatures.**

However, because `adamant-capsule` signs the exact SHA-256 of outgoing response bytes (`x-adamant-server-content-sha256` + `x-adamant-server-signature`), **your reverse proxy or CDN must not mutate body bytes, strip query strings, or drop `x-adamant-*` / `Idempotency-Key` headers:**

### 7.1 Cloudflare Settings
- **SSL/TLS Mode:** **`Full (Strict)`** (TLS 1.3 to origin; **never** *Flexible* plain HTTP across the internet) + **Authenticated Origin Pulls (mTLS)**. Lock host `nftables` (`adamant-strip`) on `:443`/`:8443` to Cloudflare IPv4/IPv6 CIDRs to block direct-to-origin IP bypass.
- **Cache & Compression / Transform Rules:** For `/v1/*` (`application/vnd.adamant-envelope+json` and `application/problem+json`), set **Cache Eligibility = Bypass Cache**, **Compression = Off / Passthrough**, **Auto-Minify = Off**, **Rocket Loader = Off**, and **Email Obfuscation = Off** so Cloudflare never alters signed response bytes.
- **Headers & Query Strings:** Preserve all query parameters in original order and pass `x-adamant-*` + `Idempotency-Key` untouched (do not inject `X-Original-URL`, `X-Rewrite-URL`, or `X-HTTP-Method-Override`).

### 7.2 AWS CloudFront Settings
- **Protocol & Origin Lockdown:** Viewer Protocol Policy = **`HTTPS Only`** (`TLSv1.2_2021`+); Origin Protocol Policy = **`HTTPS Only`**. Restrict origin firewall ingress strictly to AWS Managed Prefix List **`com.amazonaws.global.cloudfront.origin-facing`** (or CloudFront VPC Origins).
- **Cache Policy & Compression:** Attach **`CachingDisabled`** (`4135ea2d-6df8-44a3-9df3-4b5a84be39ad`) and set **`Compress objects automatically = No` (`Compress: false`)** so CloudFront does not Gzip/Brotli-recompress Ed25519-signed response bodies.
- **Origin Request & Response Headers Policies:** Forward **All Query Strings** and headers `x-adamant-key-id`, `x-adamant-timestamp`, `x-adamant-nonce`, `x-adamant-content-sha256`, `x-adamant-signature`, `idempotency-key`, `content-type`; pass through all `x-adamant-server-*` and security headers untouched.

### 7.3 Nginx Same-Host Reverse Proxy (`TLS 1.3 -> http://127.0.0.1:8443`)
*(Bind `adamant-capsule` strictly to loopback `--listen 127.0.0.1:8443`; all Adamant headers use hyphens `x-adamant-*` so Nginx never drops them.)*

```nginx
server {
    listen 443 ssl http2;
    server_name api.example.com;

    ssl_protocols TLSv1.3;
    client_max_body_size 16k;

    # CRITICAL: Do not re-compress or alter Ed25519-signed envelope bytes
    gzip off;
    gunzip off;

    location / {
        proxy_pass http://127.0.0.1:8443;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header Connection "";
        proxy_request_buffering on;
        proxy_pass_request_headers on;
    }
}
```
