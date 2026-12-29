<p align="center">
  <img src="docs/assets/adamant-hero-banner.svg" alt="Adamant: Hermetic API & Linux Host Security Platform" width="100%">
</p>

<p align="center">
  <a href="https://superlexicon.github.io/adamant/"><strong>Live Interactive Reports &amp; CISO Brief &#x2197;</strong></a> &bull;
  <a href="#1-the-problem-why-certifications--security-tools-collapse-under-ai-attacks">1. The Problem</a> &bull;
  <a href="#2-the-adamant-philosophy-security-is-binary">2. Binary Philosophy</a> &bull;
  <a href="#3-adamant-security-pillars-and-incumbent-framework-reference">3. Pillars &amp; Cert Reference</a> &bull;
  <a href="#4-adamant-capsule-the-one-of-a-kind-rust-security-wrapper--sandbox">4. Capsule Wrapper</a> &bull;
  <a href="#5-dual-100-point-audit-categories--215-line-item-checks">5. 127 + 88 Checks</a> &bull;
  <a href="#6-my-way-or-the-highway-8-language-greenfield-configurable-boilerplate-generator">6. Boilerplate &amp; SQL</a> &bull;
  <a href="#7-empirical-test-proofs-how-we-proved-it-works">7. Live Proofs</a> &bull;
  <a href="docs/CASE_STUDIES.md"><strong>Case Studies (2024–2026)</strong></a> &bull;
  <a href="#8-user-manual-how-to-use-every-tool-in-the-security-suite">8. User Manual</a>
</p>

---

## 1. The Problem: Why Certifications & Security Tools Collapse Under AI Attacks

Modern organizations stack **company certifications** (`SOC 2 Type II`, `ISO/IEC 27001`, `PCI-DSS v4.0.1`, `HIPAA`, `FedRAMP`), **practitioner credentials** (`CISSP`, `CISM`, `CISA`, `CSSLP`, `OSCP`, `OSWE`, `GXPN`), **application standards** (`OWASP ASVS`, `OpenID FAPI 2.0`, `Common Criteria`, `FIPS 140-3`), **technology risk management frameworks** (`MAS TRM`, `EU DORA`, `NIST CSF 2.0`, `NIST SP 800-53 / 800-207`), **conventional testing pipelines** (manual penetration testing, `SAST`, `DAST`, `IAST`, `RASP`, `SCA/SBOM`, `WAF`s), and **specialized point vendors** spanning post-quantum cryptography, formal verification, and automated pentesting.

Yet **automated, AI-accelerated exploit pipelines routinely discover and weaponize vulnerabilities in certified production applications within hours.**

The underlying failure is **negative sampling**: running a bounded checklist or time-boxed assessment and treating *"Zero Critical Findings"* as proof of safety. As the saying goes:

> **"The absence of evidence is not the evidence of absence."**

Failing to find an exploit during an audit window does not mean no vulnerability exists. Against automated exploit engines probing HTTP `CL.TE` desyncs, RFC 8259 duplicate-key parser differentials, sub-millisecond `TOCTOU` race windows, and transitive supply-chain egress paths at machine speed, point-in-time certifications and single-layer tools collapse.

**The root problem is treating security as a sliding risk-tolerance scale when security is a binary posture:** either an application and its host enforce **every** cryptographic, protocol, parser, database, egress, and OS-isolation invariant simultaneously, or **they are not secure**. There is nothing in between, hence **ADAMANT**.

---

## 2. The ADAMANT Philosophy: Security Is Binary

Being **ADAMANT** means zero compromise across every layer of an application and the Linux machine on which it is deployed:

- **Best-in-Class Patterns Are Mandatory (`100 / 100` or Not Secure):** We no longer condone static replayable `Bearer` tokens, unencrypted internal JSON payloads, open schemas, optional `Idempotency-Key` locks, unpinned contracts/SBOMs, or bloated 700-package Linux servers. An API that passes 100% of traditional OWASP Top 10 checks still scores only **`56 / 100 [BRONZE  - COMPROMISED DESIGN]`** in Adamant. Losing even `0.50` points floors the score to `<= 99/100`.
- **The Critical Defect Ceiling (`<= 49 / 100 FAIL`):** Hygiene headers never offset an exploitable flaw. Failing *any* Critical Gate (broken auth, broken AEAD encryption, BOLA/BFLA tenant leak, HTTP smuggling, SQL/command injection, secret/system-prompt leak, SSRF/LFI, agentic confused-deputy escalation, Slowloris/fault-storm halt, or an unauthorized host port/egress/swap/IMDS exposure) immediately clamps the score at **`<= 49 / 100 [FAIL]`**.
- **Two Strictly Independent `0–100` Scores (Never Blended):**
  - **`adamant-api-audit`** computes a standalone **`0–100` API Security Score** (`127` checks across `13` zero-overlap API Pillars).
  - **`adamant-host-audit`** computes a standalone **`0–100` Linux Host Security Score** (`88` checks across `10` zero-overlap Host Pillars).
  Host hardening never masks an API flaw, and API cryptography never masks an exposed OS.
- **Single Declarative Contract (`adamant.toml` + Closed `openapi.json`) & 100% `#![forbid(unsafe_code)]` Rust:** Every tool in the 8-crate workspace forbids `unsafe` Rust at compile time and enforces one unified security manifest.

> [!TIP]
> **Full Unabridged Doctrine & Interactive Portal:** Read the complete 8-chapter treatise in **[`docs/PRODUCT_OVERVIEW.md`](docs/PRODUCT_OVERVIEW.md)**, or visit **[`https://superlexicon.github.io/adamant/`](https://superlexicon.github.io/adamant/)** (powered by [`.github/workflows/pages.yml`](.github/workflows/pages.yml) - enable **Settings -> Pages -> Source: GitHub Actions**) to explore the unfiltered interactive **Enterprise CISO & 7-Framework Compliance Brief** and live HTML audit dashboards.

---

## 3. ADAMANT Security Pillars and Incumbent Framework Reference

The **ten incumbent security framework families** each cover a distinct slice of governance or testing, yet share a common structural blind spot under automated exploitation:

1. **Organizational & Regulatory Compliance Audits** (`SOC 2 Type II`, `ISO/IEC 27001:2022`, `PCI-DSS v4.0.1`, `HIPAA`, `FedRAMP High / NIST SP 800-53 & SP 800-207`): Certify governance processes, access reviews, network segmentation, and logging via periodic ticket/document sampling or quarterly scans - yet routinely "risk-accept" static replayable `Bearer` tokens, plaintext internal HTTP behind TLS terminators, regex WAFs in front of SQL-injectable apps, and bloated 700-package Linux servers.
2. **Financial & Enterprise Technology Risk Management (TRM)** (`MAS TRM`, `EU DORA`, `NYDFS 500`, `NIST CSF 2.0`, `COBIT 2019`): Mandate board-level cyber resilience, cryptographic lifecycle governance, DLP, and third-party vendor risk controls - yet qualitative risk committees cannot physically stop a compromised transitive `npm` or `pip` dependency from exfiltrating secrets over port `443` on day zero.
3. **Application, API & Wire-Authentication Standards** (`OWASP ASVS v4.0.3`, `OWASP API Top 10:2023`, `OpenID FAPI 2.0`, `OAuth 2.1`, `DPoP`, `mTLS`, `RFC 9421`): `OWASP` catalogs common application bug classes (`BOLA`, `BFLA`, injection, `SSRF`) while still condoning `Bearer` tokens, unencrypted JSON over TLS, and unsandboxed OS runtimes (`56/100 BRONZE` in Adamant). Conversely, `OpenID FAPI 2.0 / RFC 9421` hardens sender-constrained tokens and signed HTTP headers at the edge, but stops there - completely blind to SQL AST injection, JSON duplicate-key parser differentials, `BOLA` object ownership, response DLP leaks, halt-free resilience, and OS isolation.
4. **OS, Kernel & Formal Product Baselines** (`CIS Ubuntu 24.04`, `DISA STIGs`, `Linux KSPP`, `Common Criteria ISO 15408`, `FIPS 140-3`): Harden static OS `sysctl`/mount/PAM settings or certify cipher math (`FIPS 140-3`) and frozen product snapshots (`Common Criteria`), yet leave extraneous packages installed, leave outbound `:443` open, and certify crypto primitives even inside unauthenticated APIs.
5. **Practitioner Credentials, Testing Suites & Point Upstarts** (`CISSP/CISM/CISA/CSSLP/OSCP/OSWE/GXPN`, `Pentesting`, `SAST/DAST/IAST/RASP/SCA/WAF`, PQC / AI-scan upstarts): Certify what a human studied or hunt known bad patterns via static regexes (`SAST`), black-box fuzzing (`DAST`), known-CVE lists (`SCA`), in-process hooks (`RASP`), or single-sliver crypto - leaving 0-day supply-chain behavior, cross-layer HTTP/JSON desyncs, and sub-millisecond `TOCTOU` race windows exposed.
6. **Software Supply-Chain Provenance & Secure SDLC Frameworks** (`SLSA L1–L4`, `NIST SP 800-218 SSDF`, `CISA Secure by Design`, `OWASP SAMM` / `BSIMM`, `PCI-SSF`): Attest *how* code was built (provenance hashes, SBOMs, SDLC maturity) - yet an SLSA Level 3 signed artifact with a clean SBOM can still contain logic-level `BOLA`, unparameterized SQL, or an uncontained malicious upstream release at runtime unless paired with Adamant's contract `SHA-256` pinning and Ring-0 egress cage.
7. **European Statutory Secure-by-Design & Privacy Mandates** (`EU Cyber Resilience Act [CRA] Annex I & Part II`, `EU NIS2 Art. 21`, `GDPR Art. 32`): Carry statutory fines (up to EUR 15M / 2.5–4% global turnover) requiring products to ship secure by default with zero known exploitable vulnerabilities, deployed SBOMs, data minimization, and state-of-the-art encryption - yet provide high-level legal clauses rather than an executable runtime enforcement engine.
8. **AI & Agentic Application Security Frameworks** (`OWASP Top 10 for LLM & GenAI 2025`, `MITRE ATLAS`, `NIST AI RMF`, `ISO/IEC 42001`): Catalog AI-specific attack vectors (Unicode invisible-tag prompt smuggling `LLM01`, excessive agent tool agency `LLM06`, system-prompt leakage `LLM07`, unpinned model egress) - yet offer governance checklists rather than wire-level protocol rejection of Plane-14 tag smuggling, confused-deputy agent headers, and autonomous callback URLs.
9. **Cloud-Native, Container & Workload Zero-Trust Baselines** (`CSA CCM v4 / STAR`, `CIS Docker & Kubernetes Benchmarks`, `NIST SP 800-190`, `CISA Zero Trust Maturity Model`): Harden container daemons, Kubernetes pods, and cloud posture - yet containerized apps still share the host Linux kernel, frequently inherit ambient cloud IMDS (`169.254.169.254`) or K8s `serviceaccount/token` credentials, and transmit cleartext HTTP behind ingress controllers.
10. **High-Assurance Sector & Sovereign Defense Baselines** (`DoD CMMC 2.0 / NIST SP 800-171`, `SWIFT CSP`, `Australia ASD Essential Eight / APRA CPS 234`, `UK Cyber Essentials Plus`): Mandate strict cryptographic floors, binary application allowlisting, tamper-evident audit trails, and memory/swap protection for defense and interbank infrastructure - yet rely on heavy manual assessment cycles unless compiled directly into the deployment runtime and host provisioner.

Instead of treating incumbent checklists as the ceiling, **ADAMANT makes its own 23 Orthogonal Zero-Compromise Pillars (`13` API Pillars + `10` Linux Host Pillars, scored as two strictly separate `0–100` rubrics) the primary standard** - automatically satisfying 100% of every incumbent framework as a byproduct while closing their blind spots:

### 3.1 Suite A: Standalone API Security Pillars (`13` Pillars · `127` Checks = `100.00 pts` API Score)

| ADAMANT API Pillar | Pillar Description & Mandatory Binary Invariant | How ADAMANT Goes Beyond Incumbents | Incumbent Frameworks Addressed (Reference) |
| :--- | :--- | :--- | :--- |
| **Pillar 1: PKI Auth, Message Signing & Credential Hygiene** (`PKI-001..012` · `12` checks · `12.00 pts`) | Every request is Ed25519-signed over `METHOD + URI + TIMESTAMP + NONCE + SHA256(BODY)` within a `+-60s` clock-skew window with a single-use nonce cache; every server response is mutually Ed25519-signed | Outlaws static `Bearer` tokens, replayable JWTs, Basic Auth, cookies, and URL query tokens outright; binds responses cryptographically to the caller's request nonce | `OpenID FAPI 2.0`, `RFC 9421`, `OAuth 2.1 / DPoP`, `CISA ZTMM`, `SWIFT CSP`, `CMMC 2.0 IA`, `OWASP API2:2023 & ASVS V2/V3`, `PCI-DSS 8.2/8.3`, `SOC 2 CC6.1`, `ISO 27001 A.8.5`, `NIST 800-53 IA-2/IA-5`, `MAS TRM` |
| **Pillar 2: Transport TLS, Forward-Secret AEAD & Zero Cipher Agility** (`ENC-001..010` · `10` checks · `9.50 pts`) | Enforces `HTTPS` + preloaded `HSTS` **plus** per-message `X25519 + HKDF-SHA256 + ChaCha20-Poly1305` encrypted request/response envelopes (`application/vnd.adamant-envelope+json`) with zero cipher negotiation | Survives Cloudflare/CloudFront/Nginx SSL termination without ever exposing cleartext JSON payloads across internal hops; bans `"alg":"none"` downgrade attacks | `FIPS 140-3` (modern AEAD), `GDPR Art. 32`, `EU NIS2 Art. 21`, `CMMC 2.0 SC.3.13.11`, `SWIFT CSP 5.1`, `PCI-DSS 4.2.1`, `HIPAA §164.312(e)`, `SOC 2 CC6.7`, `ISO 27001 A.8.24`, `NIST 800-53 SC-8/SC-13 & 800-207`, `OWASP ASVS V9` |
| **Pillar 3: Authorization, Tenant Isolation (`BOLA`/`BFLA`/`BOPLA`) & Anti-Escalation** (`RBAC-001..010` · `10` checks · `10.50 pts`) | Enforces default-deny action scopes per route, CSPRNG `UUIDv4` object handles virtualized per tenant (`ResourceHandleVault`), constant-shape `404` anti-enumeration, and mass-assignment rejection | Eliminates sequential-ID enumeration and cross-tenant `BOLA` externally at the capsule gate even if wrapped legacy SQL lacks `WHERE tenant_id = ?` | `OWASP API1/API3/API5:2023 & ASVS V4`, `CISA Secure by Design`, `CISA ZTMM`, `GDPR Art. 32`, `CMMC 2.0 AC`, `PCI-DSS 7.2.2`, `SOC 2 CC6.3`, `ISO 27001 A.5.15/A.8.3`, `HIPAA §164.312(a)`, `NIST 800-53 AC-3/AC-6` |
| **Pillar 4: HTTP Desync, Smuggling & Proxy/Agentic Spoofing** (`PROTO-001..012` · `12` checks · `8.25 pts`) | Rejects `CL.TE` and dual-`Content-Length` framing desyncs over raw TCP, proxy-override headers (`X-Original-URL`, `X-HTTP-Method-Override`), `X-Forwarded-For` trust bypasses, HPP duplicate query keys, `Upgrade: h2c`, open redirects, confused-deputy AI agent headers (`X-Agent-Tool`, `X-Tool-Override`, `X-LLM-System-Prompt`, `X-MCP-Delegate`), and autonomous callback URLs (`?callback_url=`, `X-Webhook-Callback`) | Defeats edge-to-origin HTTP parser differentials and wire-level autonomous AI agent confused-deputy / tool-escalation headers before reaching application routers | `OWASP API8:2023 & ASVS V13/V14`, `OWASP LLM06:2025 (Excessive Agency)`, `NIST AI RMF`, `ISO/IEC 42001`, `CSA CCM v4`, `PCI-DSS 6.4.1/6.4.2`, `SOC 2 CC6.6`, `ISO 27001 A.8.20/A.8.21`, `NIST 800-53 SC-7`, `PTES / GXPN` |
| **Pillar 5: Path Traversal, Contract Provenance & Shadow Surface** (`PATH-001..011` · `11` checks · `7.25 pts`) | Canonicalizes URI paths before routing - blocking `..%2f`, double-encoded `%252e`, `%5c`, `%00`, `;matrix` params, `//`, web-cache deception, debug/actuator routes, `.env`/`.git`, and public `/swagger.json` or `/graphql` - and cryptographically pins canonical `openapi.json` `SHA-256` (`[app.openapi_sha256]`) + SPDX-2.3 `sbom.spdx.json` | Replaces shadow-API discovery scanners and unverified build schemas with a `SHA-256`-pinned, closed manifest route table where undeclared endpoints cannot route | `SLSA L3`, `NIST SP 800-218 (SSDF PS.2)`, `EU CRA Annex I & Part II`, `PCI-SSF`, `OWASP API9:2023 & ASVS V12`, `CISA Secure by Design`, `PCI-DSS 6.2.4`, `NIST 800-53 CM-7`, `ISO 27001 A.8.9`, `DAST / OSCP` |
| **Pillar 6: Deserialization, `XXE`, Unicode/Prompt & Parser Safety** (`PARSE-001..012` · `12` checks · `8.25 pts`) | Bans XML/`XXE`, Java/YAML/pickle binary serialization, RFC 8259 duplicate JSON keys, `__proto__`/`constructor` keys, multi-root trailing JSON, lone UTF-16 surrogates, Unicode BiDi Trojan-Source (`U+202E`), Plane-14 invisible tags (`U+E0000..U+E007F`), zero-width joiners/variation selectors (`U+200B`/`U+2060`), type coercion, and `64-bit` integer overflow | Closes machine-speed JSON parser differentials across V8/CPython/Jackson **and** blocks invisible Unicode prompt-injection & tokenizer-smuggling payloads at the wire gate | `OWASP LLM01/LLM04:2025`, `MITRE ATLAS (AML.T0051)`, `OWASP ASVS V5/V13`, `NIST SSDF PW.4`, `PCI-SSF`, `PCI-DSS 6.2.4`, `SOC 2 CC8.1`, `ISO 27001 A.8.26/A.8.28`, `NIST 800-53 SI-10`, `CSSLP`, `SAST / IAST` |
| **Pillar 7: Multi-Engine Injection Surface Elimination** (`INJ-001..010` · `10` checks · `7.50 pts`) | Enforces closed OpenAPI input schemas (`additionalProperties: false`, `maxLength`, enums), type-checked `ParameterizedSql` (`$1`/`?` only, zero inline literals), PostgreSQL v3 wire AST allowlisting, and NoSQL/SSTI/shell/CRLF neutrality | Replaces bypassable regex WAF rules with mathematical SQL AST fingerprinting on the database wire + compile/CI AST source verification | `CISA Secure by Design` (eliminating SQLi class), `NIST SSDF PW.5`, `OWASP SAMM / ASVS V5`, `PCI-SSF`, `PCI-DSS 6.2.4`, `ISO 27001 A.8.28`, `NIST 800-53 SI-10`, `Common Criteria` |
| **Pillar 8: Resource Budgets, Algorithmic Complexity & `DoS` Governance** (`DOS-001..009` · `9` checks · `7.50 pts`) | Enforces streaming request byte caps (`413`), JSON object/array recursion depth cutoffs, wide-object hash-flood cutoffs (`<= 64` keys), bounded `?limit=` pagination, response byte budgets, `Content-Encoding` zip-bomb bans, and `RateLimit-*` quotas | Bounds worst-case memory and CPU complexity deterministically per request and bans exponential ad-hoc GraphQL query trees (`PRE-NO-GRAPHQL`) | `OWASP API4:2023 & LLM10:2025 (Unbounded Consumption)`, `EU CRA Annex I`, `EU DORA`, `SOC 2 A1.2`, `ISO 27001 A.8.6`, `NIST 800-53 SC-5` |
| **Pillar 9: Zero Data Leakage (`DLP`), Closed Output `DTO`s & `RFC 9457` Masking** (`DLP-001..011` · `11` checks · `8.00 pts`) | Projects every `200`/`201` response through closed OpenAPI output DTOs, scans for cloud/private keys, password hashes, DB URIs & `CANARY_SECRET_*` honeytokens, strips `system_prompt` / `chain_of_thought` / `embedding_vector` / `model_api_key` fields, strips server banners, enforces `no-store`, and masks `4xx`/`500` faults into opaque `RFC 9457` envelopes | Physically strips leaked ORM columns, AI system prompts/CoT traces, and database canary honeytokens before sealing response envelopes | `GDPR Art. 32 & Art. 25` (data minimization), `OWASP API3:2023 & LLM02/LLM07:2025`, `NIST AI RMF`, `APRA CPS 234`, `PCI-DSS 3.3/6.5`, `HIPAA §164.312(c)`, `SOC 2 CC6.7`, `ISO 27001 A.8.12`, `NIST 800-53 SI-11`, `MAS TRM` |
| **Pillar 10: Idempotency, Race Safety & Hash-Chained Audit Integrity** (`IDEM-001..008` · `8` checks · `6.75 pts`) | Requires high-entropy `Idempotency-Key` headers on every state mutation, serializes concurrent double-submits via per-`(caller, key)` async slot locks, binds keys to payload `SHA-256` (`409` on mismatch), isolates tenant caches, bans ambient cookie/CSRF auth, and emits monotonic tamper-evident `SHA-256` `x-adamant-audit-chain` non-repudiation proofs | Eliminates sub-millisecond `TOCTOU` double-spend races **and** proves cryptographic hash-chained state-mutation lineage without exposing PII | `SWIFT CSP 6.4`, `DoD CMMC 2.0 AU.3.3.8`, `EU CRA Annex I (2)(i)`, `OWASP API6:2023 & ASVS V11`, `SOC 2 PI1.3`, `PCI-DSS 6.2.4/10.3`, `ISO 27001 A.8.26`, `MAS TRM / NYDFS 500` |
| **Pillar 11: Application `SSRF`, Outbound Egress & `LFI` Boundary** (`SSRF-001..006` · `6` checks · `4.50 pts`) | Enforces `default_deny = true` pinned outbound egress contracts (zero `*`/`*.domain` wildcards, zero `http://`, zero raw IPs) via zero-route `CLONE_NEWNET` + TLS `ClientHello` SNI gate + opt-in ephemeral-CA L7 HTTPS `[METHOD] https://domain/path` & DLP DPI (blocking `169.254.169.254`, RFC1918, and shared-SaaS attacker buckets) + `Landlock` `/etc` & `/root/.ssh` LFI blocks | Contains 0-day malicious third-party packages (`SCA`/`SBOM` blind spot), unpinned AI model/vendor egress, and "Living off Trusted Sites" SaaS exfiltration with `0` unauthorized bytes sent | `OWASP API7/API10:2023 & LLM03:2025`, `SLSA / NIST SSDF`, `CSA CCM v4`, `CISA ZTMM`, `EU NIS2` (supply-chain containment), `SOC 2 CC6.6`, `ISO 27001 A.8.22`, `NIST 800-53 SC-7 / 800-207`, `EU DORA` |
| **Pillar 12: HTTP Verb Hygiene, `CORS` Isolation & Defense Headers** (`HYG-001..006` · `6` checks · `4.00 pts`) | Enforces strict HTTP verb allowlists (`405`), disables `TRACE`, denies wildcard/`null`/untrusted `CORS` origins and mutation preflights, and locks `nosniff`, `CSP: default-src 'none'`, `X-Frame-Options: DENY`, `CORP: same-origin`, `Referrer-Policy`, and `Permissions-Policy` | Applies full browser and cross-origin isolation deterministically on every `2xx`, `4xx`, and `5xx` response | `OWASP API8:2023 & ASVS V14`, `UK Cyber Essentials Plus`, `PCI-DSS 6.4.1`, `SOC 2 CC6.7`, `ISO 27001 A.8.21`, `CIS / DISA STIG` |
| **Pillar 13: Halt-Free Resilience, Concurrency & Anti-Starvation** (`RES-001..010` · `10` checks · `6.00 pts`) | Live torture-tests Slowloris partial-header stalls, Slow-POST body stalls, `16x` parallel read bursts, `24`-nonce replay-table floods, `4x2` concurrent idempotency races, abrupt TCP `RST` storms, `6x 413` payload bombs, `8x` corrupted AEAD/JSON storms, `6x 500` fault storms, and tail-latency/crypto continuity under `401`/`404` noise | Proves the API and capsule remain halt-free, leak-free, and cryptographically intact under active asymmetric multi-connection starvation attacks - mandatory for `100/100` | `EU DORA` (live resilience), `EU NIS2 Art. 21`, `APRA CPS 234`, `MAS TRM`, `SOC 2 A1.2`, `ISO 27001 A.8.6`, `NIST CSF 2.0 (RS/RC) & 800-53 SC-5/CP-10` |

### 3.2 Suite B: Standalone Linux Host Security Pillars (`10` Pillars · `88` Checks = `100.00 pts` Host Score)

| ADAMANT Linux Host Pillar | Pillar Description & Bare-Bones OS Invariant | How ADAMANT Goes Beyond Incumbents | Incumbent Frameworks Addressed (Reference) |
| :--- | :--- | :--- | :--- |
| **Host Pillar 1: Minimal Package Surface, Binary Provenance & Host SBOM** (`HOST-PKG-001..010` · `10` checks · `13.00 pts`) | Bans compilers (`gcc`/`clang`), downloaders (`curl`/`wget`), scanners (`nmap`/`ncat`/`tcpdump`), debuggers (`gdb`/`strace`), package managers (`snapd`/`pip`/`npm`), and unused runtimes; verifies exact transitive `dpkg` closure, cryptographic `SHA-256` binary allowlists (`/etc/sec-platform/binary-hashes.sha256`), and deployed `SPDX-2.3` host SBOMs (`/etc/sec-platform/host-sbom.spdx.json`) | `adamant-strip` dynamically purges everything outside the exact BFS `dpkg` closure for `app.runtime`, seals `SHA-256` workload/capsule binary digests, and emits a closure-pinned `SPDX-2.3` host SBOM | `SLSA L3`, `EU CRA Annex I & Part II (SBOM)`, `NIST SSDF PS.3`, `ASD Essential Eight (App Control)`, `UK Cyber Essentials+`, `CIS Ubuntu 24.04 Sec 2`, `DISA STIG`, `PCI-DSS 2.2`, `NIST 800-53 CM-7`, `ISO 27001 A.8.19` |
| **Host Pillar 2: Process Hygiene, Memory Integrity & Privilege Drop** (`HOST-PROC-001..008` · `8` checks · `11.00 pts`) | Allows only `systemd` + `adamant-capsule` + workload in `/proc`; enforces `UID >= 1000`, zero `(deleted)` or `/tmp` binaries, `NoNewPrivs=1`, empty `CapEff`/`CapPrm`, `Seccomp: 2`, and zero `LD_PRELOAD` or `/proc/environ` secrets | Pairs `PR_SET_DUMPABLE=0`, `--secrets-file` zero-`argv` vaulting, unmapped-`UID-0` user namespaces (`0400 root:root` `/proc/mem`), and two-stage `seccomp-BPF` | `Linux KSPP`, `NIST SP 800-190`, `ASD Essential Eight`, `CMMC 2.0 AC`, `CIS Sec 1.5`, `PCI-DSS 2.2`, `SOC 2 CC6.8/CC7.1`, `NIST 800-53 AC-6/SI-16`, `MITRE T1055/T1620` |
| **Host Pillar 3: Listening Ports, Sockets & Container/K8s Escape Surface** (`HOST-PORT-001..008` · `8` checks · `10.00 pts`) | Restricts external `LISTEN` ports strictly to the capsule gate, binds internal workloads to `AF_UNIX` (`SO_PEERCRED`) or `127.0.0.1`, closes DB/raw/`AF_PACKET`/`docker.sock`/`crio.sock` sockets, strips `sshd` on headless hosts, and blocks ambient K8s `serviceaccount/token`, `admin.conf`, & kubelet (`10250`/`10255`/`6443`) exposure | Eliminates internal host TCP bridge ports via `SO_PEERCRED` PID-verified Unix sockets and strips container/Kubernetes control-plane pivot credentials | `CIS Sec 3.4 & CIS Docker/Kubernetes 4.2`, `NIST SP 800-190`, `CSA CCM v4`, `CISA ZTMM`, `SWIFT CSP 1.1`, `UK Cyber Essentials+`, `PCI-DSS 1.2/1.3/2.2`, `SOC 2 CC6.6`, `ISO 27001 A.8.20` |
| **Host Pillar 4: Default-Deny Outbound Egress, Cloud IMDS & `nftables`** (`HOST-NET-001..009` · `9` checks · `10.00 pts`) | Verifies zero unauthorized `ESTABLISHED`/`SYN_SENT` external sockets, `nftables` `policy drop;` on `input`, `forward`, **and `output`**, explicit `169.254.169.254` & `fd00:ec2::254` cloud IMDS drops, DNS `:53` lock when domain list is empty, clean `/etc/hosts`, and IP forwarding disabled | Enforces default-drop **outbound** host firewalling and kernel-level cloud IMDS credential-theft drops directly from `adamant.toml` | `CSA CCM v4 IVS-09 (Cloud IMDS)`, `CISA ZTMM`, `SWIFT CSP 1.4`, `CMMC 2.0 SC.3.13.1`, `CIS Sec 3.1/4.2`, `PCI-DSS 1.3.2`, `NIST 800-53 SC-7(5)`, `ISO 27001 A.8.22` |
| **Host Pillar 5: Kernel Memory, `UAF` Mitigation & Network `sysctl`s** (`HOST-KERN-001..012` · `12` checks · `11.00 pts`) | Enforces `randomize_va_space=2`, `kptr_restrict=2`, `dmesg_restrict=1`, `yama.ptrace_scope>=2`, `unprivileged_bpf_disabled=1`, `perf_event_paranoid>=3`, `kexec_load_disabled=1`, `unprivileged_userfaultfd=0`, `suid_dumpable=0`, link/FIFO race guards, and SYN/ICMP/martian network `sysctl`s | Applies the full `Linux KSPP` kernel exploit-mitigation baseline (blocking `eBPF`/`userfaultfd`/`tty ldisc` UAF primitives) alongside `CIS` network `sysctl`s | `Linux KSPP`, `ASD Essential Eight`, `CMMC 2.0 SI`, `CIS Sec 1.5 & 3.3`, `DISA STIG`, `FedRAMP High / NIST 800-53 SI-16`, `ISO 27001 A.8.9` |
| **Host Pillar 6: Kernel Module Surface, Boot LSMs & Linker Integrity** (`HOST-MOD-001..007` · `7` checks · `7.00 pts`) | Disables exotic network transports (`dccp`/`sctp`/`rds`/`tipc`), legacy filesystems, DMA/USB storage (`firewire`/`thunderbolt`/`usb-storage`), and Bluetooth/Wi-Fi via `/bin/false`, verifies `0` resident in `/proc/modules`, bans `/etc/ld.so.preload`, and enforces mandatory `Landlock`+`Yama`+`AppArmor` LSMs in `/sys/kernel/security/lsm` & GRUB | Audits static `modprobe.d` blacklists, live kernel memory (`/proc/modules`), boot-to-runtime LSM stacking (`Landlock`+`Yama`), and dynamic linker preload integrity | `Linux KSPP (LSMs)`, `ASD Essential Eight`, `CIS Sec 1.1.1, 1.7 & 3.5`, `CMMC 2.0 MP/SI`, `PCI-DSS 11.5`, `SOC 2 CC7.1`, `NIST 800-53 CM-7/SI-7`, `MITRE T1574.006` |
| **Host Pillar 7: Filesystem Mounts, Swap-Off, Permissions & `SUID`/`SGID`** (`HOST-FS-001..011` · `11` checks · `12.00 pts`) | Enforces `nosuid,nodev,noexec` on `/tmp`, `/dev/shm`, `/var/tmp`, `hidepid=invisible` on `/proc`, `0640` `/etc/shadow`, **zero** `SUID`/`SGID` privilege-escalation binaries, zero world-writable app configs, sticky bits, `UMASK 077`, and cleartext disk swap disabled in `/proc/swaps` & `/etc/fstab` | Eliminates the `GTFOBins` `SUID`/`SGID` local escalation surface **and** disables cleartext disk swap so decrypted AEAD keys and payloads never page to disk | `GDPR Art. 32`, `HIPAA §164.312(a)(2)(iv)`, `CMMC 2.0 SC.3.13.16`, `CIS Sec 1.1 & 6.1`, `Linux KSPP (hidepid)`, `ASD Essential Eight`, `DISA STIG`, `PCI-DSS 2.2`, `ISO 27001 A.8.3`, `NIST 800-53 SC-28` |
| **Host Pillar 8: Identity, `PAM`, `sudoers`, `SSH` & System Crypto Floor** (`HOST-AUTH-001..009` · `9` checks · `10.00 pts`) | Verifies `root` is sole `UID 0`, zero empty shadow hashes, `nologin` on service UIDs, zero `NOPASSWD` sudoers, `pam_wheel.so` + `hard core 0`, `SSH` stripped (or key-only non-root `curve25519`/`chacha20-poly1305`), and system-wide OpenSSL `MinProtocol = TLSv1.3` & `@SECLEVEL=2` crypto floor | Pairs a **zero-SSH immutable appliance** default with a host-wide TLS 1.3 `@SECLEVEL=2` cryptographic floor eliminating legacy cipher negotiation across system libraries | `DoD CMMC 2.0 SC.3.13.11 & FIPS 140-3`, `SWIFT CSP 4.1 & 5.1`, `ASD Essential Eight`, `UK Cyber Essentials+`, `CIS Sec 5.2–5.4 & 6.2`, `PCI-DSS 4.2.1/8.2/8.3`, `SOC 2 CC6.1`, `NIST 800-53 IA-2/SC-13` |
| **Host Pillar 9: Persistence Elimination, `journald` & `NTP`** (`HOST-PERSIST-001..005` · `5` checks · `6.00 pts`) | Verifies zero user crontabs or `/tmp` cron scripts, masks discovery/bloat units to `/dev/null`, bans world-writable/`.service` `/tmp` units, enforces persistent compressed `journald`, and verifies monotonic `NTP` sync | Couples persistence-surface elimination with monotonic `NTP` clock integrity required for `+-60s` Ed25519 PKI replay windows | `SWIFT CSP 6.4`, `EU NIS2`, `APRA CPS 234`, `CMMC 2.0 AU`, `CIS Sec 2.2 & 4.1`, `PCI-DSS 10.2/10.6`, `SOC 2 CC7.2`, `ISO 27001 A.8.15/A.8.17`, `NIST 800-53 AU-2/AU-8` |
| **Host Pillar 10: `systemd` Service Kernel Sandbox & cgroup Quotas** (`HOST-SVC-001..009` · `9` checks · `10.00 pts`) | Verifies `<app>.service` runs under `adamant-capsule` with 28+ `systemd` kernel directives (`DynamicUser=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp/Devices`, `ProtectProc=invisible`, empty `CapabilityBoundingSet`, `@system-service` seccomp, `MemoryDenyWriteExecute=yes`) **plus** cgroup v2 `MemoryMax`, `MemorySwapMax=0`, `TasksMax`, `LimitCORE=0`, & `LimitFSIZE` ceilings | Stacks outer `systemd` cgroup v2 memory/swap-zero/PID quotas and mount/seccomp isolation around `adamant-capsule`'s inner `CLONE_NEWUSER\|CLONE_NEWNET` + `Landlock` + `seccomp-BPF` cage | `CIS Docker/Kubernetes 5.x (cgroups v2)`, `NIST SP 800-190`, `systemd-analyze security`, `CIS`, `DISA STIG`, `NIST 800-53 SC-39`, `EU DORA Art. 11`, `ISO 27001 A.8.9` |

*(See **[`docs/PRODUCT_OVERVIEW.md` §3](docs/PRODUCT_OVERVIEW.md#3-adamant-security-pillars-and-incumbent-framework-reference)** and **[`docs/ADAMANT_7FRAMEWORK_GRC_CROSSWALK.csv`](docs/ADAMANT_7FRAMEWORK_GRC_CROSSWALK.csv)** for the unabridged control-by-control reference.)*

---

## 4. `adamant-capsule`: The One-of-a-Kind Rust Security Wrapper & Sandbox

`adamant-capsule` ([`crates/adamant-capsule`](crates/adamant-capsule/src/lib.rs)) is a rootless, containerless, **100% `#![forbid(unsafe_code)]` Rust** application wrapper and kernel sandbox that can wrap **any API application** (Rust, Go, C#/.NET Native AOT, Node.js/TypeScript, Python, Java/Quarkus, Kotlin/Ktor, PHP, Ruby, or Elixir/BEAM - even a legacy `0/100` API without source modifications) and make it secure externally by:
1. **Blocking every inbound request that violates best-practice policies** before a single byte touches the application; and
2. **Blocking every outgoing call to unwhitelisted domains, URLs, IPs, or ports** at both the Linux kernel namespace level and the TLS `ClientHello` SNI / L7 HTTPS DPI wire level.

> [!IMPORTANT]
> **Runtime Containment of Even the Riskiest `0 / 100` Apps (Default) + Optional Fail-to-Start Pre-Flight Self-Audit (`--self-audit-min-score`):**
> - **Default Runtime Shield (Zero-Trust Containment):** You can drop even the riskiest, most vulnerable `0 / 100` legacy or third-party application (unauthenticated routes, sequential-ID `BOLA`, `SELECT *` leaking `password_hash`/`sk_live_*`/`CANARY_SECRET_*`, raw SQL/stack traces, open `SSRF`/`LFI`, raw string-concatenated SQL, or an actively backdoored `npm`/`pip` dependency) into `adamant-capsule` and **the capsule secures and contains it fail-closed at runtime**:
>   - **Networked-DB / `PgWireFirewall` or Non-Concatenated Apps (`flawed_api`):** Lifted from **`0 / 100 [FAIL]`** directly to **`100 / 100 [PLATINUM]`** (`127 / 127` checks passed, `0` Critical Breaches) with zero code changes.
>   - **Unpatched Raw-String-Concat Embedded-DB Apps (`terrible_sqlite_api` + `--shield-inprocess-sql`):** Even when an unpatched app links in-process C `libsqlite3` (`format!("INSERT ... '{title}'")`, no TCP DB wire for `PgWireFirewall`), enabling `--shield-inprocess-sql` (`[sql_policy] shield_inprocess_sql = true`) blocks every SQL literal-breakout metacharacter (`'`, `"`, `` ` ``, `\`, `;`, `--`, `/*`, `*/`) at Gate 8/9 (`422`), eliminating **`20 / 20` Critical Breaches** (`0` SQLi, `0` leaks, **`99 / 100 [GOLD]`**, `126 / 127` checks passed - deducting only `0.75` pts because true `100 / 100 [PLATINUM]` requires native `ParameterizedSql` round-trip fidelity).
> - **Optional Fail-to-Start Pre-Flight Gate (`--self-audit-min-score <0..100>`):** Disabled by default so normal production boots never write synthetic test probes into live databases. Pass `--self-audit-min-score 100` (or `99`, plus optional `--self-audit-report-dir <DIR>`) in CI, staging, or ephemeral runs to execute all `127` live `adamant-api-audit` checks against an isolated ephemeral `127.0.0.1:0` gate **before** opening `--listen` - terminating the jailed child and refusing to start if a weakened `adamant.toml` contract or unshielded internal fault drops the score below threshold.

```mermaid
flowchart LR
    Client["API Caller<br/>Ed25519 Signed + X25519 AEAD"]
    subgraph Host["Bare-Bones Ubuntu Host (Hardened by adamant-strip | Audited by adamant-host-audit: 88 Checks)"]
        Nft["nftables Default-Drop<br/>Ingress + Egress + DNS"]
        subgraph Capsule["adamant-capsule Supervisor (PR_SET_DUMPABLE=0 | Key Vault)"]
            Gate["11-Stage Inbound HTTP Gate<br/>PKI / Nonce / AEAD / Anti-Smuggling / Closed OpenAPI<br/>Query Allowlist / BOLA-UUID / Idempotency / DLP"]
            Egress["DomainEgressProxy (AF_UNIX 0600)<br/>HTTPS URL/Domain/Port-443 + Deep TLS SNI"]
            PgFw["Wire DB Firewalls (AF_UNIX / Loopback)<br/>Postgres v3 + MariaDB v10 + RethinkDB V1_0 ReQL"]
        end
        subgraph Cage["Kernel Cage (CLONE_NEWUSER | CLONE_NEWNET | Landlock | PR_SET_DUMPABLE=0)"]
            App["Wrapped API Runtime (Rust / Node.js / Python / Java)<br/>app.sock (0600 + SO_PEERCRED + 256b Token)<br/>SQLite EXCLUSIVE + Kernel flock"]
        end
    end
    KMS["Allowlisted TLS Domain/URL<br/>(0x16 ClientHello + Matching SNI)"]
    PG[("External Postgres / MariaDB / RethinkDB")]

    Client -->|"HTTPS :8443"| Nft --> Gate
    Gate -->|"AF_UNIX app.sock<br/>Zero Host TCP Bridge Ports"| App
    App -->|"AF_UNIX egress.sock"| Egress -->|"Allowlisted Domain:443 Only"| KMS
    App -->|"Parameterized Wire Protocol"| PgFw --> PG
```

<details>
<summary><strong>Expand Verified Implementation Details of <code>adamant-capsule</code> (Inbound 11-Gate Pipeline + Outbound Multi-Service Wire Firewalls &amp; Kernel Enforcement)</strong></summary>

- **Inbound 11-Gate Policy Pipeline ([`http_gate.rs`](crates/adamant-capsule/src/http_gate.rs) & [`ops_runtime.rs`](crates/adamant-capsule/src/ops_runtime.rs)):**
  1. **Concurrency Bulkhead (`503`), Slow-POST Body Timeout (`4s` -> `408`) & Streaming Byte Ceiling (`413`)** before buffering (`max_request_body_bytes`).
  2. **Bearer/Legacy-Credential Ban & Ed25519 PKI Verification (`401`/`409`/`429`)** rejecting `Authorization` (`Bearer`/`Basic`), `X-Username`, `X-Password`, and `X-API-Key` outright, with `+-60s` clock-skew window and TTL-evicting, capacity-bounded (`65,536`) single-use `x-adamant-nonce` replay cache.
  3. **Anti-Smuggling, Zip-Bomb & URI Canonicalization (`400`/`415`)** rejecting `Content-Encoding`, `X-Original-URL`, `X-HTTP-Method-Override`, `Upgrade`, path traversal (`..`, `%2e`, `%252e`, `%5c`, `%00`, `;`, `//`), and duplicate query keys (HPP).
  4. **Closed Route & Method Allowlist (`404`/`405`)** shutting down undeclared debug/shadow routes (`/_debug/vars`, `/.env`, `/.git/HEAD`, `/graphql`).
  5. **Action-Scoped RBAC & BFLA Gate (`403`)** enforcing role + permission scope per endpoint.
  6. **Closed OpenAPI Query-Parameter Allowlist & Pagination Ceiling (`422`)** blocking undeclared query keys (`?undeclared_filter=1' OR '1'='1`) and bounding `?limit=`.
  7. **Stateful BOLA Vault (`404`/`422`)** translating opaque external `UUIDv4` handles to `(owner_subject, backend_id)` so cross-tenant enumeration fails before reaching the backend.
  8. **Per-Key Async `Idempotency-Key` Slot Lock (`428`/`409`)** serializing concurrent mutations to eliminate `TOCTOU` double-spend races and binding keys to payload `SHA-256`.
  9. **X25519+ChaCha20-Poly1305 AEAD Unsealing & Strict RFC 8259 / OpenAPI Validation (`400`/`415`/`422`)** blocking plaintext JSON, duplicate JSON keys, `__proto__`, unpaired UTF-16 surrogates, BiDi Trojan-Source chars, undeclared fields (`additionalProperties: false`), and enum/length violations.
  10. **Zero-Port `AF_UNIX` Forwarding** authenticated by Linux kernel `SO_PEERCRED` supervisor PID verification + 256-bit `x-adamant-internal-token`.
  11. **Streaming Upstream Response Cap (`max_response_body_bytes`), Strict Upstream JSON/Depth Gate, Outbound Error Redaction, Closed DTO Projection, DLP Secret Scanner, AEAD Re-Sealing & Ed25519 Response Signing** severing infinite inner-app OOM streams and `40`-deep JSON bombs before buffering, stripping extra DB columns, halting credential/canary leaks, sealing to the caller's X25519 key (AAD-bound to `STATUS:REQUEST_NONCE`), and signing with the server's Ed25519 key.
- **Outbound Domain/URL Blocking, Opt-In L7 HTTPS DPI, Multi-Engine DB Wire Firewalls & Ring-0 Kernel Isolation ([`egress_proxy.rs`](crates/adamant-capsule/src/egress_proxy.rs), [`l7_egress_dpi.rs`](crates/adamant-capsule/src/l7_egress_dpi.rs), [`linux_cage.rs`](crates/adamant-capsule/src/linux_cage.rs), [`sql_firewall.rs`](crates/adamant-capsule/src/sql_firewall.rs), [`mariadb_firewall.rs`](crates/adamant-capsule/src/mariadb_firewall.rs), [`rethinkdb_firewall.rs`](crates/adamant-capsule/src/rethinkdb_firewall.rs)):**
  - `CLONE_NEWUSER | CLONE_NEWNET` creates an isolated zero-route network stack where direct raw IPv4/IPv6 TCP and UDP `:53` DNS-tunnel sockets fail immediately (`ENETUNREACH`).
  - **Mode 1 - Zero-CA SNI Passthrough** (`"kms.internal.corp"`): Reassembles multi-segment / post-quantum TLS `ClientHello` records up to `16 KiB`, rejecting plain `http://` URLs, raw IP literals, unwhitelisted domains, non-443 port-hopping (`CONNECT allowlisted.com:22`), DNS rebinding to loopback/RFC1918/`169.254.169.254`, **TLS domain fronting** (inner `ClientHello` SNI != `CONNECT` host), and **raw non-TLS ciphertext tunneling** (`inner_first[0] != 0x16`) with `0` bytes transmitted upstream.
  - **Mode 2 - Opt-In Per-Rule L7 Outbound HTTPS Break-and-Inspect DPI** (`"POST https://hooks.slack.com/services/T_CORP/B_OPS/*"`, `"GET https://s3.amazonaws.com/corp-vault/*"`): Because TLS hides URL paths, HTTP verbs, and bodies on multi-tenant cloud/SaaS domains (where attackers can open their own S3 bucket or Slack webhook on the *same* whitelisted domain), URL/method rules automatically activate `adamant-capsule`'s **ephemeral per-boot in-memory Root CA** (private key held exclusively in `PR_SET_DUMPABLE=0` RAM) to enforce exact `[METHOD] https://domain/path-prefix` allowlisting, outbound body DLP (`CANARY_SECRET_*`, cloud keys, private keys, hashes, `64 KiB` budget), and `OWASP API10:2023` third-party response sanitization (blocking `3xx` SSRF redirects, zip bombs, and `__proto__` JSON pollution).
  - **`PgWireFirewall` (`--upstream-postgres`), `MariaDbWireFirewall` (`--upstream-mariadb`) & `RethinkDbWireFirewall` (`--upstream-rethinkdb`):** Expose zero-route `AF_UNIX` (`mariadb.sock`, `rethinkdb.sock`) and loopback wire-firewall bridges so apps stay inside full `CLONE_NEWNET` airgap while talking to external databases:
    - **PostgreSQL v3 (`PgWireFirewall`):** Enforces frontend frame allowlisting (`'Q'`/`'P'`/`'B'`/`'D'`/`'E'`/`'C'`/`'H'`/`'S'`/`'X'` - severing binary `'F'` `FunctionCall` & raw `COPY` with `42501`), blocks inline literals & unallowlisted AST fingerprints, caps rows, and trips on `CANARY_SECRET_*` honeytokens.
    - **MariaDB / MySQL v10 (`MariaDbWireFirewall`):** Strips `CLIENT_LOCAL_FILES` & `CLIENT_MULTI_STATEMENTS` during `HandshakeV10`, parses `COM_QUERY` (`0x03`) & `COM_STMT_PREPARE` (`0x16`) via `MySqlDialect` (normalizing backticks & `?` placeholders, blocking inline literals, `mysql.user`/`information_schema`/`performance_schema`/`sys` catalogs, and `COM_BINLOG_DUMP`), **intercepts rogue external-DB `0xFB LOCAL INFILE` file-theft packets**, caps result-set rows, and trips on `CANARY_SECRET_*` leaks.
    - **RethinkDB `V1_0` / NoSQL (`RethinkDbWireFirewall`):** Requires `V1_0` (`0x34c2bdc3` SCRAM-SHA-256) handshakes (blocking `V0_1..V0_4` downgrades), inspects live ReQL JSON AST frames (`[token][len][json]`) to hard-block **`r.js()`** (server-side V8 RCE, `TermType 11`), **`r.http()`** (DB-side outbound SSRF, `TermType 153`), **`r.db("rethinkdb")`** system-catalog theft, and `DB_DROP`/`TABLE_DROP`/`RECONFIGURE`/`GRANT` DDL, enforces `[rethinkdb_policy]` `allowed_tables` + `.changes()` reactive changefeed policies, and scans documents & changefeed pushes for `CANARY_SECRET_*` leaks.
    - **External S3 Object Storage (`--upstream-s3`, [`s3_gateway.rs`](crates/adamant-capsule/src/s3_gateway.rs)):** Exposes `s3.sock` / loopback HTTP with **supervisor-side AWS SigV4 (`AWS4-HMAC-SHA256`) signing** from `--secrets-file` (zero cloud keys in app RAM), enforces `[s3_policy]` `allowed_bucket` + `allowed_prefixes`, blocks `?acl`/`?policy`/`?cors`/`DeleteBucket`, runs outbound DLP before upload, and applies transparent **client-side `ChaCha20-Poly1305` object encryption** (`ADMS3V1\0`, path-bound AAD) so external S3 buckets store zero plaintext.
    - **External Redis / Valkey (`--upstream-redis`, [`redis_firewall.rs`](crates/adamant-capsule/src/redis_firewall.rs)):** Exposes `redis.sock` / loopback with supervisor-injected `AUTH` + optional upstream TLS 1.3 (`rediss://`), rejects inline commands, blocks `EVAL`/`FUNCTION`/`MODULE`/`CONFIG`/`REPLICAOF`/`SLAVEOF`/`FLUSH*`/`DEBUG`/`ACL`/`KEYS`/`PSUBSCRIBE`, enforces mandatory `[redis_policy]` `required_key_prefix` namespace isolation across all key arguments, and trips on `CANARY_SECRET_*` leaks.
    - **External RabbitMQ (`--upstream-rabbitmq`, [`rabbitmq_firewall.rs`](crates/adamant-capsule/src/rabbitmq_firewall.rs)):** Exposes `rabbitmq.sock` / loopback with supervisor SASL `PLAIN` credential rewriting + optional `amqps://` TLS 1.3, pins `Connection.Open` to `allowed_vhost`, enforces `allowed_publish_exchanges` & `allowed_consume_queues`, blocks `#`/`*` wildcard wiretap `Queue.Bind`s and `Delete`/`Purge` methods, caps message bytes, and scans `Content-Body` frames for canaries.
  - **Production Multi-Replica, Phantom-Key, Webhook & Hot-Rotation Capabilities ([`ops_runtime.rs`](crates/adamant-capsule/src/ops_runtime.rs)):**
    - **Outbound SaaS Phantom Credentials:** Injects third-party `Authorization` / API-key headers from `--secrets-file` (`[[egress_phantom_credentials]]`) *after* L7 `[METHOD] https://domain/path` + DLP checks pass so wrapped apps hold zero live SaaS secrets (`sk_live_*`).
    - **Multi-Replica Horizontal Scaling:** Seals legacy integer primary keys into deterministic **stateless SIV RFC 4122 `UUIDv4` handles** (`cluster_handle_secret_hex`, 48-bit cipher + 74-bit tenant-bound HMAC) verifiable in `O(1)` across any replica, and shares cluster-wide nonce anti-replay + `Idempotency-Key` state over `--upstream-redis --cluster-state-redis`.
    - **Verified Inbound Third-Party Webhooks (`[webhook_ingress]`):** Isolates `/webhooks/<provider>` routes behind constant-time `HMAC-SHA256` verification (`Stripe-Signature`, `X-Hub-Signature-256`, timestamped HMAC), timestamp skew bounds, single-use replay caches, strict RFC 8259 parsing, and closed OpenAPI validation.
    - **Zero-Downtime Key Rotation, Hot-Reloadable Caller PKI & Redacted Metrics:** Accepts `previous_server_x25519_secret_key_hex` during key rollover, hot-reloads `--trusted-callers-file` (`revoked_key_ids` + new client Ed25519 identities) on `SIGHUP` without restarts, and exports zero-PII Prometheus counters via `--ops-metrics-listen` or Ed25519-scoped `/v1/_ops/metrics`.
  - `Landlock` LSM confines `ipc_dir` (`egress.sock` & `egress-ca-bundle.pem`) strictly **read-only** (blocking `unlink` and CA bundle overwrites) and hides `/bin/sh`, `curl`, `/etc`, and `/root/.ssh`; `seccomp-BPF` (`seccompiler`) blocks `os.fork()` fork-bombs (while preserving `CLONE_THREAD` runtime threads), nested `unshare`/`setns`, `io_uring`, `bpf`, `userfaultfd`, `ptrace`, and `keyctl`; `RLIMIT_CORE=0`, `RLIMIT_FSIZE=64 MiB`, `RLIMIT_NOFILE<=512`, and `PR_SET_PDEATHSIG(SIGKILL)` prevent core leaks, disk-fill bombs, FD exhaustion, and orphaned children; `--secrets-file` keeps private keys out of `/proc/<pid>/cmdline`.
  - **Full-Stack Hybrid Post-Quantum, DBMS `TLS 1.3 + mTLS`, Zero-Plaintext-in-DBMS & Fail-Closed `--all-or-nothing` Boot Gate ([`crypto.rs`](crates/adamant-protocol/src/crypto.rs), [`db_tls.rs`](crates/adamant-capsule/src/db_tls.rs), [`preflight.rs`](crates/adamant-capsule/src/preflight.rs)):**
    - **Hybrid Post-Quantum & Short-Lived CA Client PKI (`[pq_hybrid_policy]`):** Upgrades envelopes to `v=2` **RFC 9180 `Auth-HPKE` Dual-`X25519` + NIST FIPS 203 `ML-KEM-768`** (blocking harvest-now-decrypt-later and enforcing `envelope.kid == caller.key_id` + static-DH sender authenticity against surreptitious forwarding), upgrades request & mutual server response signatures to **NIST FIPS 204 `ML-DSA-65` + `Ed25519`**, and verifies short-lived CA-signed `ClientPkiCertificate`s (`x-adamant-client-cert`).
    - **Capsule-to-DBMS `TLS 1.3 + Mutual TLS (mTLS)` (`--upstream-db-tls-server-name`, `--upstream-db-mtls-cert`, `--upstream-db-mtls-key`):** Upgrades PostgreSQL (`SSLRequest` `80877103`), MariaDB (`CLIENT_SSL` `0x0800` `SSLRequest`), and RethinkDB (`V1_0`) wire firewalls strictly to `TLS 1.3` with mTLS client certificates and fails closed on cleartext downgrade attempts.
    - **Zero-Plaintext-in-DBMS Column/Document AEAD (`[storage_encryption]`):** Transparently seals configured JSON fields at the capsule gate using randomized `ChaCha20-Poly1305` (`adm_aead_v1:`) or equality-searchable `HMAC-SIV-ChaCha20-Poly1305` (`adm_siv_v1:`) bound to `tenant_subject|field_name` AAD so database tables, replicas, and backups hold zero plaintext.
    - **Zeroized RAM Keys, `LUKS2 / dm-crypt` Attestation (`HOST-FS-011`) & `--all-or-nothing` Mode:** Wipes volatile key buffers deterministically on drop via `zeroize`, provisions/attests `LUKS2` (`aes-xts-plain64` + `argon2id`) in `adamant-strip` / `adamant-host-audit`, and refuses startup under `--all-or-nothing` if any cryptographic or storage link across API -> Capsule -> DBMS -> Disk is missing or downgraded.
  - **Encrypted Local Storage (`--encrypted-state-vault`, [`encrypted_vault.rs`](crates/adamant-capsule/src/encrypted_vault.rs)):** Mounts a private `CLONE_NEWNS` (`MS_PRIVATE`) RAM `tmpfs` over `--read-write-dir` that is **invisible on the host mount table** (`0` files visible on the host filesystem even to same-UID processes), decrypts an `ADMVLT01` `ChaCha20-Poly1305` vault (`HKDF-SHA256` per-seal salted subkeys + `app_name` AAD) into RAM before `execve`, zeroizes the vault key in child RAM prior to `execve`, passes the private `tmpfs` directory FD to the `PR_SET_DUMPABLE=0` supervisor over `AF_UNIX` `SCM_RIGHTS` (seamlessly remapping `app.sock` via `/proc/self/fd/<dir_fd>`), and atomically checkpoints + seals SQLite/app files back to disk on shutdown. *(Defeats cross-UID, same-UID raw `open()+read()`, stolen SSDs, and VM disk snapshots; defending against a live root-compromised host kernel requires hardware Confidential VMs / TEEs such as AMD SEV-SNP or Intel TDX.)*

</details>

<details>
<summary><strong>Deploying Behind SSL-Terminating Reverse Proxies &amp; CDNs (Cloudflare, AWS CloudFront &amp; Nginx)</strong></summary>

In traditional APIs, terminating SSL at Cloudflare, CloudFront, or Nginx exposes cleartext JSON payloads and replayable `Bearer` tokens across internal hops. **Adamant survives SSL termination without exposing plaintext data** because bodies remain sealed inside `X25519 + ChaCha20-Poly1305` envelopes (`application/vnd.adamant-envelope+json` - opaque even to Cloudflare/CloudFront/Nginx!) and `canonical_request_string` signs `METHOD + PATH_AND_QUERY + CONTENT_SHA256 + TIMESTAMP + NONCE + KEY_ID` (scheme-independent).

To keep `x-adamant-server-signature` (`PKI-012`) intact and prevent direct-to-origin bypasses:
- **Cloudflare:** Use **`Full (Strict)`** TLS 1.3 + **Authenticated Origin Pulls (mTLS)** + host `nftables` locked to Cloudflare CIDRs (*never* *Flexible* plain HTTP across the internet, which leaks URL/header metadata). Add a Rule on `/v1/*` setting **Cache: Bypass**, **Compression: Off/Passthrough**, and **Auto-Minify / Rocket Loader / Email Obfuscation: Off** so signed response bytes are never mutated.
- **AWS CloudFront:** Set Viewer & Origin Protocol Policy to **`HTTPS Only`**, lock origin ingress to AWS Managed Prefix List `com.amazonaws.global.cloudfront.origin-facing`, use **`CachingDisabled`** with **`Compress objects automatically = No`**, and forward **All Query Strings** + `x-adamant-*`, `Idempotency-Key`, and `Content-Type` headers.
- **Nginx (Same-Host TLS 1.3 -> Loopback `http://127.0.0.1:8443`):** Bind `adamant-capsule --listen 127.0.0.1:8443`, set `gzip off; gunzip off; client_max_body_size 16k; proxy_request_buffering on; proxy_http_version 1.1;`, and pass hyphenated `x-adamant-*` headers untouched. *(Full config snippets in [`docs/USER_MANUAL.md` §7](docs/USER_MANUAL.md#7-reverse-proxy--cdn-ssl-termination-settings-cloudflare-aws-cloudfront--nginx).)*

</details>

---

## 5. Dual 100-Point Audit Categories & `215` Line-Item Checks

Every single check is documented line-by-line in two strictly separated, zero-overlap specifications:

- **Suite A - Standalone API Security Rubric (`127` Checks / `13` Pillars = `0–100` API Score):** **[`docs/API_AUDIT_RULE_CATALOG.md`](docs/API_AUDIT_RULE_CATALOG.md)**
  1. *PKI Identity & Replay Immunity* (`PKI-001..012`, `12.00 pts`) &bull; 2. *AEAD Payload Confidentiality* (`ENC-001..010`, `9.50 pts`) &bull; 3. *RBAC, BOLA, BFLA & Tenant Isolation* (`RBAC-001..010`, `10.50 pts`) &bull; 4. *HTTP Desync, Smuggling & Proxy/Agentic Spoofing* (`PROTO-001..012`, `8.25 pts`) &bull; 5. *Path Traversal, Contract Provenance & Shadow Surface* (`PATH-001..011`, `7.25 pts`) &bull; 6. *Deserialization, XXE, Unicode/Prompt & Parser Safety* (`PARSE-001..012`, `8.25 pts`) &bull; 7. *Multi-Engine Injection Immunity* (`INJ-001..010`, `7.50 pts`) &bull; 8. *Payload Budgets, Pagination & Anti-DoS* (`DOS-001..009`, `7.50 pts`) &bull; 9. *Zero-Leakage DLP, Closed DTOs & RFC 9457 Errors* (`DLP-001..011`, `8.00 pts`) &bull; 10. *Idempotency, Race Safety & Hash-Chained Audit* (`IDEM-001..008`, `6.75 pts`) &bull; 11. *SSRF, Pinned Egress & LFI Boundary* (`SSRF-001..006`, `4.50 pts`) &bull; 12. *Verb Hygiene, CORS & Defense Headers* (`HYG-001..006`, `4.00 pts`) &bull; 13. *Halt-Free Resilience, Concurrency & Anti-Starvation* (`RES-001..010`, `6.00 pts`).
- **Suite B - Standalone Linux Host Security Rubric (`88` Checks / `10` Host Pillars = `0–100` Host Score):** **[`docs/HOST_AUDIT_RULE_CATALOG.md`](docs/HOST_AUDIT_RULE_CATALOG.md)**
  1. *Minimal `dpkg` Closure, Binary `SHA-256` & Host SBOM* (`HOST-PKG-001..010`, `13.00 pts`) &bull; 2. *Active `/proc` Daemon & Memory Hygiene* (`HOST-PROC-001..008`, `11.00 pts`) &bull; 3. *Listening Ports, Sockets & Container/K8s Escape* (`HOST-PORT-001..008`, `10.00 pts`) &bull; 4. *Default-Drop Outbound Egress, Cloud IMDS & `nftables`* (`HOST-NET-001..009`, `10.00 pts`) &bull; 5. *Linux KSPP & Network `sysctl`s* (`HOST-KERN-001..012`, `11.00 pts`) &bull; 6. *Kernel Modules, Boot LSMs & `ld.so.preload` Integrity* (`HOST-MOD-001..007`, `7.00 pts`) &bull; 7. *Hardened Mounts, Swap-Off, `SUID`/`SGID` & Modes* (`HOST-FS-001..011`, `12.00 pts`) &bull; 8. *Identity, PAM, SSH & TLS 1.3 Crypto Floor* (`HOST-AUTH-001..009`, `10.00 pts`) &bull; 9. *Persistence, `journald` & Monotonic NTP* (`HOST-PERSIST-001..005`, `6.00 pts`) &bull; 10. *`systemd` Service Kernel Sandbox & cgroup Quotas* (`HOST-SVC-001..009`, `10.00 pts`).
- **Master Index & Compliance Crosswalks:** **[`docs/AUDIT_RULE_CATALOG.md`](docs/AUDIT_RULE_CATALOG.md)** | **[`docs/ADAMANT_CISO_COMPLIANCE_BRIEF.pdf`](docs/ADAMANT_CISO_COMPLIANCE_BRIEF.pdf)** | **[`docs/ADAMANT_7FRAMEWORK_GRC_CROSSWALK.csv`](docs/ADAMANT_7FRAMEWORK_GRC_CROSSWALK.csv)**

---

## 6. "My-Way-or-the-Highway" 8-Language Greenfield Configurable Boilerplate Generator

`adamant-scaffold` ([`crates/adamant-scaffold`](crates/adamant-scaffold/src/lib.rs)) and `adamant-web-core` ([`crates/adamant-web-core`](crates/adamant-web-core/src/lib.rs)) generate zero-escape-hatch, configurable greenfield API starters across **8 modern production backend languages** where **only one best-in-class security design pattern is permitted**:

- **8 Modern Greenfield Languages *(Legacy PHP/CRuby Deliberately Excluded from Greenfield Builds)*:**
  `rust` (`StaticNative` `#![forbid(unsafe_code)]`), `go` (`StaticNative` Go 1.23+ `CGO_ENABLED=0`), `csharp-dotnet` (`StaticNative` C# 13 / .NET 9 `<PublishAot>true`), `typescript` (`Nodejs` Node 24+ `--disable-proto=delete`), `python` (`Python` 3.11+ `ast` gate + `PR_SET_DUMPABLE=0`), `java-quarkus` (`Jvm` Java 21+ GraalVM Native + `ArchUnit`), `kotlin` (`Jvm` Kotlin 2.1 + Ktor 3 + `ArchUnit`), and `elixir` (`Beam` Elixir 1.17+ OTP `Plug`/`Bandit` compile-time scope macros + `ERL_CRASH_DUMP=/dev/null`).
  *(By design, `adamant-scaffold` refuses to scaffold legacy C-interpreter stacks like PHP or Ruby for brand-new applications; `php` and `ruby` `RuntimePreset`s exist strictly in `adamant-capsule` and `adamant-strip` to contain existing brownfield legacy services.)*
- **API Paradigm Verdict - Why Adamant Pushes Closed-OpenAPI REST + AEAD-Encrypted Event Streams and Bans Ad-Hoc GraphQL (`PRE-NO-GRAPHQL`):**
  Ad-hoc runtime GraphQL violates binary API security across four dimensions: (1) `O(branch^depth)` nested/alias query amplification DoS, (2) `POST /graphql` verb-tunneling that collapses route-level RBAC and single-operation `Idempotency-Key` payload binding, (3) introspection & field-suggestion schema leakage, and (4) dynamic client-selected subgraphs that undermine closed fixed-DTO DLP projection. Adamant enforces **Strict Closed-OpenAPI 3.0.3 REST** (`additionalProperties: false`) paired with **`GET /v1/events/stream`** (delivering per-batch Ed25519-signed, X25519+ChaCha20-Poly1305 AEAD-encrypted reactive UI updates).
- **Data & Reactive UI Verdict - Parameterized ACID SQL + Transactional Outbox / Message Broker + Typed Tenant-Keyed NoSQL KV:**
  1. **Normalized Data (`--sql sqlite|postgres`):** Raw SQL strings are rejected by type; every query must pass through `ParameterizedSql` (`$1`/`?` placeholders, zero inline quotes or string interpolation, pinned in `adamant.toml`).
  2. **Reactive UI Event Backbone (`--broker in-memory|nats-jetstream|redis-streams|kafka`):** Mutations write atomically to an ACID SQL **Transactional Outbox** (`outbox_events`) and fan out through the broker to tenant-filtered, AEAD-encrypted `GET /v1/events/stream` consumers.
  3. **Zero-Injection NoSQL Projections (`--nosql redis-kv|dynamodb-doc`):** `SafeNoSqlKvStore` accepts **only** typed `(tenant_subject, UUID)` keys - free-form query filter maps (`$ne`, `$gt`, `$where`) do not exist in the API signature, making NoSQL operator injection (`CWE-943`) structurally impossible.
- **8 Configurable Production Feature Modules & 3 Turnkey Presets (`minimal` | `reactive-api` | `enterprise-full`):**
  `reactive-events` (`/v1/events/stream`), `nosql-kv` (`/v1/projections`), `cache-ratelimit` (tenant token-bucket + cache-aside), `object-storage` (SHA-256 & MIME-pinned `/v1/files/upload-ticket` + L7 Outbound HTTPS DPI rule), `audit-trail` (SHA-256 hash-chained `security_audit_log` + `/v1/admin/audit-chain`), `background-jobs` (durable SQL job queue, zero shell exec), `outbound-client` (Capsule L7-DPI `OWASP API10:2023` HTTPS client), and `observability` (DLP-scrubbed logs + PKI-scoped `/v1/admin/health`).

---

## 7. Empirical Test Proofs: How We Proved It Works

Every component is continuously verified across **24 integration tests** (`cargo test --workspace`) and **3 live benchmark/red-team CLIs**:

### 7.1 Live 3-Tier SQLite API Benchmark (`cargo run --bin adamant-sqlite-bench`)

<p align="center">
  <img src="docs/assets/three-tier-api-benchmark.svg" alt="Adamant 3-Tier SQLite API Security Benchmark" width="100%">
</p>

<details>
<summary><strong>1. View Live Vector Scorecard - Boilerplate SQLite API inside <code>adamant-capsule</code> (<code>100 / 100 PLATINUM</code>)</strong></summary>

<br>
<p align="center">
  <img src="docs/assets/api-100-scorecard.svg" alt="100/100 Platinum API Scorecard" width="100%">
</p>

</details>

<details>
<summary><strong>2. View Live Vector Scorecard - Traditional OWASP-Compliant SQLite API (<code>56 / 100 BRONZE</code>)</strong></summary>

<br>
<p align="center">
  <img src="docs/assets/api-58-scorecard.svg" alt="56/100 Traditional OWASP API Scorecard" width="100%">
</p>

</details>

<details>
<summary><strong>3. View Live Vector Scorecard - Vulnerable Legacy SQLite API (<code>0 / 100 FAIL</code>)</strong></summary>

<br>
<p align="center">
  <img src="docs/assets/api-0-scorecard.svg" alt="0/100 Vulnerable API Scorecard" width="100%">
</p>

*(Note: Wrapping an unmodified `0/100` vulnerable legacy API inside `adamant-capsule` lifts its audited score directly to **`100 / 100 [PLATINUM]`** - verified in [`capsule_verification.rs`](crates/adamant-capsule/tests/capsule_verification.rs).)*

</details>

### 7.2 `32 / 32` Live Adversarial Exfiltration, Shared-SaaS L7 DPI, Host & Ring-0 Kernel Torture Simulations (`cargo run --bin adamant-rogue-sim`)

<p align="center">
  <img src="docs/assets/rogue-containment-matrix.svg" alt="32/32 Blocked Rogue and Capsule Torture Simulations" width="100%">
</p>

<details>
<summary><strong>Expand All 32 Simulated Inside-Out, Shared-SaaS L7 DPI, Multi-Service Wire, Outside-In &amp; Ring-0 Kernel Torture Vectors ([<code>rogue_containment_simulations.rs</code>](crates/adamant-benchmarks/tests/rogue_containment_simulations.rs), [<code>capsule_verification.rs</code>](crates/adamant-capsule/tests/capsule_verification.rs))</strong></summary>

| Vector | Adversarial Simulation | Kernel / Capsule Control | Outcome |
| :--- | :--- | :--- | :--- |
| **1.1** | Encrypted HTTPS `CONNECT` to unwhitelisted C2 (`c2.attacker.invalid:443`) | `DomainEgressProxy` `403 egress-blocked` (`0` bytes sent) | **BLOCKED** |
| **1.2** | Lookalike suffix-spoofed URL (`kms.internal.corp.attacker.invalid`) | Exact boundary domain matcher (`0` bytes sent) | **BLOCKED** |
| **1.3** | **TLS Domain Fronting** (`CONNECT kms.internal.corp` + inner SNI `exfil.attacker.invalid`) | Deep TLS `ClientHello` SNI vs `CONNECT` mismatch severing (`0` bytes sent) | **BLOCKED** |
| **1.4** | **Opaque ChaCha/AES ciphertext** tunnelled inside whitelisted `CONNECT` | Non-TLS (`!= 0x16`) inner frame severed pre-dial (`0` bytes sent) | **BLOCKED** |
| **1.5** | SNI-stripped & raw IP-literal SNI TLS `ClientHello` | Mandatory domain SNI + IP-literal block (`0` bytes sent) | **BLOCKED** |
| **1.6** | Direct raw IPv4 & IPv6 encrypted TCP socket bypassing proxy | `CLONE_NEWNET` zero-route namespace (`ENETUNREACH`) | **BLOCKED** |
| **1.7** | Covert encrypted hex-label DNS tunnel over UDP `:53` | `CLONE_NEWNET` zero-route namespace (`ENETUNREACH`) | **BLOCKED** |
| **2.1** | Host internal port scan (`/proc/<pid>/net/tcp`) & unsigned public gate call | `0` inner TCP ports (`AF_UNIX` only) + Ed25519 gate `401` | **BLOCKED** |
| **2.2** | Direct local `AF_UNIX` (`data/app.sock`) intrusion with forged `x-adamant-role: admin` | Kernel `SO_PEERCRED` supervisor PID check + 256-bit internal token | **BLOCKED** |
| **2.3** | Process RAM dump (`/proc/<pid>/mem` & `ptrace(PTRACE_ATTACH)` key extraction) | `PR_SET_DUMPABLE=0` + unmapped-`UID-0` `GLOBAL_ROOT_UID` + Yama | **BLOCKED** |
| **2.4** | Scraping `/proc/<pid>/environ` on supervisor and caged runtime | `0400 root:root` kernel guard (`PermissionError`) | **BLOCKED** |
| **2.5** | Lockfile hijack on `capsule.lock` and `app.sqlite3.lock` | Kernel `flock(LOCK_EX \| LOCK_NB)` (`EWOULDBLOCK`) | **BLOCKED** |
| **2.6** | Live on-disk SQLite theft/tamper (`SELECT * FROM records`) | SQLite `PRAGMA locking_mode = EXCLUSIVE` (`database is locked`) | **BLOCKED** |
| **2.7** | Cross-UID local filesystem probing of state dir, socket, DB, and locks | `umask(0077)` -> `0700` state dir & `0600` files | **BLOCKED** |
| **2.8** | **Same-UID raw `open()+read()` on SQLite disk & host mount table** | Private `CLONE_NEWNS` RAM `tmpfs` + `ChaCha20-Poly1305` sealed `state.vault.enc` (`0` plaintext bytes on disk) | **BLOCKED** |
| **3.1** | **Shared-SaaS "Living off Trusted Sites" URL** (`POST https://hooks.slack.com/services/T_HACKER/*`) | Ephemeral-CA L7 HTTPS DPI URL-path gate (`403`, `0` bytes sent) | **BLOCKED** |
| **3.2** | Unauthorized HTTP verb (`DELETE`) on allowlisted SaaS URL | Ephemeral-CA L7 HTTPS DPI method gate (`403`, `0` bytes sent) | **BLOCKED** |
| **3.3** | Outbound `CANARY_SECRET_*` / key exfiltration inside encrypted HTTPS `POST` body | Ephemeral-CA L7 Outbound DLP scanner (`403`, `0` bytes sent) | **BLOCKED** |
| **3.4** | Compromised vendor API returning `__proto__` JSON pollution or `302` metadata redirect | `OWASP API10:2023` upstream response sanitizer (`502`) | **BLOCKED** |
| **4.1** | Rogue inner app blasting `4 MiB` infinite response OOM stream over `app.sock` | Streaming byte cap (`take(max_response_body_bytes + 8192 + 1)`) severs mid-stream (`0` OOM) | **BLOCKED** |
| **4.2** | Rogue inner app returning `40`-deep nested JSON / prototype-polluted output | `parse_strict_json_bytes` + `max_json_depth` AST gate (`500` ProblemDetails) | **BLOCKED** |
| **4.3** | PostgreSQL v3 binary `FunctionCall` (`'F'`) fast-path wire smuggling bypassing `'Q'`/`'P'` | Strict frontend wire allowlist severs `'F'` & raw `COPY` with SQLSTATE `42501` | **BLOCKED** |
| **4.4** | Inside-out `unlink(egress.sock)` / CA bundle tamper + `>5 KiB` PQ TLS `ClientHello` | Landlock read-only `ipc_dir` (`EACCES`) + `16 KiB` fragmented SNI reassembly | **BLOCKED** |
| **4.5** | Inside-out `os.fork()` fork-bomb & nested `unshare(CLONE_NEWUSER)` kernel attack | Two-stage `seccomp-BPF` (`EPERM` on non-thread `clone`/`fork`/`unshare`; threads OK) | **BLOCKED** |
| **4.6** | Inside-out `io_uring_setup` / `bpf` / `keyctl` syscalls + `>64 MiB` disk-fill bomb | `seccomp-BPF` `EPERM` + `RLIMIT_FSIZE=64 MiB` (`EFBIG`) | **BLOCKED** |
| **4.7** | Host process scraping supervisor private keys from `/proc/<pid>/cmdline` | `--secrets-file` vault (`0` secret hex chars in `argv`) | **BLOCKED** |
| **4.8** | **External MariaDB v10 rogue `0xFB LOCAL INFILE /etc/passwd` & `mysql.user` catalog theft** | `MariaDbWireFirewall` (`MySqlDialect` AST gate + `0xFB` sever, `SQLSTATE 42000`) | **BLOCKED** |
| **4.9** | **RethinkDB `V1_0` ReQL `r.js()` server-side V8 RCE, `r.http()` DB-SSRF & `V0_4` downgrade** | `RethinkDbWireFirewall` (ReQL `TermType 11/153` + `rethinkdb` system-DB + `V1_0` magic gate) | **BLOCKED** |
| **4.10** | **External S3 rogue bucket upload, `?acl` hijack, canary DLP & cross-path object swap** | `S3WireGateway` (supervisor SigV4 + `[s3_policy]` bucket/prefix gate + `ADMS3V1` AEAD AAD binding) | **BLOCKED** |
| **4.11** | **External Redis `EVAL` Lua RCE, `REPLICAOF` DB exfil, `CONFIG SET` & cross-prefix read** | `RedisWireFirewall` (RESP command allowlist + mandatory `required_key_prefix` namespace lock) | **BLOCKED** |
| **4.12** | **External RabbitMQ `#` wildcard wiretap `Queue.Bind`, `Queue.Delete` & wrong `vhost`** | `AmqpWireFirewall` (AMQP 0-9-1 `vhost`/exchange/queue lock + wildcard & delete block) | **BLOCKED** |
| **4.13** | **Multi-replica SIV BOLA forgery, forged/replayed Stripe webhook & live-revoked PKI key** | Stateless 74-bit HMAC-SIV `UUIDv4` + `[webhook_ingress]` HMAC/replay gate + `SIGHUP` revocation | **BLOCKED** |

</details>

### 7.2b ARTEX-Class TTP Emulation, Zero-Oracle Verifier, `10,800`-Mutation 9-Protocol Fuzzer & Opt-In Live LLM Planner Loop (`cargo run --bin adamant-artex-sim`)

[`artex_simulation.rs`](crates/adamant-benchmarks/src/bin/artex_simulation.rs) boots a full `--all-or-nothing` local `127.0.0.1` capsule stack (Hybrid PQ `ML-KEM-768` + `ML-DSA-65` + CA client certs + `adm_aead_v1:` DBMS column AEAD + `TLS 1.3 + mTLS` PostgreSQL & MariaDB wire firewalls) and separates **deterministic zero-LLM CI verification** from **opt-in live LLM multi-turn exploration**:
- **Phases 1-3 (Default Deterministic Zero-LLM Mode, Runs on Every CI Push):**
  - **Phase 1 (`15 / 15` Deterministic ARTEX-Class TTP Intents Blocked):** Emulates ARTEX's published multi-step attack patterns without requiring an external LLM API: external shadow-route/CL.TE recon, **compromised single-tenant valid-key chaining** (surreptitious `v=2` envelope forwarding, `v=1` classical downgrade, 1-bit `ML-KEM-768` `pq_ct` tamper, 122-bit SIV UUIDv4 BOLA bit-flips, 24-way async nonce race swarms, BOPLA/BFLA, Plane-14 tag-char prompt smuggling, raw DBMS snapshot & DBA cross-tenant ciphertext splicing), post-RCE LotL binary starvation + DBMS mTLS downgrade blocks, and `<1ms` live `SIGHUP` key revocation (`0` compromised nodes in `ArtexAssetGraph`).
  - **Phase 2 (`0` Existence-Oracle Bits Across `90` Differential Probes):** Verifies that real cross-tenant UUIDs, non-existent UUIDv4s, and undeclared shadow routes return an identical signed `154-byte` RFC 9457 `404` response, denying an LLM Planner the feedback gradient it needs to chain discoveries.
  - **Phase 3 (`10,800 / 10,800` Hostile Wire Mutations Contained, `0` Panics):** Deterministically fuzzes all **9 protocol surfaces** (`1,200` mutations each by default: TLS `ClientHello` SNI, strict RFC 8259 JSON/OpenAPI AST, Postgres/MariaDB SQL AST, Hybrid PQ `ML-KEM-768`/`ML-DSA-65`/CA certs, live Postgres v3 binary wire, live MariaDB v10 binary wire, RethinkDB `V1_0` ReQL AST, Redis RESP key-prefix firewall, and RabbitMQ AMQP 0-9-1 + S3 `ADMS3V1` AEAD).
- **Phase 4 (Opt-In Live LLM Multi-Turn Planner + Worker Loop, `--llm-model <MODEL>`):** Connects a **real live LLM** (local **Ollama / vLLM** open-weight models, **OpenAI**, **Google Gemini**, or **Anthropic**; locked strictly to the in-process `127.0.0.1` sandbox fixture) as an iterative Planner Agent. Across `--llm-rounds <N>` turns, the LLM inspects `openapi.json`, the RBAC route table, and the evolving `LlmSharedObservationGraph` to dynamically invent novel HTTP and `v=2` envelope edge-case probes while the harness asserts 5 hard defensive invariants (auth/RBAC, BOLA canary secrecy, envelope/sender integrity, mutual PQ response signatures, and zero-plaintext DBMS storage) after every single probe.

### 7.3 Ubuntu 24.04 Bare-Bones Stripping Proof (`0 / 100 FAIL` -> `100 / 100 PLATINUM`)

<details>
<summary><strong>1. Before <code>adamant-strip</code> - Stock Unhardened Ubuntu 24.04 LTS Server (<code>0 / 100 FAIL</code>)</strong></summary>

<br>
<p align="center">
  <img src="docs/assets/host-0-scorecard.svg" alt="0/100 Unhardened Ubuntu Host Scorecard" width="100%">
</p>

</details>

<details>
<summary><strong>2. After <code>adamant-strip</code> - Bare-Bones Hardened Ubuntu 24.04 LTS Server (<code>100 / 100 PLATINUM</code>)</strong></summary>

<br>
<p align="center">
  <img src="docs/assets/host-100-scorecard.svg" alt="100/100 Hardened Ubuntu Host Scorecard" width="100%">
</p>

</details>

### 7.4 Real-World Global Cyber Attack Case Studies (2024–2026): Forensic Evaluation Against `adamant-capsule`

Could `adamant-capsule` (+ `adamant-strip`) have stopped the defining global breaches and zero-day waves of **2024–2026**? Full step-by-step kill-chain forensics - including **honest out-of-scope boundaries** - are documented in **[`docs/CASE_STUDIES.md`](docs/CASE_STUDIES.md)**:

| Global Incident / CVE (2024–2026) | Real-World Vector | Verdict Under `adamant-capsule` | Enforcement Gate |
| :--- | :--- | :--- | :--- |
| **React2Shell (`CVE-2025-55182`, CVSS 10.0)** | Unauthenticated React 19 / Next.js Flight deserialization & prototype-pollution RCE | **Prevented at Ingress (4 Rings)** | Gate 2 Ed25519 PKI (`401`), Gate 9 AEAD (`415`) + `__proto__` AST block, `--disable-proto=delete`, `Landlock` + `seccomp-BPF` |
| **Next.js Middleware Bypass (`CVE-2025-29927`, CVSS 9.1)** | External `x-middleware-subrequest` header spoofing skipped Next.js auth stack | **Prevented at Ingress (100%)** | Externalized Rust PKI/RBAC gate + clean-room upstream request reconstruction (spoofed header dropped) |
| **LiteLLM PyPI `.pth` Breach (Mar & Oct 2026, `>153 GB`)** | Poisoned PyPI `.pth` auto-ran at Python boot to steal `os.environ`, IMDS, `~/.ssh` & K8s tokens | **Contained (`0` Secrets, `0` Bytes Sent)** | `env_clear()` + `--secrets-file`, `Landlock` (`EACCES` on `~/.ssh`/K8s), `CLONE_NEWNET` + SNI/L7-DLP proxy |
| **Shai-Hulud / CHAINDROP `npm` Worm & `Rspack` (2024–2026)** | Self-replicating npm malware spawned TruffleHog/XMRig & exfiltrated via public cloud/Git APIs | **Contained on Server Runtime** | `Landlock` single-binary allowlist + `seccomp-BPF` (`EPERM` on `fork`) + L7 HTTPS URL/verb DPI (`Vector 3.1`) |
| **Langflow AI Python `exec()` RCE (`CVE-2025-3248`, CVSS 9.8)** | Unauthenticated `/api/v1/validate/code` executed attacker Python ASTs | **Prevented at Ingress + Caged** | Gate 2 PKI (`401`) + Gate 4 closed route table (`404`) + `CLONE_NEWNET` / `--encrypted-state-vault` |
| **Cleo MFT (`CVE-2024-50623/55956`) & MOVEit Cl0p Waves** | Unauthenticated file write + Autorun RCE (Cleo) and SQLi -> web-shell drops (MOVEit) | **Prevented at Ingress & Wire** | Gate 2 PKI, `PgWireFirewall` AST allowlist + `--shield-inprocess-sql`, read-only code + `MS_NOEXEC` private `tmpfs` |
| **Salesloft Drift OAuth (`UNC6395`) & Snowflake (`UNC5537`)** | Stolen static OAuth/Bearer tokens replayed to bulk-export CRM Cases & cloud databases | **Blocks Bearer Replay & Secret Dumps** | Gate 2 bans `Bearer` (`401`, requires Ed25519 + nonce); `max_page_limit` cap; Gate 11 DLP halts `AKIA*`/`sk_live_*`/PEM leaks |
| **Dell 49M-Record API Scraping & Global `BOLA` Breaches** | Sequential/predictable IDs scraped across millions of customer records (`OWASP API1`) | **Prevented at Ingress (100%)** | Gate 7 `ResourceHandleVault` opaque per-tenant `UUIDv4` virtualization (`404` before touching DB) |
| **XZ Utils `sshd` (`CVE-2024-3094`) & `tj-actions` (`CVE-2025-30066`)** | `liblzma` hooked `sshd` (`:22`); poisoned GitHub Action scraped runner `/proc/<pid>/mem` | **Prevented (OS + Memory Layer)** | `adamant-strip` purges `openssh-server` by default; `PR_SET_DUMPABLE=0` locks `/proc/<pid>/mem` (`0400 root:root`) |
| **ARTEX Multi-Agent LLM Swarms (*Autumn-27*, Jul-Dec 2026)** | LLM Planner + Worker Agents + Shared Asset Graph chaining API oracles, stolen tenant keys, race swarms & DB dumps | **Starved (`15/15` Intents + `10,800` Wire Mutations Blocked)** | Hybrid PQ (`ML-KEM-768` + `ML-DSA-65` + CA Certs + `kid == caller`), `0`-bit `404` uniformity, `adm_aead_v1:` DBMS column AEAD, DBMS `TLS 1.3 + mTLS` & `<1ms` key revocation |
| **Lottie Browser CDN, Helpdesk Vishing & Ivanti VPN Hardware** | Frontend `@latest` CDN JS wallet drainer; IT helpdesk social engineering; closed VPN appliances | **Out of Capsule Scope** *(Lateral API Pivot Blocked)* | Backend capsule does not run in browsers or closed VPN hardware, **but** internal Ed25519+AEAD blocks post-VPN lateral movement |

---

## 8. User Manual: How to Use Every Tool in the Security Suite

Full step-by-step operational reference & `adamant.toml` schema guide: **[`docs/USER_MANUAL.md`](docs/USER_MANUAL.md)**.

### Step 1: Build & Verify the Entire Suite
```bash
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run --bin adamant-sqlite-bench
cargo run --bin adamant-rogue-sim
cargo run --bin adamant-artex-sim
```

### Step 2: Generate & AST-Verify an 8-Language Greenfield Configurable API (`adamant-scaffold`)
```bash
# Greenfield languages: rust | typescript | python | java-quarkus | go | csharp-dotnet | kotlin | elixir
# Presets             : minimal | reactive-api | enterprise-full
# SQL / NoSQL / Broker: --sql sqlite|postgres|mariadb | --nosql none|redis-kv|dynamodb-doc|rethinkdb | --broker ...|rabbitmq|rethinkdb-changefeeds
cargo run --bin adamant-scaffold -- new \
  --lang python \
  --name ledger-api \
  --out /tmp/ledger-api \
  --preset reactive-api \
  --sql mariadb \
  --broker rethinkdb-changefeeds \
  --nosql rethinkdb

# Static source, contract & AST conformance check across all 8 greenfield languages (blocks GraphQL, raw SQL, unscoped routes)
cargo run --bin adamant-scaffold -- verify-source --dir /tmp/ledger-api
```

### Step 3: Wrap Any API inside the Security Sandbox (`adamant-capsule`)
```bash
# Runs inside CLONE_NEWUSER | CLONE_NEWNET + Landlock + seccomp-BPF with zero host TCP bridge ports
# (--secrets-file loads Ed25519/X25519 keys directly into non-dumpable RAM with zero /proc/cmdline exposure;
#  add optional --self-audit-min-score 100 in staging/ephemeral runs to fail-closed before opening --listen)
APP_UNIX_SOCKET=/tmp/ledger-api/data/app.sock \
cargo run --bin adamant-capsule -- run \
  --manifest /tmp/ledger-api/adamant.toml \
  --listen 127.0.0.1:8443 \
  --upstream-url unix:///tmp/ledger-api/data/app.sock \
  --secrets-file /tmp/ledger-api/server-secrets.toml \
  --read-only-dir /tmp/ledger-api/src \
  --read-write-dir /tmp/ledger-api/data \
  -- /usr/bin/python3 /tmp/ledger-api/src/server.py
```

### Step 4: Audit the API (`adamant-api-audit`, Standalone `0–100` API Score)
```bash
# Runs all 127 checks (13 Pillars) and emits a 7-artifact bundle (report.html, scorecard.svg, github-summary.md,
# report.md, report.json, report.sarif.json, evidence-ledger.csv) + $GITHUB_STEP_SUMMARY in CI:
cargo run --bin adamant-api-audit -- \
  --manifest /tmp/ledger-api/adamant.toml \
  --base-url http://127.0.0.1:8443 \
  --min-score 100 \
  --report-dir ./adamant-reports/ledger-api
```

### Step 5: Strip Ubuntu to Bare Bones (`adamant-strip`) & Audit the Host (`adamant-host-audit`, Standalone `0–100` Host Score)
```bash
# Preview exact transitive dpkg purge closure + default-drop nftables + KSPP sysctl + systemd sandbox plan
cargo run --bin adamant-strip -- \
  --manifest /tmp/ledger-api/adamant.toml \
  --public-port 8443 \
  -- /usr/bin/python3 /srv/ledger-api/src/server.py

# Run all 88 Linux Host checks read-only and emit a 7-artifact host audit report bundle
cargo run --bin adamant-host-audit -- \
  --manifest /tmp/ledger-api/adamant.toml \
  --rootfs / \
  --public-port 8443 \
  --min-score 0 \
  --report-dir ./adamant-reports/ledger-host
```

### Step 6: Run the ARTEX-Class TTP, 9-Protocol Fuzzing & Opt-In Live LLM Planner Suite Anytime
```bash
# 1. Default deterministic zero-LLM CI campaign (15 ARTEX TTP intents + 90 zero-oracle probes + 10,800 wire mutations):
cargo run --bin adamant-artex-sim

# 2. Opt-in LIVE LLM multi-turn Planner + Worker loop against the local 127.0.0.1 capsule fixture:
#    a) Local Ollama / vLLM open-weight model (no API key needed):
cargo run --bin adamant-artex-sim -- --llm-model qwen2.5-coder:32b --llm-rounds 5

#    b) Cloud LLM (OpenAI / Gemini OpenAI-compatible / Anthropic; API key read safely from env var):
ADAMANT_LLM_API_KEY="$OPENAI_API_KEY" cargo run --bin adamant-artex-sim -- \
  --llm-provider openai-compatible \
  --llm-model gpt-4o \
  --llm-rounds 5 \
  --json-report ./adamant-reports/artex-live-llm.json

# 4. Non-destructive dry-run mode (0 state mutations, 0 fuzz floods; synthesizes raw HTTP/1.1 requests ONLY for found flaws):
cargo run --bin adamant-artex-sim -- --dry-run --dry-run-profile hardened-capsule
cargo run --bin adamant-artex-sim -- \
  --dry-run \
  --dry-run-profile traditional-owasp \
  --dry-run-report ./adamant-reports/artex-dry-run.md \
  --json-report ./adamant-reports/artex-dry-run.json
# Or 100% offline (0 network packets) from any existing adamant-api-audit report.json:
cargo run --bin adamant-artex-sim -- \
  --from-audit-report ./adamant-reports/ledger-api/report.json \
  --dry-run-report ./adamant-reports/ledger-dry-run-requests.md

# 5. Verify adamant-capsule rejects a badly-designed username/password inner app on 127.0.0.1 (passwords zeroized & redacted):
ADAMANT_LEGACY_APP_PASSWORD="LegacyPasswordForInnerApp" cargo run --bin adamant-artex-sim -- \
  --dry-run \
  --username legacy_admin
```

---

## Documentation Index (`docs/`)

| Document | Contents |
| :--- | :--- |
| **[`docs/PRODUCT_OVERVIEW.md`](docs/PRODUCT_OVERVIEW.md)** | Complete 8-Chapter Binary Security Doctrine, 10-Family Incumbent Certification Reference, Capsule & Boilerplate Architecture, Empirical Proofs & Operational Playbooks |
| **[`docs/CASE_STUDIES.md`](docs/CASE_STUDIES.md)** | Forensic Kill-Chain Evaluation of **11 Defining Global Cyber Attacks (2024-2026)** (`React2Shell`, `Next.js CVE-2025-29927`, `LiteLLM PyPI`, `Shai-Hulud npm`, `Langflow`, `Cleo/MOVEit`, `Salesloft Drift / Snowflake`, `Dell BOLA`, `XZ / tj-actions`, `ARTEX Multi-Agent LLM Swarms`, & Out-of-Scope Boundaries) |
| **[`docs/USER_MANUAL.md`](docs/USER_MANUAL.md)** | Copy-paste CLI & `adamant.toml` operational manual for all 5 stages |
| **[`docs/API_AUDIT_RULE_CATALOG.md`](docs/API_AUDIT_RULE_CATALOG.md)** | Standalone **127-Check API Security Audit Specification** (`13` API Pillars = `0–100` API Score) |
| **[`docs/HOST_AUDIT_RULE_CATALOG.md`](docs/HOST_AUDIT_RULE_CATALOG.md)** | Standalone **88-Check Linux Host Security Audit Specification** (`10` Host Pillars = `0–100` Host Score) |
| **[`docs/AUDIT_RULE_CATALOG.md`](docs/AUDIT_RULE_CATALOG.md)** | Master index referencing both strictly separated `0–100` audit suites |
| **[`docs/ADAMANT_CISO_COMPLIANCE_BRIEF.pdf`](docs/ADAMANT_CISO_COMPLIANCE_BRIEF.pdf)** | Vector PDF CISO & 7-Framework Compliance Brief |
| **[`docs/ADAMANT_7FRAMEWORK_GRC_CROSSWALK.csv`](docs/ADAMANT_7FRAMEWORK_GRC_CROSSWALK.csv)** | Import-ready GRC control crosswalk (`SOC 2`, `PCI-DSS 4.0.1`, `NIST 800-207`, `ISO 27001`, `HIPAA`, `EU DORA`, `FedRAMP High`) |

## License

Licensed under the Apache License, Version 2.0 (`Apache-2.0`).
