# ADAMANT: The Binary Security Doctrine, Certification Superset Proof, Architecture & User Manual

> *"The absence of evidence is not the evidence of absence."*
>
> **Security is a binary posture:** either an application and its deployment host enforce **every** best-in-class cryptographic, protocol, parser, database, egress, and kernel-isolation invariant simultaneously, or the system is **not secure**. There is nothing in between - hence **ADAMANT**.

---

## Table of Contents

1. [The Crisis in Modern IT & Application Security: Why Certifications and Tools Fail Against AI-Accelerated Attacks](#1-the-crisis-in-modern-it--application-security)
2. [The ADAMANT Philosophy: Binary, Contract-Driven, Zero-Compromise Security](#2-the-adamant-philosophy-binary-zero-compromise-security)
3. [ADAMANT Security Pillars and Incumbent Framework Reference (10-Family Incumbent Landscape Comparison + 23-Pillar Superset Mapping)](#3-adamant-security-pillars-and-incumbent-framework-reference)
4. [`adamant-capsule`: The One-of-a-Kind Rust Security Wrapper, Wire Firewall & Kernel Sandbox](#4-adamant-capsule-the-one-of-a-kind-rust-security-wrapper--kernel-sandbox)
5. [Security Categories & Complete Line-Item Audit Checks (Two Strictly Independent `0–100` Scores)](#5-security-categories--complete-line-item-audit-checks)
6. [`adamant-scaffold` & `adamant-web-core`: The "My-Way-or-the-Highway" Secure-by-Design Boilerplate Generator](#6-adamant-scaffold--adamant-web-core-my-way-or-the-highway-boilerplate-generator)
7. [Empirical Verification & Test Suite Proof: How We Proved ADAMANT Works](#7-empirical-verification--test-suite-proof)
8. [Complete User Manual & Step-by-Step Operational Playbooks](#8-complete-user-manual--step-by-step-operational-playbooks)

---

## 1. The Crisis in Modern IT & Application Security

Enterprise spending on security governance, practitioner credentials, and scanning tools continues to grow, yet certified production applications still fall within hours of exposure.

Consider the modern enterprise security stack:
- **Organizational & Regulatory Certifications:** `SOC 2 Type II`, `ISO/IEC 27001:2022`, `PCI-DSS v4.0.1`, `HIPAA / HITRUST`, `FedRAMP High`, `Common Criteria`, `FIPS 140-3`.
- **Technology Risk Management (TRM) Policies:** `MAS TRM`, `EU DORA`, `NIST CSF 2.0`, `NIST SP 800-53 Rev. 5`, `NIST SP 800-207 (Zero Trust)`, `COBIT 2019`, `NYDFS 23 NYCRR 500`.
- **Personnel & Practitioner Credentials:** `CISSP`, `CISM`, `CISA`, `CSSLP`, `OSCP`, `OSWE`, `GXPN`, `GPEN`, `CEH`.
- **Security Testing Frameworks:** Manual Penetration Testing (`PTES`, `OWASP WSTG`), Bug Bounties, `SAST` (Static Analysis), `DAST` (Dynamic Analysis), `IAST` (Interactive Analysis), `RASP` (Runtime Self-Protection), `SCA / SBOM` Supply-Chain Scanners, and Perimeter `WAF`s.
- **Point-Solution Security Vendors:** Specialized tools ranging from post-quantum cryptography (PQC) TLS wrappers and formal smart-contract verifiers to automated pentesting platforms and cloud posture (`CSPM`/`CNAPP`) dashboards.

### Yet AI-Accelerated Attacks Compromise Certified Applications Within Hours

Despite passing audits, employing certified teams, and running SAST/DAST/SCA pipelines, production applications are routinely compromised **within hours** by AI-accelerated offensive agents. Autonomous exploit synthesis engines no longer probe one textbook SQL injection string at a time and get tired after a two-week engagement. Within hours, AI-driven offensive pipelines systematically explore:
- **HTTP/1.1 framing disagreements (`CL.TE` / `TE.CL` / `CL.CL` request smuggling)** between edge load balancers and backend parsers;
- **JSON parser differentials** (RFC 8259 duplicate keys `{"role":"member","role":"admin"}`, unpaired UTF-16 surrogates, `__proto__` pollution, Unicode BiDi Trojan-Source characters);
- **Sub-millisecond asynchronous race windows (`TOCTOU`)** on state-mutating endpoints lacking serialized idempotency locks;
- **Multi-hop supply-chain exfiltration** where a single compromised transitive dependency (`npm`, `pip`, Maven, crate) quietly reads environment variables or `/etc`, encrypts the loot, and tunnels it out over port `443` or DNS `:53`;
- **Local host-neighbor lateral movement** via unauthenticated loopback bridge ports, Unix domain sockets lacking kernel `SO_PEERCRED` peer verification, `/proc/<pid>/mem` or `/proc/<pid>/environ` scraping, unlocked SQLite files, or residual binaries (`curl`, `gcc`, `python3`, `nmap`) left on bloated Linux VMs.

*(For a forensic kill-chain evaluation of **10 major global cyber attacks and zero-day waves from 2024–2026** - including `React2Shell CVE-2025-55182`, `Next.js CVE-2025-29927`, the `LiteLLM` PyPI `.pth` breach, the `Shai-Hulud` npm worm, `Langflow CVE-2025-3248`, `Cleo/MOVEit`, `Salesloft Drift / Snowflake`, `Dell BOLA`, `XZ / tj-actions`, and explicit out-of-scope boundaries - see **[`docs/CASE_STUDIES.md`](CASE_STUDIES.md)**.)*

### The Epistemological Failure: *"The Absence of Evidence Is Not the Evidence of Absence"*

Every incumbent security certification and testing methodology rests on a fatally flawed premise: **negative sampling**.
- When a penetration test concludes with *"Zero Critical Findings"*, or a SAST/DAST scan turns green, or a SOC 2 / ISO 27001 auditor signs an attestation letter, the industry treats **"nobody found an exploit during the window we looked"** as proof that **"the application is secure."**
- **The absence of evidence is not the evidence of absence.** Passing a penetration test or holding a SOC 2 Type II report merely proves that a bounded human checklist or heuristic scanner did not trigger an obvious failure during a snapshot in time. When an AI-accelerated adversary arrives with 10,000x the search depth, those certifications and point tools are rendered functionally invalid.

### The Root Cause: Security Is a Binary Posture

The security industry treats security as a **sliding risk-tolerance scale** - condoning static replayable `Bearer` tokens ("because they're over TLS"), condoning unencrypted internal JSON payloads ("because TLS terminated at the ingress controller"), condoning open JSON schemas ("because our ORM ignores unknown fields"), and condoning 700-package Ubuntu images with open outbound port `443` ("because our code doesn't have an RCE right now").

In reality, **security is strictly binary**:
- Either **every** API call is asymmetrically signed per request with replay-proof nonces, **every** payload is sealed in an authenticated AEAD envelope, **every** schema is strictly closed on both input and output, **every** database statement is parameterized and AST-allowlisted, **every** outbound connection to an unwhitelisted domain/URL is severed in the kernel, and **every** non-essential package, port, and capability is stripped from the host - **or the system is insecure.**
- An application that implements 8 out of 10 best practices and compromises on 2 is not "80% secure"; under AI-accelerated exploitation, adversaries route directly through the 2 compromised links in hours.

There is no middle ground. **Hence: ADAMANT.**

---

## 2. The ADAMANT Philosophy: Binary, Zero-Compromise Security

Being **ADAMANT** means refusing to negotiate with architectural shortcuts at any layer of the stack:

1. **Best-in-Class Design Is Mandatory, Not "Extra Credit":**
   An API that has **zero** OWASP Top 10 injection or broken-access-control bugs - but uses static `Authorization: Bearer` tokens instead of per-request Ed25519 message signatures, sends plaintext JSON instead of X25519 + ChaCha20-Poly1305 encrypted envelopes, omits `Idempotency-Key` concurrency locks, or lacks `SLSA` contract pinning & hash-chained audit ledgers - **cannot** earn a passing `100/100`. In Adamant's live benchmark, such a "traditionally secure" OWASP-compliant API scores **`56 / 100 [BRONZE  - COMPROMISED DESIGN]`**. Only 100% conformance across every check earns **`100 / 100 [PLATINUM  - ZERO-COMPROMISE]`**; losing even `0.50` points (`50` basis points) floors the integer score to `<= 99/100`.
2. **The Critical Defect Ceiling (`<= 49 / 100 FAIL`):**
   Good hygiene headers cannot average out an exploitable vulnerability. Failing **any single Critical Gate** (unauthenticated access, broken AEAD confidentiality, BOLA/BFLA cross-tenant breach, HTTP desync/smuggling, SQL/command injection, secret/system-prompt leak, SSRF/LFI, agentic confused-deputy escalation, Slowloris/fault-storm halt, or an unapproved open host port / open outbound firewall / cleartext swap / cloud IMDS leak) immediately clamps the score to **`<= 49 / 100 [FAIL]`**.
3. **Two Strictly Separate `0–100` Scores (Never Blended):**
   Application/wire-protocol security and Linux OS/host security are orthogonal failure domains:
   - **`adamant-api-audit`** grades the API on a standalone **`0–100` API Security Score** (`127` checks across `13` zero-overlap API Pillars).
   - **`adamant-host-audit`** grades the Linux machine on a standalone **`0–100` Linux Host Security Score** (`88` checks across `10` zero-overlap Host Pillars).
   They are **never mixed**, ensuring a hardened host never masks a flawed API and a `100/100` API never masks an exposed operating system.
4. **One Declarative Contract (`adamant.toml` + Closed `openapi.json`) Governs Everything:**
   A single manifest defines the application's Ed25519/X25519 trust store, byte/depth/pagination budgets, action-scoped RBAC routes, allowed PostgreSQL SQL AST fingerprints, allowed outbound TLS domains/URLs, and runtime preset (`static-native`, `nodejs`, `python`, `jvm`). Every Adamant tool enforces that exact contract.
5. **100% `#![forbid(unsafe_code)]` Rust Enforcement:**
   Every crate in the Adamant workspace forbids `unsafe` Rust at compile time, eliminating buffer overflows, use-after-free bugs, and undefined behavior inside the security supervisor, parsers, wire firewalls, and auditors themselves.

---

## 3. ADAMANT Security Pillars and Incumbent Framework Reference

Adamant does not ask enterprises to abandon regulatory compliance. Instead, **Adamant makes its own 23 Orthogonal Zero-Compromise Pillars (`13` API Pillars + `10` Linux Host Pillars, scored as two strictly independent `0–100` rubrics) the primary engineering standard** - proving deterministic runtime enforcement of every technical principle incumbent frameworks attempt to measure on paper, while closing the blind spots that leave certified systems vulnerable.

### 3.1 Comparing the Ten Incumbent Security Framework Families (Focus, Differences & Shared Blind Spots)

The **ten major families of incumbent standards and tools** evaluate distinct layers of process, code, or infrastructure, yet none of them alone (or combined) prevents hour-scale automated exploitation:

1. **Organizational & Regulatory Compliance Audits (`SOC 2 Type II`, `ISO/IEC 27001:2022 & 27002`, `PCI-DSS v4.0.1`, `HIPAA / HITRUST`, `FedRAMP High / NIST SP 800-53 Rev. 5 & SP 800-207`):**
   - *Focus & Differences:* `SOC 2` lets management define its own operational control wording across Trust Services Criteria (`CC6–CC8`, `A1.2`, `PI1.3`) and samples 25–60 tickets/screenshots over 6 months; `ISO 27001` certifies the existence of an ISMS risk-management process (`Annex A.5 & A.8`); `PCI-DSS v4.0.1` prescribes concrete CDE network/WAF/auth rules (`Reqs 1–12`); `HIPAA` (`§164.312`) and `FedRAMP High / NIST 800-53` govern ePHI and federal control catalogs, while `NIST SP 800-207` defines architectural Zero Trust tenets.
   - *Shared Blind Spot:* They rely on periodic sampling, SSP paperwork, or quarterly scans and allow risk registers to "accept" static replayable `Bearer` tokens, plaintext internal JSON behind TLS load balancers, bypassable regex WAFs in front of vulnerable code, and 700-package Linux servers with open outbound `:443`.
2. **Financial & Enterprise Technology Risk Management (`MAS TRM`, `EU DORA`, `NYDFS 23 NYCRR 500`, `NIST CSF 2.0`, `COBIT 2019`):**
   - *Focus & Differences:* `MAS TRM` and `NYDFS 500` emphasize financial-grade cryptographic lifecycle, privileged access, and DLP; `EU DORA` adds mandatory digital operational resilience testing and ICT third-party concentration/supply-chain governance; `NIST CSF 2.0` and `COBIT` structure executive cyber-risk governance (`GV/ID/PR/DE/RS/RC`).
   - *Shared Blind Spot:* Policy committees, tabletop exercises, and vendor questionnaires provide zero kernel-level containment when a trusted third-party `npm`, `pip`, or Maven package is compromised and exfiltrates secrets at runtime.
3. **Application, API & Wire-Authentication Standards (`OWASP ASVS v4.0.3`, `OWASP API Top 10:2023`, `OpenID FAPI 2.0`, `OAuth 2.1`, `DPoP RFC 9449`, `mTLS RFC 8705`, `HTTP Message Signatures RFC 9421`):**
   - *Focus & Differences:* `OWASP API Top 10` (`API1–API10:2023`) and `ASVS` (`V1–V14`) catalog application-layer defect classes (`BOLA`, `BFLA`, mass assignment, injection, `SSRF`, resource limits), whereas `OpenID FAPI 2.0` and `RFC 9421` specify financial-grade sender-constrained tokens and asymmetrically signed HTTP messages.
   - *Shared Blind Spot:* `OWASP` still condones static `Bearer` tokens/cookies, unencrypted JSON bodies over TLS, and unsandboxed OS execution - which is why a 100% OWASP-compliant API scores only **`56 / 100 [BRONZE]`** in Adamant. Conversely, **`OpenID FAPI 2.0` stops at the OAuth/HTTP header edge**: it performs zero inspection of SQL AST injection, RFC 8259 duplicate-key JSON parser differentials, `BOLA` UUID ownership, response secret leaks, `SSRF`/`LFI`, halt-free Slowloris/concurrency survival, or Linux host hardening.
4. **OS, Kernel & Formal Product Baselines (`CIS Ubuntu 24.04 Benchmark Secs 1–6`, `DISA STIGs`, `Linux KSPP`, `Common Criteria ISO 15408`, `FIPS 140-3`):**
   - *Focus & Differences:* `CIS` and `DISA STIGs` harden static OS configuration files (`mounts`, `PAM`, `SSH`, `sysctl`); `Linux KSPP` hardens kernel self-protection against memory/`UAF` exploits (`eBPF`, `userfaultfd`, `ptrace`); `FIPS 140-3` validates cryptographic module implementations; `Common Criteria` evaluates a frozen Target of Evaluation (`TOE`) over 12–18 months.
   - *Shared Blind Spot:* Static `CIS`/`STIG` profiles do not compute per-application transitive `dpkg` package closure and leave outbound port `443` open; `Common Criteria` cannot keep pace with daily CI deployments; `FIPS 140-3` certifies AES/SHA math even inside an unauthenticated, SQL-injectable application.
5. **Practitioner Credentials, Security Testing Paradigms & Point Cyber Upstarts (`CISSP/CISM/CISA/CSSLP/OSCP/OSWE/GXPN`, `Pentesting`, `SAST/DAST/IAST/RASP/SCA/WAF`, PQC / Smart-Contract / AI-Pentest Upstarts):**
   - *Focus & Differences:* Credentials certify human architecture (`CISSP`/`CSSLP`) or offensive skill (`OSCP`/`OSWE`/`GXPN`); `SAST` greps source ASTs, `DAST`/pentests probe black-box HTTP, `SCA`/`SBOM` checks known-CVE databases, `IAST`/`RASP` hooks inside the language runtime's own memory space, and niche upstarts target single slivers (e.g., PQC TLS or AI fuzzing).
   - *Shared Blind Spot:* Certifying humans does not enforce binary runtime invariants, in-process `RASP` shares untrusted process RAM, `SCA` fails on 0-day malicious updates, `DAST` cannot verify encrypted AEAD envelopes or silent outbound DNS/TLS exfiltration, and point solutions leave the remaining 95% of the application and OS stack unguarded.
6. **Software Supply-Chain Provenance & Secure SDLC Frameworks (`SLSA L1–L4`, `NIST SP 800-218 SSDF`, `CISA Secure by Design`, `OWASP SAMM` / `BSIMM`, `PCI-SSF`):**
   - *Focus & Differences:* `SLSA` attests build provenance and artifact integrity; `NIST SSDF` and `PCI-SSF` define secure software lifecycle practices; `CISA Secure by Design` calls on vendors to eliminate entire vulnerability classes (such as SQL injection and memory unsafety) by default; `OWASP SAMM` and `BSIMM` benchmark organizational SDLC maturity.
   - *Shared Blind Spot:* Build provenance proves *who built an artifact*, not *whether the artifact is secure at runtime*. An `SLSA Level 3` signed binary with a complete SBOM can still suffer from `BOLA`, parser differentials, or a legitimate upstream dependency update turning malicious - unless paired with Adamant's runtime `openapi_sha256` / `binary_sha256` pinning and zero-route kernel egress cage.
7. **European Statutory Secure-by-Design & Privacy Mandates (`EU Cyber Resilience Act [CRA] Annex I & Part II`, `EU NIS2 Directive Art. 21`, `GDPR Art. 32`):**
   - *Focus & Differences:* `EU CRA` legally mandates that products with digital elements ship secure by default with zero known exploitable vulnerabilities, machine-readable SBOMs, and tamper-proof security logging; `EU NIS2` imposes executive liability for supply-chain security, cryptography, and business continuity across critical sectors; `GDPR Art. 32` mandates state-of-the-art encryption and strict data minimization.
   - *Shared Blind Spot:* Statutory texts define legal obligations and multi-million-euro penalty regimes, but leave engineering teams without a deterministic runtime and OS enforcement engine that proves binary technical compliance on every commit.
8. **AI & Agentic Application Security Frameworks (`OWASP Top 10 for LLM & GenAI 2025`, `MITRE ATLAS`, `NIST AI RMF`, `ISO/IEC 42001`):**
   - *Focus & Differences:* `OWASP LLM Top 10 (2025)` and `MITRE ATLAS` catalog adversarial ML and agentic API exploits - including invisible Unicode tag prompt-injection smuggling (`LLM01` / `AML.T0051`), model/vendor supply-chain poisoning (`LLM03`), excessive autonomous tool agency (`LLM06`), and system-prompt/credential leakage (`LLM07`); `NIST AI RMF` and `ISO/IEC 42001` establish AI management governance.
   - *Shared Blind Spot:* Governance policies and LLM guardrails operating *after* tokenization fail against Plane-14 (`U+E0000..U+E007F`) and zero-width (`U+200B`/`U+2060`) smuggling, confused-deputy tool-override headers (`X-Agent-Tool`, `X-MCP-Delegate`), and autonomous webhook SSRF unless blocked deterministically at the outer wire gate.
9. **Cloud-Native, Container & Workload Zero-Trust Baselines (`CSA CCM v4 / STAR`, `CIS Docker & Kubernetes Benchmarks`, `NIST SP 800-190`, `CISA Zero Trust Maturity Model [ZTMM]`):**
   - *Focus & Differences:* `CSA CCM v4` governs cloud control matrices; `CIS Docker/Kubernetes` and `NIST SP 800-190` harden container runtimes, pod specs, and orchestrator APIs; `CISA ZTMM` defines maturity pillars across Identity, Devices, Networks, Applications/Workloads, and Data (`Optimal` tier).
   - *Shared Blind Spot:* Standard containers still share the host kernel without per-app `seccomp-BPF`/`Landlock`, routinely expose ambient cloud metadata (`169.254.169.254` / `fd00:ec2::254`) and auto-mounted Kubernetes `serviceaccount/token` secrets, and pass unencrypted HTTP payloads behind cluster ingress proxies.
10. **High-Assurance Sector & Sovereign Defense Baselines (`DoD CMMC 2.0 / NIST SP 800-171`, `SWIFT CSP`, `Australia ASD Essential Eight / APRA CPS 234`, `UK Cyber Essentials Plus`):**
    - *Focus & Differences:* `CMMC 2.0 / NIST 800-171` mandates cryptographic floors, audit non-repudiation, and CUI swap/at-rest protection for defense contractors; `SWIFT CSP` secures interbank messaging environments; `ASD Essential Eight` (and `APRA CPS 234` / `UK Cyber Essentials Plus`) prioritizes concrete technical mitigations led by strict binary application control and administrative privilege restriction.
    - *Shared Blind Spot:* High-assurance regimes traditionally require months of manual evidence gathering and bespoke host agents, whereas Adamant compiles cryptographic TLS 1.3 floors, `SHA-256` binary allowlists, cleartext-swap disabling, and hash-chained audit ledgers directly into `adamant-strip`, `adamant-capsule`, and its dual `0–100` auditors.

---

### 3.2 Suite A: ADAMANT Standalone API Security Pillars (`13` Pillars · `127` Checks = `100.00 pts` API Score)

*Note: API-level security (`Suite A`, `0–100`) and Linux Host security (`Suite B`, `0–100`) are **never mixed**. Below, every ADAMANT API Pillar is presented first as the primary design invariant, with incumbent certifications and standards listed in the final column purely as compliance references.*

| ADAMANT API Pillar & Weight | ADAMANT Pillar Description & Mandatory Binary Invariant | How ADAMANT Goes Beyond Incumbent Baselines | Incumbent Frameworks & Controls Addressed (Reference) |
| :--- | :--- | :--- | :--- |
| **API Pillar 1: PKI Auth, Message Signing & Credential Hygiene** (`PKI-001..012` · `12` checks · `12.00 pts`) | Requires per-request Ed25519 asymmetric signatures over `METHOD + PATH_AND_QUERY + CONTENT_SHA256 + TIMESTAMP + NONCE + KEY_ID`, bidirectional `+-60s` clock-skew enforcement, a TTL-bounded single-use nonce anti-replay cache (`401`/`409`), and mutual server Ed25519 response signing (`x-adamant-server-signature`) | Outlaws static `Authorization: Bearer` tokens, replayable JWTs, Basic Auth, ambient cookies, and URL query-string credentials (`?api_key=`) outright; cryptographically binds every server response to the caller's request nonce and status code | `OpenID FAPI 2.0`, `RFC 9421`, `OAuth 2.1 / DPoP (RFC 9449) / mTLS (RFC 8705)`, `CISA ZTMM (Identity Optimal)`, `SWIFT CSP`, `CMMC 2.0 IA`, `OWASP API2:2023 & ASVS V2/V3`, `PCI-DSS v4.0.1 Reqs 8.2/8.3`, `SOC 2 CC6.1`, `ISO 27001 A.8.5`, `HIPAA §164.312(d)`, `NIST 800-53 IA-2/IA-5`, `MAS TRM` |
| **API Pillar 2: Transport TLS, Forward-Secret AEAD & Zero Cipher Agility** (`ENC-001..010` · `10` checks · `9.50 pts`) | Enforces `HTTPS` + `HSTS` (`max-age >= 31536000; includeSubDomains; preload`) **and** mandatory application-layer `X25519 + HKDF-SHA256 + ChaCha20-Poly1305` AEAD envelopes (`application/vnd.adamant-envelope+json`) with fresh per-message ephemeral X25519 keys, unique 96-bit nonces, method/URI/status AAD binding, and zero cipher agility | Eliminates the SSL-termination plaintext gap: even when Cloudflare, AWS CloudFront, or Nginx terminates TLS, payloads remain opaque AEAD ciphertext across every internal hop; bans `"v":0` / `"alg":"none"` downgrade attacks | `FIPS 140-3` (modern AEAD discipline), `GDPR Art. 32`, `EU NIS2 Art. 21`, `CMMC 2.0 SC.3.13.11`, `SWIFT CSP 5.1`, `PCI-DSS v4.0.1 Req 4.2.1`, `HIPAA §164.312(a)(2)(iv) & (e)(2)(ii)`, `SOC 2 CC6.7`, `ISO 27001 A.8.24`, `FedRAMP High / NIST 800-53 SC-8/SC-13 & SP 800-207`, `OWASP ASVS V9` |
| **API Pillar 3: Authorization, Tenant Isolation (`BOLA`/`BFLA`/`BOPLA`) & Anti-Escalation** (`RBAC-001..010` · `10` checks · `10.50 pts`) | Enforces default-deny action scopes (`records:read`, `records:write`, `admin:manage`), high-entropy `UUIDv4` resource handles virtualized per tenant (`ResourceHandleVault`), constant-shape `404` responses (zero object-existence oracle), cross-tenant collection filtering, mass-assignment (`role`/`is_admin`/`owner_id`) rejection, and header-spoofing (`X-Forwarded-User`) immunity | Enforces horizontal `BOLA` and vertical `BFLA` isolation externally inside `adamant-capsule` even when wrapping an unmodified legacy backend that uses sequential integers (`1001, 1002`) and lacks `WHERE tenant_id = ?` | `OWASP API1:2023 (BOLA), API3:2023 (BOPLA), API5:2023 (BFLA) & ASVS V4`, `CISA Secure by Design`, `CISA ZTMM`, `GDPR Art. 32`, `CMMC 2.0 AC`, `PCI-DSS v4.0.1 Req 7.2.2`, `SOC 2 CC6.1/CC6.3`, `ISO 27001 A.5.15/A.8.3`, `HIPAA §164.312(a)(1)`, `NIST 800-53 AC-3/AC-6` |
| **API Pillar 4: HTTP Desync, Smuggling & Proxy/Agentic Spoofing** (`PROTO-001..012` · `12` checks · `8.25 pts`) | Neutralizes raw-TCP `CL.TE` chunked smuggling and conflicting dual `Content-Length` (`CL.CL`) frames, rejects `X-Original-URL` / `X-Rewrite-URL` / `X-HTTP-Method-Override` / `X-Transfer-Encoding` / `Upgrade: h2c`, ignores loopback `X-Forwarded-For` spoofing, blocks caller header reflection (CRLF splitting), rejects duplicate query keys (HPP) & unvalidated `3xx` redirects, and blocks confused-deputy AI agent headers (`X-Agent-Tool`, `X-Tool-Override`, `X-LLM-System-Prompt`, `X-MCP-Delegate`) & autonomous callback URLs (`?callback_url=`, `X-Webhook-Callback`) | Tests live raw-socket HTTP/1.1 framing desyncs directly against the gate and blocks both CDN proxy-header spoofing and autonomous AI agent confused-deputy tool escalation | `OWASP API8:2023 & ASVS V13/V14`, `OWASP LLM06:2025 (Excessive Agency)`, `NIST AI RMF`, `ISO/IEC 42001`, `CSA CCM v4`, `PCI-DSS v4.0.1 Reqs 6.2.4/6.4.1/6.4.2`, `SOC 2 CC6.6`, `ISO 27001 A.8.20/A.8.21`, `NIST 800-53 SC-7/SI-10`, `PTES / OSWE / GXPN` |
| **API Pillar 5: Path Traversal, Contract Provenance & Shadow Surface** (`PATH-001..011` · `11` checks · `7.25 pts`) | Rejects dot-segment (`..%2f`), double-URL-encoded (`%252e%252e`), backslash (`%5c`), null-byte (`%00`), semicolon matrix-parameter (`;jsessionid=`), case-variant, and double-slash (`//`) URI tricks, blocks static-extension web cache deception, closes debug/actuator (`/_debug/vars`, `/actuator/env`), dotfile (`/.env`, `/.git/HEAD`), and public `/swagger.json` or `/graphql` routes, and cryptographically pins canonical `openapi.json` `SHA-256` (`[app.openapi_sha256]`) + SPDX-2.3 `sbom.spdx.json` | Replaces reactive "shadow API discovery" scanners and unverified contracts with a `SHA-256`-pinned, closed declarative `[rbac.routes]` manifest where undeclared paths cannot resolve | `SLSA L3`, `NIST SP 800-218 (SSDF PS.2)`, `EU CRA Annex I & Part II`, `PCI-SSF`, `OWASP API9:2023 (Improper Inventory) & ASVS V12`, `CISA Secure by Design`, `PCI-DSS v4.0.1 Req 6.2.4`, `NIST 800-53 CM-7`, `ISO 27001 A.8.9`, `DAST / OSCP` |
| **API Pillar 6: Deserialization, `XXE`, Unicode/Prompt & Parser Safety** (`PARSE-001..012` · `12` checks · `8.25 pts`) | Rejects `application/xml` (`XXE`), Java/YAML/pickle binary serialization (`415`), RFC 8259 duplicate JSON keys (`{"role":"member","role":"admin"}`), `__proto__`/`constructor`/`prototype` pollution, multi-root trailing JSON streams, unpaired UTF-16 surrogates (`\uD800`), Unicode BiDi Trojan-Source overrides (`U+202E`), Plane-14 invisible tags (`U+E0000..U+E007F`), zero-width joiners & variation selectors (`U+200B`/`U+2060`/`U+FE0F`), `10^29` `64-bit` integer overflows, primitive type coercion, and truncated envelopes | Enforces one deterministic `parse_strict_json_bytes` AST grammar in memory-safe Rust before payloads touch V8/CPython/Jackson/.NET **and** blocks invisible Unicode prompt-injection & tokenizer-smuggling payloads at the wire gate | `OWASP LLM01/LLM04:2025`, `MITRE ATLAS (AML.T0051)`, `OWASP ASVS V5/V13`, `NIST SP 800-218 (SSDF PW.4)`, `PCI-SSF`, `PCI-DSS v4.0.1 Req 6.2.4`, `SOC 2 CC8.1`, `ISO 27001 A.8.26/A.8.28`, `NIST 800-53 SI-10`, `CSSLP`, `SAST / DAST / IAST` |
| **API Pillar 7: Injection Surface Elimination (SQL AST, NoSQL, `SSTI`, Shell & Log)** (`INJ-001..010` · `10` checks · `7.50 pts`) | Audits `openapi.json` and runtime execution for closed schemas (`additionalProperties: false`, `minLength`/`maxLength`, closed `enum`s), verifies SQL quote/comment round-trip safety + `sqlparser` zero-inline-literal AST allowlisting, and rejects NoSQL operator objects (`$ne`/`$gt`), `SSTI` (`{{7*7}}`), OS shell metacharacters, CRLF/ANSI log forgery, and `U+0000` null bytes | Combines 8-language static CI verification (`adamant-scaffold verify-source`), type-level `ParameterizedSql`, and out-of-process PostgreSQL v3 wire firewalling (`PgWireFirewall`, blocking binary `'F'` fast-path & raw `COPY` smuggling) | `CISA Secure by Design` (eliminating SQLi defect class), `NIST SSDF PW.5`, `OWASP SAMM / BSIMM / ASVS V5`, `PCI-SSF`, `PCI-DSS v4.0.1 Req 6.2.4`, `ISO 27001 A.8.25/A.8.28`, `NIST 800-53 SI-10`, `Common Criteria ISO 15408` |
| **API Pillar 8: Resource Budgets, Algorithmic Complexity & `DoS` Governance** (`DOS-001..009` · `9` checks · `7.50 pts`) | Enforces streaming request byte caps (`max_request_body_bytes` -> `413`), nested JSON object & array recursion cutoffs (`max_json_depth`), wide-object key-count cutoffs (`<= 64` keys), upper & lower/NaN `?limit=` pagination bounds, outbound response byte caps, `Content-Encoding: gzip` zip-bomb rejection, and per-identity `RateLimit-*` headers | Enforces deterministic `O(1)` memory and query bounds per call and bans ad-hoc GraphQL (`PRE-NO-GRAPHQL`) to eliminate `O(branch^depth)` resolver amplification | `OWASP API4:2023 & LLM10:2025 (Unbounded Consumption)`, `EU CRA Annex I`, `SOC 2 A1.2`, `ISO 27001 A.8.6`, `NIST 800-53 SC-5`, `EU DORA / MAS TRM` |
| **API Pillar 9: Zero Data Leakage (`DLP`), Closed Output `DTO`s & `RFC 9457` Masking** (`DLP-001..011` · `11` checks · `8.00 pts`) | Projects all `200`/`201` responses through closed OpenAPI output DTOs, scans payloads for cloud keys (`AKIA*`), tokens (`ghp_*`, `sk_live_*`), PEM private keys, password hashes (`bcrypt`/`argon2id`), DB URIs & `CANARY_SECRET_*` honeytokens, blocks `system_prompt` / `chain_of_thought` / `raw_completion` / `embedding_vector` / `model_api_key` leaks, strips runtime banners (`Server`, `X-Powered-By`), sets `Cache-Control: no-store`, and masks `4xx`/`500`/parser errors into opaque `RFC 9457` `application/problem+json` with UUID `trace_id`s | Physically strips accidental extra ORM columns and internal AI system prompts/CoT traces before encryption, and severs PostgreSQL wire streams mid-query if a database canary honeytoken row is read | `GDPR Art. 32 & Art. 25` (data minimization), `OWASP API3:2023 & LLM02/LLM07:2025`, `NIST AI RMF`, `APRA CPS 234`, `PCI-DSS v4.0.1 Reqs 3.3/6.5`, `HIPAA §164.312(c)(1)`, `SOC 2 CC6.7`, `ISO 27001 A.8.12`, `NIST 800-53 SI-11/AU-9`, `MAS TRM` |
| **API Pillar 10: Idempotency, Race Safety & Hash-Chained Audit Integrity** (`IDEM-001..008` · `8` checks · `6.75 pts`) | Mandates `Idempotency-Key` (`8..=128` chars) on state mutations, deduplicates retries deterministically, binds keys to request payload `SHA-256` (`409 Conflict` on altered body), partitions caches per tenant, serializes concurrent parallel double-submits via per-`(caller, key)` async mutexes, rejects ambient `Cookie` auth (`CSRF` immunity), and enforces monotonic tamper-evident `SHA-256` `x-adamant-audit-chain` non-repudiation proofs | Eliminates sub-millisecond multi-core `TOCTOU` double-spend race windows **and** proves cryptographic hash-chained mutation audit lineage without PII leakage | `SWIFT CSP 6.4`, `DoD CMMC 2.0 AU.3.3.8`, `EU CRA Annex I (2)(i)`, `OWASP API6:2023 & ASVS V11`, `SOC 2 PI1.3`, `PCI-DSS v4.0.1 Reqs 6.2.4/10.3`, `ISO 27001 A.8.26`, `MAS TRM / EU DORA / NYDFS 500` |
| **API Pillar 11: Application `SSRF`, Outbound Egress & Local-File-Inclusion (`LFI`) Boundary** (`SSRF-001..006` · `6` checks · `4.50 pts`) | Enforces `egress_policy.default_deny = true` with exact pinned TLS FQDNs or L7 HTTPS URL contracts (zero `*`/`*.domain` wildcards, zero `http://`, zero raw IPs), blocks unallowlisted domains, `169.254.169.254` cloud metadata, and loopback/RFC1918 lateral `SSRF`, pairs `16 KiB` TLS `ClientHello` SNI verification with opt-in ephemeral-CA L7 HTTPS `[METHOD] https://domain/path` + outbound DLP + `OWASP API10` vendor response sanitization, and blocks `/etc` & `/root/.ssh` reads via `Landlock` | Neutralizes 0-day supply-chain exfiltration (`SCA`/`SBOM` blind spot), unpinned AI model/vendor egress, TLS domain fronting, raw non-TLS ciphertext tunneling, and shared-SaaS "Living off Trusted Sites" bucket/webhook abuse with `0` bytes sent upstream | `OWASP API7:2023 (SSRF), API10:2023, LLM03:2025 & ASVS V10/V12`, `SLSA / NIST SSDF`, `CSA CCM v4`, `CISA ZTMM`, `EU NIS2` (supply-chain containment), `SOC 2 CC6.6`, `ISO 27001 A.8.22/A.5.19–A.5.22`, `NIST 800-53 SC-7 / SP 800-207`, `EU DORA & MAS TRM` |
| **API Pillar 12: HTTP Verb Hygiene, `CORS` Isolation & Browser Defense Headers** (`HYG-001..006` · `6` checks · `4.00 pts`) | Enforces strict per-route HTTP verb allowlists (`405`), disables `TRACE` (`XST`), denies wildcard `*` / `Origin: null` / untrusted `CORS` origins and cross-origin `OPTIONS` mutation preflights, and enforces `X-Content-Type-Options: nosniff`, `CSP: default-src 'none'; frame-ancestors 'none'`, `X-Frame-Options: DENY`, `CORP: same-origin`, `Referrer-Policy: no-referrer`, and `Permissions-Policy` | Guarantees complete browser and cross-origin lockdown uniformly across every success and error code path | `OWASP API8:2023 & ASVS V14`, `UK Cyber Essentials Plus`, `PCI-DSS v4.0.1 Req 6.4.1`, `SOC 2 CC6.7`, `ISO 27001 A.8.21`, `CIS / DISA STIG` |
| **API Pillar 13: Halt-Free Resilience, Concurrency & Anti-Starvation** (`RES-001..010` · `10` checks · `6.00 pts`) | Live-stresses the running API against `12` Slowloris partial-header sockets, `8` Slow-POST stalled body streams, `16x` parallel authenticated read bursts, `24`-nonce anti-replay table floods, `4x2` multi-key concurrent idempotency races, `12` abrupt mid-frame TCP `RST` disconnects, `6x 413` payload bombs, `8x` concurrent corrupted AEAD/JSON parser storms, `6x` concurrent `500` fault storms, and mixed `401`/`404` noise floods | Elevates halt-free survivability, bounded state caches, and unbroken AEAD/Ed25519 continuity under active multi-connection starvation attacks into a mandatory requirement for `100 / 100 [PLATINUM]` | `EU DORA` (live operational resilience testing), `EU NIS2 Art. 21`, `APRA CPS 234`, `MAS TRM`, `SOC 2 A1.2`, `ISO 27001 A.8.6`, `NIST CSF 2.0 (DE/RS/RC) & SP 800-53 SC-5/SI-17/CP-10` |

---

### 3.3 Suite B: ADAMANT Standalone Linux Host Security Pillars (`10` Pillars · `88` Checks = `100.00 pts` Host Score)

*Evaluated independently by `adamant-host-audit` and provisioned by `adamant-strip` so OS host posture never masks an API defect and API cryptography never masks an exposed Linux machine.*

| ADAMANT Linux Host Pillar & Weight | ADAMANT Pillar Description & Bare-Bones OS Invariant | How ADAMANT Goes Beyond Incumbent Baselines | Incumbent Frameworks & Controls Addressed (Reference) |
| :--- | :--- | :--- | :--- |
| **Host Pillar 1: Minimal Package Surface, Binary Provenance & Host SBOM** (`HOST-PKG-001..010` · `10` checks · `13.00 pts`) | Verifies zero compilers/toolchains (`gcc`, `clang`, `make`), zero network downloaders (`curl`, `wget`, `rsync`), zero scanners/relays (`nmap`, `ncat`, `socat`, `tcpdump`), zero debuggers (`gdb`, `strace`), zero legacy cleartext daemons, zero secondary package stores (`snapd`, `pip`, `npm`), zero extraneous language runtimes, exact transitive `dpkg` closure, cryptographic `SHA-256` binary allowlist ledger (`/etc/sec-platform/binary-hashes.sha256`), and deployed `SPDX-2.3` host SBOM (`/etc/sec-platform/host-sbom.spdx.json`) | `adamant-strip` computes the exact per-application BFS `Depends`/`Pre-Depends` `dpkg` closure from `adamant.toml`, purges every non-required package, pins `SHA-256` binary digests, and seals a closure-verified `SPDX-2.3` host SBOM | `SLSA L3`, `EU CRA Annex I & Part II (SBOM)`, `NIST SP 800-218 (SSDF PS.3)`, `ASD Essential Eight (App Control)`, `UK Cyber Essentials Plus`, `CIS Ubuntu 24.04 Sec 2.1/2.2`, `DISA STIG`, `PCI-DSS v4.0.1 Req 2.2`, `SOC 2 CC6.8`, `ISO 27001 A.8.7/A.8.19`, `NIST 800-53 CM-7` |
| **Host Pillar 2: Process Hygiene, Memory Integrity & Privilege Drop** (`HOST-PROC-001..008` · `8` checks · `11.00 pts`) | Audits `/proc` to verify strict daemon allowlisting (`systemd` + `adamant-capsule` + app), unprivileged `UID >= 1000`, zero unlinked `(deleted)` RAM binaries, zero `/tmp` or `/dev/shm` executables, `NoNewPrivs=1`, zero effective/permitted capabilities (`CapEff=0`), `Seccomp: 2`, and zero `LD_PRELOAD` or cleartext secrets in `/proc/<pid>/environ` | Enforces `PR_SET_DUMPABLE=0`, `--secrets-file` zero-`argv` key loading, unmapped-`UID-0` user namespaces (`0400 root:root` `/proc/<pid>/{mem,environ}`), `RLIMIT_CORE=0`, `RLIMIT_FSIZE=64 MiB`, and two-stage `seccomp-BPF` blocking `os.fork()` fork-bombs | `Linux KSPP`, `NIST SP 800-190`, `ASD Essential Eight`, `CMMC 2.0 AC`, `CIS Ubuntu Sec 1.5`, `PCI-DSS v4.0.1 Req 2.2`, `SOC 2 CC6.8/CC7.1`, `ISO 27001 A.8.9`, `NIST 800-53 AC-6/SI-16`, `MITRE ATT&CK T1055/T1620` |
| **Host Pillar 3: Listening Ports, Sockets & Container/K8s Escape Surface** (`HOST-PORT-001..008` · `8` checks · `10.00 pts`) | Audits `/proc/net/{tcp*,udp*,raw*,packet}` to verify zero unauthorized TCP/UDP listeners, internal app ports bound strictly to `AF_UNIX` or `127.0.0.1`/`::1`, zero public DB/cache ports, zero raw/packet-sniffing sockets, zero exposed `docker.sock`/`containerd.sock`/`crio.sock`, `SSH` stripped when headless policy is active, and zero ambient Kubernetes `serviceaccount/token`, `admin.conf`, or kubelet (`10250`/`10255`/`6443`) control ports | Eliminates host loopback TCP bridge ports entirely via `SO_PEERCRED` PID-verified Unix sockets and strips both Docker sockets and ambient Kubernetes cluster-pivot tokens | `CIS Ubuntu Sec 3.4 & CIS Docker/Kubernetes 4.2`, `NIST SP 800-190`, `CSA CCM v4`, `CISA ZTMM`, `SWIFT CSP 1.1`, `UK Cyber Essentials Plus`, `PCI-DSS v4.0.1 Reqs 1.2/1.3/2.2`, `SOC 2 CC6.6`, `ISO 27001 A.8.20`, `NIST 800-53 SC-7 & SP 800-207` |
| **Host Pillar 4: Default-Deny Outbound Egress, Cloud IMDS & `nftables` Firewall** (`HOST-NET-001..009` · `9` checks · `10.00 pts`) | Verifies zero unauthorized active outbound internet sockets (`ESTABLISHED`/`SYN_SENT`), `nftables` `policy drop;` on `input`, `forward`, **and `output`** chains, explicit `169.254.169.254` & `fd00:ec2::254` link-local cloud IMDS drops, stateful `ct state invalid drop`, DNS port `53` blocked when `allowed_domains` is empty, `0644` unpoisoned `/etc/hosts` & `/etc/resolv.conf`, and IPv4/IPv6 forwarding disabled | Locks down **outbound** OS `nftables` egress and explicitly drops link-local cloud metadata (`169.254.169.254` / `fd00:ec2::254`) credential-theft requests directly from `adamant.toml` | `CSA CCM v4 (IVS-09 Cloud IMDS)`, `CISA ZTMM`, `SWIFT CSP 1.4`, `CMMC 2.0 SC.3.13.1`, `CIS Ubuntu Sec 3.1 & 4.2`, `PCI-DSS v4.0.1 Req 1.3.2`, `SOC 2 CC6.6`, `ISO 27001 A.8.20/A.8.22`, `NIST 800-53 SC-7(5)` |
| **Host Pillar 5: Kernel Memory, `UAF` Exploit Mitigation & Network `sysctl`s** (`HOST-KERN-001..012` · `12` checks · `11.00 pts`) | Verifies `randomize_va_space=2`, `kptr_restrict=2`, `dmesg_restrict=1`, `yama.ptrace_scope>=2`, `unprivileged_bpf_disabled=1`, `perf_event_paranoid>=3`, `kexec_load_disabled=1`, `sysrq=0`, `unprivileged_userfaultfd=0`, `mmap_min_addr>=65536`, `tty.ldisc_autoload=0`, `suid_dumpable=0`, symlink/hardlink/FIFO `TOCTOU` guards, `tcp_syncookies=1`, `rp_filter=1`, and ICMP redirect/source-route bans | Unifies the `CIS` network stack baseline with the full `Linux Kernel Self-Protection Project (KSPP)` exploit-mitigation suite blocking modern kernel `UAF` escalation primitives | `Linux KSPP`, `ASD Essential Eight`, `CMMC 2.0 SI`, `CIS Ubuntu Secs 1.5 & 3.3`, `DISA STIG`, `FedRAMP High / NIST 800-53 SI-16/SC-5`, `ISO 27001 A.8.9`, `GXPN` |
| **Host Pillar 6: Kernel Module Surface, Boot LSMs & Dynamic Linker Integrity** (`HOST-MOD-001..007` · `7` checks · `7.00 pts`) | Blacklists exotic network transports (`dccp`, `sctp`, `rds`, `tipc`), legacy filesystems (`cramfs`, `freevxfs`, `jffs2`, `hfs`, `udf`), physical DMA/USB storage (`usb-storage`, `firewire-core`, `thunderbolt`), and Bluetooth/Wi-Fi via `install <mod> /bin/false`, verifies `0` blacklisted modules loaded in `/proc/modules`, verifies `/etc/ld.so.preload` absence, and enforces mandatory `Landlock`+`Yama`+`AppArmor` LSMs in `/sys/kernel/security/lsm` & GRUB | Verifies on-disk `modprobe.d` lockdown, live resident kernel modules in RAM, boot-to-runtime mandatory LSM stacking (`Landlock`+`Yama`), and dynamic-linker rootkit preload immunity | `Linux KSPP (LSMs)`, `ASD Essential Eight`, `CIS Ubuntu Secs 1.1.1, 1.1.10, 1.7, 3.1.3 & 3.5`, `CMMC 2.0 MP/SI`, `PCI-DSS v4.0.1 Req 11.5`, `SOC 2 CC7.1`, `NIST 800-53 CM-7/SI-7`, `MITRE ATT&CK T1574.006` |
| **Host Pillar 7: Filesystem Mounts, Swap-Off, Permissions & `SUID`/`SGID` Surface** (`HOST-FS-001..011` · `11` checks · `12.00 pts`) | Enforces `nosuid,nodev,noexec` on `/tmp`, `/dev/shm`, and `/var/tmp`, `hidepid=invisible` on `/proc`, `<= 0640` on `/etc/shadow`, **zero** unauthorized `SUID`/`SGID` binaries across system/app paths, zero world-writable files in `/srv/<app>` & `/etc/<app>`, sticky bits (`1777`) on temp dirs, zero `.rhosts`/unprotected root SSH keys, `UMASK 077`, and cleartext disk swap disabled in `/proc/swaps` & `/etc/fstab` | Strips `SUID`/`SGID` privilege-escalation binaries to **zero** (`GTFOBins`), hides cross-process `/proc` telemetry, and disables cleartext disk swap so decrypted AEAD keys never page to disk | `GDPR Art. 32`, `HIPAA §164.312(a)(2)(iv)`, `DoD CMMC 2.0 SC.3.13.16`, `CIS Ubuntu Secs 1.1, 5.4.5, 6.1 & 6.2`, `Linux KSPP`, `ASD Essential Eight`, `DISA STIG`, `PCI-DSS v4.0.1 Req 2.2`, `ISO 27001 A.8.3`, `NIST 800-53 AC-3/SC-28` |
| **Host Pillar 8: Identity Accounts, `PAM`, `sudoers`, `SSH` & System Crypto Floor** (`HOST-AUTH-001..009` · `9` checks · `10.00 pts`) | Enforces `root` as sole `UID 0`, zero empty password hashes in `/etc/shadow`, `nologin`/`/bin/false` on all system accounts, zero `NOPASSWD` sudoers directives, `pam_wheel.so` + `hard core 0`, `openssh-server` stripped (or locked to non-root key-only `curve25519-sha256` & `chacha20-poly1305`), and system-wide OpenSSL `MinProtocol = TLSv1.3` & `@SECLEVEL=2` cryptographic policy floor | Defaults production API appliances to **headless zero-SSH** (`allow_ssh = false`) and enforces a system-wide TLS 1.3 `@SECLEVEL=2` floor preventing legacy cipher negotiation across system libraries | `DoD CMMC 2.0 SC.3.13.11 & FIPS 140-3`, `SWIFT CSP 4.1 & 5.1`, `ASD Essential Eight`, `UK Cyber Essentials Plus`, `CIS Ubuntu Secs 5.2, 5.3, 5.4 & 6.2`, `PCI-DSS v4.0.1 Reqs 4.2.1/8.2/8.3`, `SOC 2 CC6.1/CC6.2`, `ISO 27001 A.5.15/A.8.5`, `NIST 800-53 IA-2/SC-13` |
| **Host Pillar 9: Persistence Elimination, `journald` Logging & `NTP` Integrity** (`HOST-PERSIST-001..005` · `5` checks · `6.00 pts`) | Verifies zero user crontabs or `curl`/`wget`/`/tmp` cron jobs, masks discovery/bloat `systemd` units (`snapd`, `avahi`, `cups`, `rpcbind`, `apport`, `bluetooth`, `rsync`) to `/dev/null`, bans world-writable or `/tmp`-backed `.service` units, enforces persistent compressed `journald`, and verifies monotonic `NTP` (`timesyncd`) | Pairs persistence-mechanism elimination with cryptographic `NTP` clock synchronization required to keep `+-60s` Ed25519 request-signature windows drift-free | `SWIFT CSP 6.4`, `EU NIS2`, `APRA CPS 234`, `CMMC 2.0 AU`, `CIS Ubuntu Secs 2.2 & 4.1`, `PCI-DSS v4.0.1 Reqs 10.2/10.6`, `SOC 2 CC7.2/CC7.3`, `ISO 27001 A.8.15/A.8.17`, `HIPAA §164.312(b)`, `NIST 800-53 AU-2/AU-8/AU-9` |
| **Host Pillar 10: `systemd` Service Kernel Sandbox & cgroup Quota Conformance** (`HOST-SVC-001..009` · `9` checks · `10.00 pts`) | Verifies `<app>.service` supervises the workload through `adamant-capsule run` with `DynamicUser=yes`, `NoNewPrivileges=yes`, `UMask=0077`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp/Devices=yes`, `ProtectKernel*=yes`, `ProtectProc=invisible`, `ProcSubset=pid`, empty `CapabilityBoundingSet=`, `@system-service` seccomp, `RestrictAddressFamilies`, `MemoryDenyWriteExecute=yes`, **and** cgroup v2 `MemoryMax`, `MemorySwapMax=0`, `TasksMax`, `LimitCORE=0`, & `LimitFSIZE` quotas | Enforces dual-ring defense-in-depth: outer `systemd` cgroup v2 memory/swap-zero/PID quotas and mount/seccomp isolation wrapping `adamant-capsule`'s inner `CLONE_NEWUSER\|CLONE_NEWNET` + `Landlock` + `seccomp-BPF` cage | `CIS Docker & Kubernetes 5.x (cgroups v2)`, `NIST SP 800-190`, `systemd-analyze security`, `CIS Ubuntu`, `DISA STIG`, `FedRAMP High / NIST 800-53 SC-39`, `EU DORA Art. 11 / MAS TRM`, `ISO 27001 A.8.9` |

---

## 4. `adamant-capsule`: The One-of-a-Kind Rust Security Wrapper & Kernel Sandbox

`adamant-capsule` ([crates/adamant-capsule](../crates/adamant-capsule/src/lib.rs)) is a rootless, containerless, **100% `#![forbid(unsafe_code)]` Rust** application exoskeleton. Without modifying a single line of legacy application source code - whether written in **Rust, Go, C#/.NET, JavaScript/TypeScript (Node.js), Python, Java, Kotlin, Elixir, PHP, or Ruby** - you can drop even the **riskiest, most vulnerable (or actively backdoored) `0 / 100` application** into `adamant-capsule` and it secures and contains the workload fail-closed at runtime:
- **Default Runtime Shield Mode (Zero Synthetic DB Pollution):** Starts immediately and wraps the untrusted workload externally - enforcing Ed25519 PKI + AEAD envelopes, virtualizing sequential-ID `BOLA` handles, stripping `SELECT *` `password_hash`/`sk_live_*`/canary leaks via closed Output DTO projection, blocking PostgreSQL wire SQLi via `PgWireFirewall` (plus optional `--shield-inprocess-sql` / `shield_inprocess_sql = true` to block SQL literal-breakout metacharacters at Gate 6/8/9 for unpatched embedded-SQLite apps lacking a TCP DB wire), masking internal crashes/SQL errors into opaque `RFC 9457` envelopes (`0` leaks, `0 / 20` Critical Breaches), and airgapping the process inside `CLONE_NEWUSER | CLONE_NEWNET` + `Landlock` + `seccomp-BPF` - lifting an unmodified `0/100` legacy API directly to **`100 / 100 [PLATINUM]`** (or **`99 / 100 [GOLD]` with `0` Critical Breaches** for raw-string-concat embedded-SQLite legacy binaries under `--shield-inprocess-sql`).
- **Optional Fail-to-Start Pre-Flight Self-Audit (`--self-audit-min-score <0..100>`):** Disabled by default; when passed (e.g., `--self-audit-min-score 100` or `99` in CI, staging, or ephemeral deployments, with optional `--self-audit-report-dir <DIR>`), `adamant-capsule` first audits the jailed workload across all `127` live `adamant-api-audit` checks on an isolated ephemeral `127.0.0.1:0` gate **before** binding `--listen` - killing the jailed child and refusing to start if a weakened `adamant.toml` contract or unshielded internal crash drops the score below your threshold.

### 4.1 Inbound Protection: The 11-Stage Policy Enforcement Gate (`http_gate.rs`)

Every incoming HTTP request hits `adamant-capsule`'s outer gate **before a single byte ever reaches the wrapped application**:

1. **Concurrency Bulkhead (`503`), Slow-POST Body Timeout (`4s` -> `408`) & Streaming Byte-Budget Cutoff (`413 Payload Too Large`):** Caps in-flight requests (`256`), enforces a `4s` ingress body read deadline against Slow-POST stalls, and aborts oversized payloads exceeding `budgets.max_request_body_bytes` (`16 KiB` default) before allocation.
2. **Bearer/Legacy-Credential Ban & Ed25519 PKI Verification (`401` / `409` / `429`):** Rejects `Authorization: Bearer`/`Basic`, `X-Username`, `X-Password`, and `X-API-Key` headers outright; verifies `x-adamant-key-id`, `x-adamant-timestamp` (`<= 60s` clock skew), single-use `x-adamant-nonce` (TTL-evicting, capacity-bounded `65,536` anti-replay cache), `x-adamant-content-sha256`, and `x-adamant-signature` (Ed25519 over `METHOD + URI + TIMESTAMP + NONCE + SHA256(BODY)`).
3. **Anti-Smuggling, Decompression-Bomb & URI Canonicalization Gate (`400` / `415`):** Rejects `Content-Encoding` (`gzip`/`br`/`deflate` zip bombs), proxy override headers (`X-Original-URL`, `X-Rewrite-URL`, `X-HTTP-Method-Override`, `X-Transfer-Encoding`, `Upgrade`), path traversal (`..`, `%2e`, `%252e`, `%5c`, `%00`, `;`, `//`), and duplicate query parameters (`?limit=5&limit=999999` HTTP Parameter Pollution).
4. **Closed Manifest Route & HTTP Verb Allowlist (`404` / `405`):** Matches the request against `adamant.toml` `[rbac.routes]`. Undeclared shadow endpoints (`/_debug/vars`, `/actuator/env`, `/.env`, `/.git/HEAD`, `/graphql`) are rejected at the outer gate with `404`.
5. **Action-Scoped RBAC & BFLA Gate (`403 Forbidden`):** Verifies the caller's cryptographically bound role and fine-grained scope (`records:read`, `records:write`, `admin:manage`) before routing.
6. **Closed OpenAPI Query-Parameter Allowlist & Pagination Ceiling (`422`):** Rejects any query parameter key not explicitly declared in `openapi.json` (blocking query-string SQL/NoSQL injection such as `?undeclared_filter=1' OR '1'='1`) and enforces `1 <= limit <= budgets.max_page_limit`.
7. **Stateful BOLA Vault & Opaque UUID Virtualization (`404` / `422`):** External callers only ever see opaque `UUIDv4` handles bound to `(owner_subject, backend_id)` inside `ResourceHandleVault`. Even if the legacy backend uses sequential `INTEGER AUTOINCREMENT` IDs (`1001, 1002`) and lacks `WHERE tenant_id = ?`, cross-tenant object access is stopped at the capsule gate with a constant-shape `404`.
8. **Per-Key Async Idempotency Lock & SHA-256 Payload Binding (`428` / `409`):** Requires a high-entropy `Idempotency-Key` on every state mutation (`POST`/`PUT`/`PATCH`/`DELETE`), acquires a per-`(caller_key_id, Idempotency-Key)` async `Mutex` slot lock to eliminate parallel `TOCTOU` double-submit races, replays identical retries deterministically, and returns `409 Conflict` if the payload hash changes.
9. **X25519 + HKDF-SHA256 + ChaCha20-Poly1305 Unsealing, Strict RFC 8259 / Closed OpenAPI Validation & Optional In-Process SQL Shield (`400` / `415` / `422`):** Unseals `application/vnd.adamant-envelope+json` (bound via AEAD AAD to `METHOD:PATH_AND_QUERY`), runs `parse_strict_json_bytes` (rejecting duplicate JSON keys, `__proto__`/`constructor`/`prototype`, unpaired UTF-16 surrogates, trailing garbage, control/BiDi Trojan-Source chars, excessive depth, and `>64` keys), validates against `openapi.json` (`additionalProperties: false`, `minLength`/`maxLength`, closed `enum`s), and - when `--shield-inprocess-sql` (`sql_policy.shield_inprocess_sql = true`) is enabled for brownfield embedded databases lacking a TCP wire - rejects SQL literal-breakout metacharacters (`'`, `"`, `` ` ``, `\`, `;`, `--`, `/*`, `*/`) with `422`.
10. **Zero-Port `AF_UNIX` Upstream Forwarding (`SO_PEERCRED` + 256-Bit Ephemeral Token):** Forwards only the sanitized JSON over a `0600` Unix domain socket (`app.sock`) - opening **zero** intermediate `127.0.0.1` TCP bridge ports on the host - authenticated by kernel `SO_PEERCRED` supervisor PID verification and constant-time `x-adamant-internal-token` validation.
11. **Streaming Upstream Response Cap, Strict Upstream JSON Gate, Outbound Response Masking, Closed DTO Projection, DLP Secret Scanner, AEAD Re-Sealing & Ed25519 Server Signing:**
    - Enforces a streaming `max_response_body_bytes` read cap + `5s` upstream I/O timeout over `AF_UNIX` and TCP (severing inside-out `4 MiB` OOM response streams mid-write) and validates upstream output via `parse_strict_json_bytes` + `max_json_depth` before schema projection;
    - Masks any upstream `4xx`/`5xx` crash or SQL error into a sanitized RFC 9457 `application/problem+json` response;
    - Filters collection rows by `owner_subject` and virtualizes outbound IDs to UUIDs;
    - Projects the response strictly through the OpenAPI response schema (stripping extra ORM columns such as `password_hash`, `api_secret`, `internal_notes`);
    - Scans for leaked credentials/honeytokens (`AKIA...`, `sk_live_...`, `ghp_...`, PEM keys, bcrypt/argon2 hashes, DB URLs, `CANARY_SECRET_*`);
    - Encrypts the clean DTO to the caller's X25519 public key (binding `STATUS:REQUEST_NONCE` in AEAD AAD so responses cannot be replayed across requests!), attaches locked security headers (`HSTS`, `Cache-Control: no-store`, `CSP`, `X-Frame-Options: DENY`, `CORP: same-origin`), and signs the response with the server's Ed25519 key.

### 4.2 Outbound & Kernel Containment: Blocking Every Unwhitelisted Domain, URL, SQL Query & Filesystem Escape

Inside `adamant-capsule`, the wrapped application cannot make arbitrary calls to the internet, execute arbitrary SQL, read host files, or get poked by rogue processes on the same host:

- **Zero-Route Kernel Network Namespace (`CLONE_NEWUSER | CLONE_NEWNET`):** In `linux_cage.rs`, the wrapped process enters an isolated Linux network namespace with **zero external interfaces and zero routing table entries**. Direct raw IPv4 TCP (`198.51.100.42:443`), raw IPv6 TCP, and covert UDP `:53` DNS tunneling fail immediately in the kernel with `ENETUNREACH`.
- **Deep-Inspecting Domain, URL & TLS `ClientHello` SNI Egress Proxy (`egress_proxy.rs`):** The *only* outbound channel exposed into the cage is an `AF_UNIX` (`0600`) egress gate (`egress.sock`, plus loopback proxy in `--share-host-loopback` mode) governed by `[egress_policy]` in `adamant.toml`:
  - **Unwhitelisted domains & lookalike URLs** (`c2.attacker.invalid`, `kms.internal.corp.attacker.invalid`) -> **Blocked (`403 egress-blocked`, `0` bytes sent)**.
  - **Unencrypted `http://` URLs & non-443 port-hopping** (e.g., `http://...` or `CONNECT api.stripe.com:22` SSH tunneling on an allowlisted domain) -> **Blocked (`0` bytes sent)** unless `domain:port` was explicitly whitelisted.
  - **Raw IPv4/IPv6 literals & SSRF DNS rebinding** (domains resolving to `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.169.254` cloud metadata, or IPv6 loopback/link-local/ULA) -> **Blocked (`403 ssrf-ip-blocked`)**.
  - **TLS Domain Fronting & Raw Ciphertext Tunneling:** Even after `CONNECT whitelisted.corp:443`, `DomainEgressProxy` inspects the **first inner payload frame BEFORE dialing upstream** - requiring a valid TLS `ClientHello` (`0x16`) whose `server_name` (SNI) extension matches the `CONNECT` host. Both domain-fronted TLS (`SNI = attacker.invalid`) and raw custom AES/ChaCha ciphertext streams (`byte[0] != 0x16`) are **severed with `0` bytes ever reaching the network**.
  - **Opt-In Per-Rule L7 Outbound HTTPS Break-and-Inspect DPI (`l7_egress_dpi.rs` - Solving Shared-Cloud "Living off Trusted Sites" Exfiltration):**
    In standard HTTPS, TLS encrypts the URL path, the HTTP verb (`GET` vs `PUT`/`DELETE`), headers, and the request body right after the `ClientHello` SNI. If an application calls a multi-tenant cloud or SaaS domain (`s3.amazonaws.com`, `storage.googleapis.com`, `hooks.slack.com`, `api.sendgrid.com`, `api.github.com`, `api.openai.com`), domain-only SNI whitelisting cannot stop a compromised dependency from opening a valid TLS session to that allowlisted domain and uploading stolen data to an **attacker-owned bucket or webhook URL** (`POST https://hooks.slack.com/services/T_ATTACKER/...` or `PUT https://s3.amazonaws.com/attacker-bucket/dump.db`).
    `adamant-capsule` solves this with **hybrid opt-in per-rule egress inspection**:
    1. **Domain-only rules** (`"api.stripe.com"`, `"*.internal.corp"`) use **Zero-CA SNI Passthrough** (fast L4 + TLS `ClientHello` SNI verification, zero TLS termination).
    2. **Method / URL-path rules** (`"POST https://hooks.slack.com/services/T_CORP/B_OPS/*"`, `"GET https://s3.amazonaws.com/corp-vault-prod/*"`) automatically activate **L7 Outbound HTTPS Break-and-Inspect DPI**:
       - At startup, `adamant-capsule` generates an **ephemeral per-boot Root CA strictly in non-dumpable supervisor RAM (`PR_SET_DUMPABLE=0`)** - the private key never touches disk - and injects only the combined public CA bundle (`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `CURL_CA_BUNDLE`) into the sandboxed child.
       - Mints an on-the-fly RFC 5280 (`SAN` + `SKI`/`AKI` + `ServerAuth`) leaf certificate for the allowlisted domain, terminates inner TLS, and inspects the cleartext outgoing HTTP/1.1 request **before dialing upstream**:
         - **Exact `[METHOD] https://domain/path-prefix` Contract:** Blocks attacker URLs on the same SaaS domain (`403 egress-url-or-method-blocked`, `0` bytes sent upstream), blocks unapproved HTTP verbs (`DELETE`), and blocks inner `Host` != TLS `SNI` fronting.
         - **Outbound Payload DLP & Byte Budget (`64 KiB` default):** Scans outgoing paths, headers, and bodies for `CANARY_SECRET_*` honeytokens, cloud keys, private keys, password hashes, and DB URIs - severing leaks with `403 egress-dlp-blocked` (`0` bytes sent upstream).
         - **`OWASP API10:2023` Upstream Vendor Response Sanitization:** Re-encrypts upstream via `rustls` TLS 1.3 and inspects the third-party vendor's response - blocking `3xx` SSRF redirects (`Location: http://169.254.169.254/...`), unsolicited compressed zip bombs, oversized responses (`256 KiB` default), and poisoned JSON (`__proto__` prototype pollution, duplicate RFC 8259 keys, BiDi Trojan-Source chars) with `502 Bad Gateway` before the poison reaches the wrapped app.
- **Multi-Engine Wire-Protocol Database Firewalls - PostgreSQL v3 (`sql_firewall.rs`), MariaDB/MySQL v10 (`mariadb_firewall.rs`) & RethinkDB `V1_0` / NoSQL (`rethinkdb_firewall.rs`):** All three expose `AF_UNIX` (`mariadb.sock`, `rethinkdb.sock`) and loopback listeners inside the supervisor so applications remain inside **100% airgapped `CLONE_NEWNET`** while accessing external database clusters:
  - **PostgreSQL v3 (`--upstream-postgres`, `PgWireFirewall`):** Enforces a strict frontend frame allowlist (`'Q'`, `'P'`, `'B'`, `'D'`, `'E'`, `'C'`, `'H'`, `'S'`, `'X'` - severing binary `'F'` `FunctionCall` fast-path and raw `COPY` smuggling frames with SQLSTATE `42501`), parses `'Q'` and `'P'` packets via `sqlparser` (`PostgreSqlDialect`) to block inline literals and unallowlisted AST fingerprints, caps `DataRow` (`'D'`) packets at `max_rows_per_query`, and severs on `CANARY_SECRET_*` honeytokens.
  - **MariaDB / MySQL v10 (`--upstream-mariadb`, `MariaDbWireFirewall`):** Strips `CLIENT_LOCAL_FILES` (`0x0080`) and `CLIENT_MULTI_STATEMENTS` (`0x00010000`) during `HandshakeV10`, parses `COM_QUERY` (`0x03`) and `COM_STMT_PREPARE` (`0x16`) via `MySqlDialect` (normalizing backticks and `?` placeholders, blocking inline literals, `mysql.*`/`information_schema`/`performance_schema`/`sys.*` catalogs, and `COM_BINLOG_DUMP` replication theft), **intercepts rogue external-DB `0xFB LOCAL INFILE` client file-read requests**, enforces `max_rows_per_query`, and trips on `CANARY_SECRET_*` rows.
  - **RethinkDB `V1_0` / NoSQL (`--upstream-rethinkdb`, `RethinkDbWireFirewall`):** Enforces `V1_0` (`0x34c2bdc3` SCRAM-SHA-256) handshakes (blocking `V0_1..V0_4` downgrades), inspects live ReQL JSON AST frames (`[token][len][json]`) to hard-block **`r.js()`** (server-side V8 RCE, `TermType 11`), **`r.http()`** (DB-side outbound SSRF, `TermType 153`), **`r.db("rethinkdb")`** system-catalog credential theft, and `DB_DROP`/`TABLE_DROP`/`RECONFIGURE`/`GRANT` DDL, enforces `[rethinkdb_policy]` `allowed_tables` + `.changes()` reactive changefeed policies, and scans documents & changefeed pushes for `CANARY_SECRET_*` honeytokens.
  - **External S3 Object Storage (`--upstream-s3`, [s3_gateway.rs](../crates/adamant-capsule/src/s3_gateway.rs)):** Exposes `s3.sock` / loopback HTTP with supervisor-side AWS SigV4 (`AWS4-HMAC-SHA256`) signing from `--secrets-file` (zero cloud keys in app RAM), enforces `[s3_policy]` `allowed_bucket` + `allowed_prefixes`, blocks `?acl`/`?policy`/`?cors`/`DeleteBucket`, runs outbound DLP prior to encryption, and seals objects with client-side `ChaCha20-Poly1305` (`ADMS3V1\0`, `bucket/key` AAD).
  - **External Redis / Valkey (`--upstream-redis`, [redis_firewall.rs](../crates/adamant-capsule/src/redis_firewall.rs)) & RabbitMQ (`--upstream-rabbitmq`, [rabbitmq_firewall.rs](../crates/adamant-capsule/src/rabbitmq_firewall.rs)):** `RedisWireFirewall` (`redis.sock`) injects supervisor `AUTH` over optional `rediss://` TLS 1.3, bans `EVAL`/`FUNCTION`/`MODULE`/`CONFIG`/`REPLICAOF`/`SLAVEOF`/`FLUSH*`/`ACL`/`KEYS`/`PSUBSCRIBE`, enforces `required_key_prefix`, and scans for canaries; `AmqpWireFirewall` (`rabbitmq.sock`) rewrites SASL `PLAIN` credentials over optional `amqps://` TLS 1.3, pins `allowed_vhost`, enforces exchange/queue allowlists, blocks `#`/`*` wildcard `Queue.Bind`s and `Delete`/`Purge`, and scans `Content-Body` frames for canaries.
- **Enterprise Production Runtime Capabilities ([ops_runtime.rs](../crates/adamant-capsule/src/ops_runtime.rs)):**
  - **Outbound SaaS Phantom Credentials:** Injects third-party `Authorization` / API-key headers from `--secrets-file` *after* L7 `[METHOD] https://domain/path` + DLP validation so the jailed app never holds live SaaS secrets (`sk_live_*`).
  - **Multi-Replica Horizontal Scaling:** Deterministic stateless SIV RFC 4122 `UUIDv4` BOLA handle sealing (`cluster_handle_secret_hex`) across replicas + shared cluster nonce anti-replay and `Idempotency-Key` coordination via `--upstream-redis --cluster-state-redis`.
  - **Verified Inbound Third-Party Webhooks (`[webhook_ingress]`):** Isolated `/webhooks/<provider>` gate enforcing constant-time `HMAC-SHA256` (`Stripe-Signature`, `X-Hub-Signature-256`, timestamped HMAC), skew windows, single-use replay caches, strict RFC 8259 JSON, and closed OpenAPI validation.
  - **Zero-Downtime Key Rotation, Dynamic Caller PKI & Supervisor Metrics:** Dual-key X25519 rollover (`previous_server_x25519_secret_key_hex`), live `SIGHUP` reload of `--trusted-callers-file` (`revoked_key_ids` + dynamic client onboarding), and zero-PII Prometheus counters (`--ops-metrics-listen` / `/v1/_ops/metrics`).
- **`Landlock` LSM, `seccomp-BPF` & Resource-Limit Confinement (`linux_cage.rs`):** Confines filesystem visibility strictly to the application bundle (read-only), minimal shared libraries, read-only `ipc_dir` (`egress.sock` and `egress-ca-bundle.pem` cannot be unlinked or overwritten by the caged app!), and its private `0700` state directory (`/bin/sh`, `/bin/bash`, `curl`, `wget`, `/etc/passwd`, `/home`, and `/root/.ssh` return `EACCES`). Installs a two-stage safe-Rust `seccomp-BPF` filter (`seccompiler`) blocking `os.fork()` fork-bombs (while preserving `CLONE_THREAD` runtime threads), nested `unshare`/`setns`, `io_uring`, `bpf`, `userfaultfd`, `ptrace`, and `keyctl`, alongside `RLIMIT_CORE=0`, `RLIMIT_FSIZE=64 MiB`, `RLIMIT_NOFILE<=512`, and `PR_SET_PDEATHSIG(SIGKILL)`.
- **Anti-Memory-Scraping, Zero-`argv` Key Vaulting & Exclusive Lock Hardening:** Loads private keys via `--secrets-file` (`LoadCredential=` in `systemd`, exposing `0` key bytes in `/proc/<pid>/cmdline`), enforces `umask(0077)`, `prctl(PR_SET_DUMPABLE, 0)` on both the key-vault supervisor and the `exec`'d runtime, leaves `UID 0` unmapped (`outer_uid -> outer_uid`) inside `CLONE_NEWUSER` so Linux `task_dump_owner()` assigns `/proc/<pid>/{mem,environ}` to `GLOBAL_ROOT_UID` (`0400 root:root`), and locks `capsule.lock` + SQLite (`PRAGMA locking_mode = EXCLUSIVE` + `flock(LOCK_EX | LOCK_NB)`).
- **Encrypted Local State Vault (`--encrypted-state-vault`, [encrypted_vault.rs](../crates/adamant-capsule/src/encrypted_vault.rs)):** When enabled (`--encrypted-state-vault /var/lib/<app>/state.vault.enc` + `--encrypted-vault-size-mb 64`), `adamant-capsule` enters `CLONE_NEWUSER | CLONE_NEWNS` (`MS_REC | MS_PRIVATE`) and mounts an isolated, `nosuid,nodev,noexec,mode=0700` **in-RAM `tmpfs`** over `--read-write-dir`. Before `execve`, `jail-exec` receives the 32-byte key over a one-shot `0600` `AF_UNIX` socket (`storage_vault_key_hex` in `server-secrets.toml` or `HKDF-SHA256` from `server_x25519_secret_key_hex`), authenticates and decrypts `state.vault.enc` (`ADMVLT01` `ChaCha20-Poly1305` with per-seal random 16-byte HKDF salt + `app_name` AAD) into the private `tmpfs`, **zeroizes the key in child RAM before `execve`**, and passes an `O_RDONLY` directory FD of the private `tmpfs` back to the `PR_SET_DUMPABLE=0` supervisor via `SCM_RIGHTS`. On the host filesystem, `--read-write-dir` remains **100% empty** (`0` plaintext SQLite/WAL/temp bytes ever touch SSD/NVMe, defeating even same-UID raw `open()+read()`, stolen disks, and VM snapshots; defending against a live malicious host `root` inspecting kernel RAM requires hardware Confidential VMs / TEEs such as AMD SEV-SNP or Intel TDX).

### 4.3 Deploying Behind SSL-Terminating Reverse Proxies & CDNs (Cloudflare, AWS CloudFront, Nginx)

A common enterprise topology places **Cloudflare, AWS CloudFront, an AWS ALB, or Nginx** in front of the application to terminate external SSL/TLS and forward requests over HTTP or internal TLS.

#### Why Traditional Apps Are Exposed Behind Edge SSL Termination: and Why ADAMANT Survives It Safely

In a conventional API, the instant Cloudflare, CloudFront, or Nginx terminates TLS and forwards plain HTTP, **the CDN edge itself - plus every VPC router, service-mesh sidecar, or packet tap between the proxy and the backend - sees raw cleartext JSON bodies, passwords, PII, and replayable `Bearer` tokens.**

Adamant was explicitly engineered so **transport TLS termination never exposes application data or weakens authentication**:
1. **End-to-End Application-Layer Payload Encryption (`ENC-004..010`):** Request and response bodies travel inside `application/vnd.adamant-envelope+json` (`X25519 + HKDF-SHA256 + ChaCha20-Poly1305`) sealed to keys held only by the caller and `adamant-capsule`. **Even Cloudflare, CloudFront, and Nginx only ever see opaque base64 ciphertext - never decrypted JSON.**
2. **Scheme-Independent Ed25519 Signatures (`PKI-001..012`):** `canonical_request_string` signs `METHOD + PATH_AND_QUERY + CONTENT_SHA256 + TIMESTAMP + NONCE + KEY_ID` (deliberately excluding the outer `https://` vs `http://` scheme). Edge SSL termination does **not** invalidate Ed25519 request or response signatures, while any 1-bit tampering or replay on the proxy-to-origin hop fails immediately (`401` / `409`).
3. **Zero Trust in Proxy Headers & Desync Immunity (`PROTO-001..010`):** `adamant-capsule` never trusts `X-Forwarded-For` / `X-Real-IP` for identity, rejects `X-Original-URL` / `X-Rewrite-URL` / `X-HTTP-Method-Override` (`400`), and neutralizes `CL.TE` / `CL.CL` HTTP/1.1 framing desyncs.

#### Topology Rule: Same-Host Loopback HTTP vs. Remote Edge-to-Origin Links
- **Same-Host Reverse Proxy (`Nginx` on the same Linux box -> `http://127.0.0.1:8443` `adamant-capsule`):** `100/100` compliant. Traffic never crosses a physical network wire in plain HTTP; bind `adamant-capsule --listen 127.0.0.1:8443` (`HOST-NET-002` verifies loopback-only binding) and point `adamant-api-audit` at the public `https://` URL.
- **Remote CDN / Load Balancer (`Cloudflare` or `AWS CloudFront` across the internet -> your Linux server):** Even though Adamant encrypts **bodies** and signs **messages**, a plain-HTTP hop over a remote network still exposes **URL paths, query parameters, `x-adamant-key-id`, and traffic timing metadata** in cleartext and risks direct-to-origin IP bypass. **Always use Origin TLS (`Full (Strict)` / `HTTPS Only`) + `nftables` origin-IP allowlisting** so *both* wire metadata (via TLS 1.3) and payload contents (via Adamant AEAD, hidden even from the CDN) remain encrypted.

#### Mandatory Proxy Settings (Cloudflare, AWS CloudFront & Nginx)

Because `adamant-capsule` signs the exact SHA-256 digest of every response body (`x-adamant-server-content-sha256` + `x-adamant-server-signature`) and every request signs `PATH_AND_QUERY` + `x-adamant-content-sha256`, **proxies must never mutate body bytes, strip query strings, or drop `x-adamant-*` / `Idempotency-Key` headers**:

1. **Cloudflare Requirements:**
   - **SSL/TLS Mode:** Set to **`Full (Strict)`** (minimum TLS 1.3; **never** *Flexible* plain HTTP) and enable **Authenticated Origin Pulls (mTLS)**. Lock host `nftables` (`adamant-strip`) on `:443`/`:8443` strictly to Cloudflare IPv4/IPv6 CIDRs to prevent direct-to-origin IP bypass.
   - **Zero Body Mutation (Cache & Compression Rules):** Create a Rule matching `/v1/*` (or `Content-Type` `application/vnd.adamant-envelope+json` & `application/problem+json`) with **Cache Eligibility: Bypass Cache**, **Auto-Minify: Off**, **Email Obfuscation: Off**, **Rocket Loader: Off**, and **Compression: Passthrough / Off** so Cloudflare does not re-encode signed response bytes before the client verifies `x-adamant-server-signature`.
   - **Header & URL Integrity:** Do not enable URL Normalization rules that rewrite query-parameter order, and do not add Transform Rules injecting `X-Original-URL`, `X-Rewrite-URL`, or `X-HTTP-Method-Override`.

2. **AWS CloudFront Requirements:**
   - **Viewer & Origin Protocol Policy:** Set Viewer Protocol Policy to **`HTTPS Only`** (`TLSv1.2_2021`+) and Origin Protocol Policy to **`HTTPS Only`**. Restrict origin ingress in Security Groups / `nftables` strictly to the **AWS Managed Prefix List `com.amazonaws.global.cloudfront.origin-facing`** (or use CloudFront VPC Origins).
   - **Cache Policy & Automatic Compression:** Attach Managed Cache Policy **`CachingDisabled`** (`4135ea2d-6df8-44a3-9df3-4b5a84be39ad`) and set **`Compress objects automatically = No` (`Compress: false`)** on API cache behaviors so CloudFront never alters signed `application/vnd.adamant-envelope+json` bytes via edge Gzip/Brotli re-compression.
   - **Origin Request Policy:** Forward **All Query Strings** (`QueryStringsConfig: all`) and explicitly allowlist headers: `x-adamant-key-id`, `x-adamant-timestamp`, `x-adamant-nonce`, `x-adamant-content-sha256`, `x-adamant-signature`, `idempotency-key`, and `content-type` (or use `AllViewerExceptHostHeader`).
   - **Response Headers Policy:** Pass through origin `x-adamant-server-*`, `Strict-Transport-Security`, `Cache-Control`, `Content-Security-Policy`, `Cross-Origin-Resource-Policy`, and `RateLimit-*` headers without overriding.

3. **Nginx Reverse Proxy Requirements (Same-Host TLS Terminator -> Loopback `adamant-capsule`):**
   *(Note: All Adamant headers deliberately use hyphens `x-adamant-*` rather than underscores so Nginx never drops them under default `underscores_in_headers off;`.)*
   ```nginx
   server {
       listen 443 ssl http2;
       server_name api.example.com;

       ssl_protocols TLSv1.3;
       ssl_prefer_server_ciphers off;

       # Match adamant.toml max_request_body_bytes (16 KiB) at the edge
       client_max_body_size 16k;

       # CRITICAL: Never mutate or re-compress Ed25519-signed AEAD envelope bytes!
       gzip off;
       gunzip off;

       location / {
           # adamant-capsule bound strictly to loopback (--listen 127.0.0.1:8443)
           proxy_pass http://127.0.0.1:8443;
           proxy_http_version 1.1;
           proxy_set_header Host $host;
           proxy_set_header Connection "";

           # Buffer full request before forwarding to prevent CL.TE chunked desyncs
           proxy_request_buffering on;
           proxy_buffering on;
           proxy_pass_request_headers on;

           # Do NOT inject X-Original-URL, X-Rewrite-URL, or X-HTTP-Method-Override
       }
   }
   ```

---

## 5. Security Categories & Complete Line-Item Audit Checks

Adamant executes **215 deterministic, zero-overlap checks** split cleanly across **two completely separate `0–100` scoring engines** (`10,000` basis points = `100.00` points each):

### 5.1 Suite A: Standalone API Security Score (`adamant-api-audit`: `127` Checks across `13` Pillars = `100.00` Pts)

Full line-item catalog with every rule ID, CWE, basis-point weight, Critical Gate flag, and probe mechanics: **[`docs/API_AUDIT_RULE_CATALOG.md`](API_AUDIT_RULE_CATALOG.md)**.

| Pillar | API Secure-by-Design Category | Checks | Weight | Representative Checks & Rule IDs |
| :---: | :--- | :---: | :---: | :--- |
| **1** | **PKI Request/Response Identity & Replay Immunity** | `12` | `12.00` | `PKI-001..012`: Mandatory Ed25519 signatures, Bearer/JWT/API-key/query-token bans, unknown key ID rejection, body/method/query tamper detection, `+-60s` clock skew, single-use nonce replay rejection (`409`), Ed25519 signed server responses |
| **2** | **End-to-End Payload Confidentiality (AEAD Envelopes)** | `10` | `9.50` | `ENC-001..010`: Mandatory `application/vnd.adamant-envelope+json`, ephemeral X25519 ECDH per message, Poly1305 ciphertext/tag/nonce tamper rejection, cross-endpoint & cross-status AAD binding, zero cipher agility |
| **3** | **Fine-Grained RBAC, BOLA, BFLA & Tenant Isolation** | `10` | `10.50` | `RBAC-001..010`: Default-deny scopes, opaque UUIDv4 object handles, cross-tenant BOLA read/write isolation, constant-shape `404` anti-enumeration, BFLA admin gate, mass-assignment (`role`/`tenant_id`) rejection, collection row isolation |
| **4** | **HTTP Desync, Smuggling & Proxy/Agentic Spoofing** | `12` | `8.25` | `PROTO-001..012`: Raw TCP `CL.TE` & `CL.CL` smuggling probes, `X-Original-URL` & `X-HTTP-Method-Override` bans, CRLF header reflection ban, duplicate query key (HPP) rejection, `Upgrade` smuggling ban, `X-Agent-Tool`/`X-MCP-Delegate` confused-deputy header ban, `?callback_url=`/`X-Webhook-Callback` ban |
| **5** | **Path Traversal, Contract Provenance & Shadow Surface** | `11` | `7.25` | `PATH-001..011`: `../`, `%2e%2e`, double-encoded `%252e`, `%5c` backslash, `%00` null byte, `;admin=true` matrix param, `//` path confusion, `/_debug` & `/actuator` closure, `/.env` & `/.git/HEAD` closure, public `/swagger.json` & `/graphql` closure, canonical `openapi_sha256` provenance pin |
| **6** | **Deserialization, XXE, Unicode/Prompt & Parser Safety** | `12` | `8.25` | `PARSE-001..012`: XML/XXE (`415`), Java/pickle/YAML binary serialization ban, RFC 8259 duplicate JSON key rejection, `__proto__`/`constructor`/`prototype` ban, trailing multi-root JSON ban, unpaired UTF-16 `\uD800` ban, Unicode BiDi (`U+202E`), Plane-14 invisible tags (`U+E0000..U+E007F`), zero-width joiners/variation selectors (`U+200B`/`U+2060`), `i64` overflow safety |
| **7** | **Multi-Engine Injection Surface Elimination** | `10` | `7.50` | `INJ-001..010`: Static closed OpenAPI contract, runtime undeclared property rejection, `minLength`/`maxLength`/closed `enum` bounds, SQL quote/comment parameterization + live SQL AST verification, NoSQL `$ne`/`$gt`, SSTI `{{7*7}}`, OS shell metacharacters, CRLF log injection |
| **8** | **Payload Budgets, Pagination, Compression & Anti-DoS** | `9` | `7.50` | `DOS-001..009`: Request byte ceiling (`413`), JSON object & array nesting depth ceilings, JSON object key-count ceiling, `?limit=` pagination bounds (`0`, `-10`, `100000`), response byte ceiling, `Content-Encoding` zip-bomb ban, `RateLimit-*` headers |
| **9** | **Zero-Leakage DLP, Closed Output DTOs & Error Hygiene** | `11` | `8.00` | `DLP-001..011`: Collection & mutation output DTO projection, zero credential/hash/token/canary regex matches, zero `system_prompt` / `chain_of_thought` / `embedding_vector` / `model_api_key` leakage, RFC 9457 `application/problem+json` with UUID `trace_id`, zero stack traces / SQL errors / parser type leaks, banner suppression |
| **10** | **Idempotency, Race Safety & Hash-Chained Audit Integrity** | `8` | `6.75` | `IDEM-001..008`: Mandatory `Idempotency-Key` (`428`), key entropy/length bounds (`8..=128`), deterministic retry replay, SHA-256 payload binding (`409` on altered body), cross-tenant cache isolation, parallel concurrent `TOCTOU` double-submit race lock, zero ambient cookie/CSRF auth, monotonic `SHA-256` `x-adamant-audit-chain` progression |
| **11** | **SSRF, Pinned Egress & Local-File-Inclusion Boundary** | `6` | `4.50` | `SSRF-001..006`: Default-deny pinned TLS FQDN / L7 HTTPS URL egress policy (zero wildcards, `http://`, or raw IPs), unallowlisted external domain block, `169.254.169.254` cloud metadata block, loopback/RFC1918 lateral SSRF block, `/etc` & `/root/.ssh` LFI block |
| **12** | **HTTP Verb Hygiene, CORS & Browser/API Header Lockdown** | `6` | `4.00` | `HYG-001..006`: Strict HTTP verb allowlist (`405`), `TRACE` ban, wildcard & `Origin: null` CORS denial, `OPTIONS` mutation denial, `nosniff` + `CSP: default-src 'none'` + `X-Frame-Options: DENY` + `CORP: same-origin` + `Referrer-Policy: no-referrer` |
| **13** | **Halt-Free Resilience, Concurrency & Anti-Starvation** | `10` | `6.00` | `RES-001..010`: Slowloris partial-header stall isolation, Slow-POST stalled body isolation, `16x` parallel read-burst continuity, bounded `24`-nonce flood survival, multi-key concurrent idempotency contention, TCP mid-frame `RST` storm recovery, `6x` oversized `413` bomb recovery, corrupted ciphertext/JSON storm isolation, `6x` concurrent `500` fault-storm redaction, tail-latency & AEAD/Ed25519 continuity under noise |

### 5.2 Suite B: Standalone Linux Host Security Score (`adamant-host-audit`: `88` Checks across `10` Host Pillars = `100.00` Pts)

Full line-item catalog with every rule ID, CIS Ubuntu 24.04 / Linux KSPP reference, basis-point weight, and remediation: **[`docs/HOST_AUDIT_RULE_CATALOG.md`](HOST_AUDIT_RULE_CATALOG.md)**.

| Pillar | Linux Host Hardening Category | Checks | Weight | Representative Checks & Rule IDs |
| :---: | :--- | :---: | :---: | :--- |
| **1** | **Minimal Package Surface, Binary Provenance & Host SBOM** | `10` | `13.00` | `HOST-PKG-001..010`: Zero compilers (`gcc`/`clang`/`make`), zero downloaders/scanners (`curl`/`wget`/`nc`/`nmap`/`socat`), zero debuggers (`gdb`/`strace`), zero unapproved runtimes, zero bloat (`snapd`), exact transitive `dpkg` closure, `SHA-256` binary allowlist ledger, `SPDX-2.3` host SBOM |
| **2** | **Active Process, Runtime & Memory Hygiene** | `8` | `11.00` | `HOST-PROC-001..008`: Only allowlisted daemons in `/proc`, non-root app UID, zero `(deleted)` binaries, zero `/tmp` or `/dev/shm` execution, `PR_SET_NO_NEW_PRIVS=1` & `Seccomp=2`, zero Linux capabilities, zero secrets or `LD_PRELOAD` in `/proc/<pid>/environ` |
| **3** | **Listening Ports, Sockets & Container/K8s Escape Surface** | `8` | `10.00` | `HOST-PORT-001..008`: Only capsule port open externally, internal app port bound strictly to `127.0.0.1`/`::1` or `AF_UNIX`, zero unauthorized TCP/UDP listeners, zero raw/`AF_PACKET` sockets, zero `docker.sock`/`crio.sock`, headless SSH strip, zero ambient K8s `serviceaccount/token` or `10250`/`6443` kubelet ports |
| **4** | **Default-Deny Outbound Egress, Cloud IMDS & `nftables`** | `9` | `10.00` | `HOST-NET-001..009`: Zero live unauthorized external connections, `nftables` default-drop `input`, `forward`, **and `output` egress chains**, stateful invalid-packet drops, DNS `:53` locked, clean `0644` `/etc/hosts` & `/etc/resolv.conf`, IPv4/IPv6 forwarding disabled, explicit `169.254.169.254` & `fd00:ec2::254` cloud IMDS drops |
| **5** | **Kernel Self-Protection (KSPP) & Network `sysctl`s** | `12` | `11.00` | `HOST-KERN-001..012`: `randomize_va_space=2`, `kptr_restrict=2`, `dmesg_restrict=1`, `yama.ptrace_scope>=2`, `unprivileged_bpf_disabled=1`, `perf_event_paranoid>=3`, `kexec_load_disabled=1` + `sysrq=0`, `unprivileged_userfaultfd=0` + `mmap_min_addr>=65536`, `suid_dumpable=0`, symlink/hardlink/FIFO `TOCTOU` guards, `tcp_syncookies=1` + `rp_filter=1`, ICMP redirect & source-route ban |
| **6** | **Kernel Modules, Boot LSMs & Dynamic Linker Integrity** | `7` | `7.00` | `HOST-MOD-001..007`: Blacklisted exotic network protocols (`dccp`/`sctp`/`rds`/`tipc`), legacy filesystems, DMA/USB storage (`firewire`/`thunderbolt`/`usb-storage`), Bluetooth/Wi-Fi, zero loaded blacklisted modules in `/proc/modules`, absent `/etc/ld.so.preload`, active `Landlock`+`Yama`+`AppArmor` LSM stack |
| **7** | **Filesystem Mounts, Swap-Off, `SUID`/`SGID` & Modes** | `11` | `12.00` | `HOST-FS-001..011`: `/tmp`, `/var/tmp`, and `/dev/shm` mounted `nosuid,nodev,noexec`, `/proc` mounted `hidepid=invisible`, `0644`/`0640` `/etc/passwd` & `/etc/shadow`, zero unauthorized `SUID`/`SGID` binaries, zero world-writable app files, sticky bit `1777`, zero `.rhosts`/exposed SSH keys, `UMASK 077`, cleartext disk swap disabled in `/proc/swaps` & `/etc/fstab` |
| **8** | **Identity, PAM, SSH & System-Wide TLS 1.3 Crypto Floor** | `9` | `10.00` | `HOST-AUTH-001..009`: `root` is sole `UID 0`, zero empty shadow passwords, `nologin` on service accounts, zero `NOPASSWD` sudoers, `pam_wheel.so` + `hard core 0`, `sshd` absent or key-only non-root `curve25519`/`chacha20-poly1305`, system-wide OpenSSL `MinProtocol = TLSv1.3` & `@SECLEVEL=2` floor |
| **9** | **Persistence Surface, Audit Logging & Monotonic Time** | `5` | `6.00` | `HOST-PERSIST-001..005`: Zero user crontabs or `/tmp` cron scripts, masked discovery/bloat `systemd` units, zero world-writable or `/tmp`-backed `.service` units, persistent compressed `journald`, monotonic NTP (`timesyncd`) for PKI anti-replay timestamps |
| **10** | **`systemd` Service Kernel Sandbox & cgroup v2 Quotas** | `9` | `10.00` | `HOST-SVC-001..009`: Workload supervised via `adamant-capsule run`, `DynamicUser=yes` + `NoNewPrivileges=yes` + `UMask=0077`, `ProtectSystem=strict` + `ProtectHome=yes` + `PrivateTmp/Devices=yes`, `ProtectKernel*` + `ProtectProc=invisible`, empty `CapabilityBoundingSet=`, `SystemCallFilter=@system-service`, `RestrictAddressFamilies`, `MemoryDenyWriteExecute=yes`, cgroup v2 `MemoryMax`/`MemorySwapMax=0`/`TasksMax`/`LimitFSIZE` quotas |

---

## 6. `adamant-scaffold` & `adamant-web-core`: "My-Way-or-the-Highway" Boilerplate Generator

Most web frameworks pride themselves on flexibility - offering ten ways to authenticate, five ways to query a database, optional validation decorators, and raw escape hatches. That flexibility is precisely why developers ship vulnerabilities.

`adamant-scaffold` ([crates/adamant-scaffold](../crates/adamant-scaffold/src/lib.rs)) and `adamant-web-core` ([crates/adamant-web-core](../crates/adamant-web-core/src/lib.rs)) enforce a **"My-Way-or-the-Highway" Secure-by-Design Architecture** across **8 modern greenfield backend languages** (deliberately refusing to scaffold legacy C-interpreter stacks such as PHP or CRuby for brand-new applications - `php` and `ruby` `RuntimePreset`s exist strictly in `adamant-capsule` and `adamant-strip` to contain legacy brownfield estates):
- **Native / AOT (`RuntimePreset::StaticNative`):** **Rust** (`adamant-web-core` + `#![forbid(unsafe_code)]`), **Go 1.23+** (`CGO_ENABLED=0` static binary + `DisallowUnknownFields`), and **C# 13 / .NET 9** (`<PublishAot>true</PublishAot>` + `<AllowUnsafeBlocks>false</AllowUnsafeBlocks>` + `JsonUnmappedMemberHandling.Disallow`).
- **Managed VM & JIT (`Nodejs`, `Jvm`, `Beam`):** **TypeScript on Node.js 24+** (`--disable-proto=delete`, zero `npm` runtime dependencies), **Java 21+ / Quarkus 3.15** (GraalVM Native + `ArchUnit`), **Kotlin 2.1 / Ktor 3** (`kotlinx.serialization` `ignoreUnknownKeys = false` + `ArchUnit`), and **Elixir 1.17+ / OTP BEAM** (`Plug`/`Bandit` compile-time scope macro + `ERL_CRASH_DUMP=/dev/null`).
- **AI / Data Services (`Python`):** **Python 3.11+** (zero-pip stdlib + `ast` gate + `PR_SET_DUMPABLE=0`).

There is **only one permitted way** to define a route, authenticate a caller, query SQL or NoSQL stores, push reactive UI events, and return a response:

### 6.1 How Database Queries Must Be Done (Structural Elimination of SQL Injection & Data Leaks)

1. **Raw SQL Strings Cannot Execute (`ParameterizedSql` Newtype):**
   - Database execution APIs (`execute_write`, `query_all`) **refuse raw strings at the type level**. They accept **only** a `ParameterizedSql` handle constructed via `prepare_sql(...)`.
   - `ParameterizedSql::prepare(...)` parses and inspects the SQL statement at startup:
     - **Any inline single quote (`'`), double quote (`"`), string interpolation (`format!`, JS template literal `` `SELECT ... ${x}` ``, Python `f"SELECT ..."`), or unparameterized literal immediately fails validation** before the server can boot.
     - Only explicit positional placeholders (`$1, $2` / `?`) are accepted, and the statement's canonical PostgreSQL AST fingerprint must be registered in `adamant.toml` `[sql_policy.allowed_ast_fingerprints]`.
2. **Mandatory Tenant-Scoped Queries & Opaque UUIDv4 Primary Keys:**
   - Every tenant-owned table uses CSPRNG `UUIDv4` identifiers (`id TEXT PRIMARY KEY`) - never sequential integers - and every `SELECT`/`UPDATE`/`DELETE` binds `WHERE id = ? AND owner_id = ?` directly from `VerifiedCaller.subject` (derived cryptographically from the caller's verified Ed25519 key, never from a request body or URL parameter).
3. **Zero-Leak Output DTO Projection (`SELECT` Column Explicitness + Closed Schema Projection):**
   - `SELECT *` is prohibited. Queries select explicit columns only, and responses serialize exclusively through closed DTO structs (`#[serde(deny_unknown_fields)]` / `additionalProperties: false`) projected through `openapi.json` - making accidental leakage of internal columns (`password_hash`, `api_secret`, `tenant_internal`) impossible.
4. **Exclusive On-Disk Locking & Secure Deletion (SQLite / Local Persistence):**
   - Generated local stores enforce `os.umask(0o077)`, `0700` state directories, `0600` database files, exclusive kernel `flock(LOCK_EX | LOCK_NB)`, `PRAGMA foreign_keys = ON`, `PRAGMA secure_delete = ON` (zeroing deleted pages on disk), and `PRAGMA locking_mode = EXCLUSIVE`.

### 6.2 Single-Pattern Authentication, API Paradigm, Configurable Feature Modules & CI Static Verification (`verify-source`)

- **Why Adamant Enforces Closed-OpenAPI REST + AEAD-Encrypted Event Streams Over Ad-Hoc GraphQL (`PRE-NO-GRAPHQL`):**
  1. **Eliminates Exponential Resolver DoS:** GraphQL lets callers compose arbitrary nested/aliased subgraphs (`O(branch^depth)` amplification), whereas closed REST endpoints execute a bounded `O(1)` set of allowlisted `ParameterizedSql` ASTs.
  2. **Preserves Method/Path-Bound PKI RBAC & Single-Op Idempotency:** GraphQL tunnels reads and mutations alike through `POST /graphql`, defeating HTTP verb/path signature semantics and per-mutation `Idempotency-Key` payload binding.
  3. **Eliminates Schema Introspection & Over-Selection Leaks:** GraphQL introspection and dynamic field selection conflict with fixed closed Output DTO DLP projection (`additionalProperties: false`).
  4. **End-to-End Encrypted Reactive UI Push (`GET /v1/events/stream`):** Instead of unencrypted WebSockets or GraphQL subscriptions, reactive UIs poll or stream `GET /v1/events/stream?after_seq=N&limit=50`, where every event batch is Ed25519-signed, X25519+ChaCha20-Poly1305 AEAD-encrypted, and strictly filtered to `VerifiedCaller.subject`.
- **Normalized SQL + Transactional Outbox / Message Broker + Typed Tenant-Keyed NoSQL KV:**
  - `--sql <sqlite|postgres>` keeps normalized relational data in ACID SQL under `ParameterizedSql`.
  - `--broker <none|in-memory|nats-jetstream|redis-streams|kafka>` pairs an ACID SQL **Transactional Outbox** (`outbox_events`) with broker fanout so reactive UI streams never drop or spoof events.
  - `--nosql <none|redis-kv|dynamodb-doc>` generates `SafeNoSqlKvStore`, which exposes **only** typed `(tenant_subject, UUID)` lookups and writes - banning free-form filter maps (`$ne`, `$gt`, `$where`) so NoSQL injection (`CWE-943`) cannot compile.
- **8 Configurable Production Feature Modules (`--preset minimal|reactive-api|enterprise-full` + `--features ...`):**
  1. `reactive-events` - Transactional SQL Outbox + Event Broker + `GET /v1/events/stream` (`events:subscribe`).
  2. `nosql-kv` - Typed `(tenant_subject, UUID)` NoSQL projection store + `POST /v1/projections` & `GET /v1/projections/{id}`.
  3. `cache-ratelimit` - Tenant-isolated cache-aside + token-bucket rate limiter.
  4. `object-storage` - Malware-safe upload-ticket metadata vault (`POST /v1/files/upload-ticket`) pinning MIME enum (`application/pdf`, `image/png`, `image/jpeg`, `text/csv`), `<= 10 MiB` size, and `SHA-256` digest + L7 Outbound HTTPS DPI rule `PUT https://storage-vault.internal/uploads/`.
  5. `audit-trail` - Tamper-evident `SHA-256` hash-chained `security_audit_log` ledger + `GET /v1/admin/audit-chain`.
  6. `background-jobs` - Durable SQL-backed asynchronous job queue (`job_queue`) with bounded retries and zero OS shell execution.
  7. `outbound-client` - Capsule L7-DPI-pinned `SafeExternalHttpsClient` enforcing `OWASP API10:2023` byte & JSON limits (`POST https://partner-api.internal/v1/`).
  8. `observability` - DLP-scrubbed structured JSON telemetry + PKI-scoped `GET /v1/admin/health` (`admin:manage`).
- **8-Language Static Conformance Enforcer (`adamant-scaffold verify-source`):** Runs in CI to fail builds immediately if any developer downgrades `adamant.toml` crypto flags, introduces a `/graphql` route (`PRE-NO-GRAPHQL`), opens an OpenAPI schema, or introduces language-specific escape hatches across Rust, TypeScript, Python (`ast`), Java/Quarkus (`ArchUnit`), Go, C#/.NET AOT, Kotlin (`ArchUnit`), or Elixir/OTP (`SecureRouter` compile-time scope macro).

---

## 7. Empirical Verification & Test Suite Proof

Every claim in Adamant is backed by **24 automated workspace integration tests** (`cargo test --workspace`) and **three standalone verification binaries** that spin up real servers, real SQLite databases, real PostgreSQL v3 wire streams, and real Linux kernel namespaces:

### 7.1 Proof 1: Live 3-Tier SQLite Benchmark (`cargo run --bin adamant-sqlite-bench`)
Tests three real SQLite-backed HTTP servers against all **127 live wire-level checks** in `adamant-api-audit`:
1. **`adamant-scaffold` Boilerplate inside `adamant-capsule`:** Scores **`100 / 100 [PLATINUM]`** (`127/127` checks passed, `10,000 / 10,000` bps), persisting real parameterized rows (including apostrophe/comment torture strings like `O'Reilly's "Quoted" Diagnostic -- Q4 /*Note*/`) inside a zero-route `CLONE_NEWNET` + `Landlock` + `seccomp-BPF` cage.
2. **Terribly Insecure SQLite API (`terrible_sqlite_api.rs`):** Scores **`0 / 100 [FAIL  - CRITICAL DEFECT CEILING <= 49]`** (`0/127` checks passed, `20` Critical Gate breaches).
3. **"Traditionally Secure" OWASP-Compliant SQLite API (`traditional_sqlite_api.rs`):** Scores **`56 / 100 [BRONZE  - COMPROMISED DESIGN]`** (`72/127` checks passed, `0` Critical Gate breaches) - proving that an app with parameterized SQL, RBAC, UUID BOLA checks, and OWASP headers still fails zero-compromise standards when it relies on static Bearer tokens, plaintext JSON, unsigned responses, unpinned contracts, missing hash-chained audit ledgers, and unsandboxed execution.

### 7.2 Proof 2: Riskiest `0/100` Legacy APIs Secured Externally by `adamant-capsule` + Optional Fail-to-Start Pre-Flight Gate
In [capsule_verification.rs](../crates/adamant-capsule/tests/capsule_verification.rs) (`unmodified_flawed_api_wrapped_in_adamant_capsule_scores_100_out_of_100`, `optional_preflight_self_audit_secures_riskiest_apps_and_aborts_when_below_threshold`, and `capsule_blocks_undeclared_query_params_http_urls_and_port_hopping`):
- Boots the unmodified `0/100` vulnerable legacy server (`flawed_api`), places `adamant-capsule` in front of it, and executes all **127 checks** of `adamant-api-audit` - achieving **`100 / 100 [PLATINUM]`** with zero code changes to the legacy server; proves that wrapping even the raw string-concatenated in-process SQLite `terrible_sqlite_api` (`0/100`, `20` Critical Breaches unwrapped) with `shield_inprocess_sql = true` (`--shield-inprocess-sql`) blocks live SQL literal-breakout exfiltration attempts at Gate 8 (`422`) and eliminates **`20 / 20` Critical Breaches** (**`99 / 100 [GOLD]`**, `0` leaks, `0` BOLA/auth bypasses); proves `PgWireFirewall` blocks inline SQL literals and severs seeded `CANARY_DB_HONEYTOKEN_9` dumps mid-stream; and proves optional `--self-audit-min-score` aborts startup before binding `--listen` whenever a contract downgrade or unshielded internal app fault drops the score below threshold.

### 7.3 Proof 3: 8-Language Greenfield, MariaDB + RethinkDB & Configurable `reactive-api` Boilerplate Conformance (`scaffold_e2e.rs`)
In [scaffold_e2e.rs](../crates/adamant-scaffold/tests/scaffold_e2e.rs):
- Generates **all 8 modern greenfield languages** (`rust`, `typescript`, `python`, `java-quarkus`, `go`, `csharp-dotnet`, `kotlin`, `elixir`) under both `--preset enterprise-full` and `--sql mariadb --nosql rethinkdb --broker rethinkdb-changefeeds --preset reactive-api`, verifies `0` violations in `verify-source`, proves injected SQL-interpolation, `r.js()`/`r.http()` (`REQL-NO-JS-HTTP`), shell, `unsafe`, `/graphql`, tampered-hash, and floating-dep violations are caught, and boots live **`reactive-api`** workloads inside `adamant-capsule` to prove **`100 / 100 [PLATINUM]`** across all 127 API checks.

### 7.4 Proof 4: `32 / 32` Live Adversarial Exfiltration, Shared-SaaS L7 DPI, Host & Ring-0 Kernel Torture Simulations (`cargo run --bin adamant-rogue-sim`)
In [rogue_containment_simulations.rs](../crates/adamant-benchmarks/tests/rogue_containment_simulations.rs) and [capsule_verification.rs](../crates/adamant-capsule/tests/capsule_verification.rs):
- **Suite 1 (7 Inside-Out Network & SNI Encrypted Exfiltration Attacks):** Proves `0` unauthorized ciphertext bytes reach upstream across (1.1) HTTPS `CONNECT` to unwhitelisted C2 domains, (1.2) lookalike suffix-spoofed URLs, (1.3) **TLS Domain Fronting** (`CONNECT kms.internal.corp` + inner TLS SNI `exfil.attacker.invalid`), (1.4) **raw custom ChaCha/AES ciphertext** tunnelled inside whitelisted `CONNECT`, (1.5) SNI-stripped & IP-literal TLS `ClientHello`, (1.6) direct raw IPv4/IPv6 sockets (`CLONE_NEWNET`), and (1.7) encrypted UDP `:53` DNS tunneling (`CLONE_NEWNET`).
- **Suite 2 (8 Outside-In Attacks from a Rogue Process on the Same Linux Host):** Proves 100% containment against (2.1) host internal port scans (`0` inner TCP ports) & unsigned public gate calls (`401`), (2.2) direct local `AF_UNIX` `app.sock` connections with forged `x-adamant-role: admin` (blocked by kernel `SO_PEERCRED`), (2.3) `/proc/<pid>/mem` RAM dumps & `ptrace(PTRACE_ATTACH)` key extraction, (2.4) `/proc/<pid>/environ` token scraping (`0400 root:root`), (2.5) `capsule.lock` & `app.sqlite3.lock` `flock` hijacking, (2.6) live on-disk SQLite `SELECT *` theft (`PRAGMA locking_mode = EXCLUSIVE`), (2.7) cross-UID filesystem probing (`0700`/`0600`), and (2.8) **same-UID raw `open()+read()` on SQLite disk & host mount table** (blocked by private `CLONE_NEWNS` RAM `tmpfs` + `ChaCha20-Poly1305` `state.vault.enc` sealing with `0` plaintext bytes on disk).
- **Suite 3 (4 Shared-Cloud / SaaS L7 Outbound HTTPS Break-and-Inspect DPI Simulations):** Proves live TLS 1.3 interception via `adamant-capsule`'s ephemeral per-boot in-memory Root CA blocks (3.1) "Living off Trusted Sites" attacker webhook/bucket URLs on an allowlisted SaaS domain (`POST https://hooks.slack.com/services/T_HACKER/*` -> `403`, `0` upstream hits), (3.2) unauthorized HTTP verbs (`DELETE` -> `403`), (3.3) outbound `CANARY_SECRET_*` DLP leaks inside encrypted HTTPS `POST` bodies (`403`, `0` upstream hits), and (3.4) compromised third-party vendor responses returning `__proto__` JSON pollution or `302` cloud-metadata redirects (`502`, `OWASP API10:2023`).
- **Suite 4 (13 Capsule Supervisor, Multi-Service Wire-Smuggling & Ring-0 Kernel Torture Simulations):** Proves `adamant-capsule` itself survives worst-case attacks from inside and outside: (4.1) `4 MiB` infinite response OOM bomb over `app.sock` severed pre-buffer, (4.2) `40`-deep nested JSON / prototype-polluted upstream response blocked, (4.3) PostgreSQL v3 binary `FunctionCall` (`'F'`) fast-path wire smuggling severed with SQLSTATE `42501`, (4.4) Landlock read-only `ipc_dir` blocks `unlink(egress.sock)` & CA bundle overwrites while reassembling `>5 KiB` fragmented post-quantum TLS `ClientHello`s, (4.5) two-stage `seccomp-BPF` blocks `os.fork()` fork-bombs & nested `unshare(CLONE_NEWUSER)` while allowing normal threads, (4.6) `seccomp-BPF` blocks `io_uring`/`bpf`/`keyctl` and `RLIMIT_FSIZE` blocks `>64 MiB` disk-fill bombs, (4.7) `--secrets-file` leaves `0` private key characters in `/proc/<supervisor_pid>/cmdline`, (4.8) `MariaDbWireFirewall` blocks rogue external-DB `0xFB LOCAL INFILE /etc/passwd` file theft & `mysql.user` catalog dumps, (4.9) `RethinkDbWireFirewall` blocks ReQL `r.js()` server-side V8 RCE, `r.http()` DB-side SSRF, `r.db("rethinkdb")` catalog access, and `V0_4` handshake downgrades, (4.10) `S3WireGateway` blocks rogue bucket uploads, `?acl` hijacks, canary leaks, and cross-path ciphertext swaps, (4.11) `RedisWireFirewall` blocks `EVAL` Lua RCE, `REPLICAOF` exfiltration, `CONFIG SET`, and cross-prefix reads, (4.12) `AmqpWireFirewall` blocks `#` wildcard wiretap `Queue.Bind`s and unauthorized RabbitMQ `vhost`s, and (4.13) multi-replica SIV BOLA forgery, forged Stripe webhook HMACs, and live-revoked caller Ed25519 keys fail closed.

### 7.5 Proof 5: Ubuntu 24.04 Host Stripping `0/100 -> 100/100` (`host_tdd_verification.rs`)
In [host_tdd_verification.rs](../crates/adamant-host-audit/tests/host_tdd_verification.rs):
- Audits an unhardened stock Ubuntu 24.04 LTS rootfs across all **88 Linux Host checks** (`0 / 100 [FAIL]`), executes `adamant-strip` driven by `adamant.toml` to compute transitive `dpkg` closure and apply `nftables` (including cloud IMDS drops) + KSPP `sysctl` + `modprobe` + swap-off + LSM/TLS-1.3/binary-hash/SPDX-2.3-SBOM + mount + PAM/SSH + cgroup-v2 `systemd` hardening, and re-audits to achieve **`100 / 100 [PLATINUM]`** (`88/88` checks passed), plus runs a live read-only `/proc` smoke test on the real Linux kernel.

### 7.6 Proof 6: Forensic Kill-Chain Evaluation Against 10 Major Global Cyber Attacks (2024–2026)
In **[`docs/CASE_STUDIES.md`](CASE_STUDIES.md)**:
- Evaluates 10 defining global breaches and CISA KEV zero-day waves from **2024–2026** step-by-step against `adamant-capsule` and `adamant-strip`:
  - **Prevented at Ingress (Pre-Execution):** *React2Shell* (`CVE-2025-55182` Flight deserialization/prototype-pollution RCE), *Next.js Middleware Bypass* (`CVE-2025-29927` `x-middleware-subrequest` header spoofing), *Langflow AI RCE* (`CVE-2025-3248`), *Cleo MFT* (`CVE-2024-50623` / `CVE-2024-55956`) & *MOVEit* (`CVE-2023-34362`), *Salesloft Drift OAuth (`UNC6395`) & Snowflake (`UNC5537`) static bearer/token replay & ticket secret harvesting*, and *Dell 49M-record BOLA enumeration*.
  - **Contained Post-Compromise (`0` Secrets Harvested, `0` Bytes Exfiltrated):** *LiteLLM PyPI `.pth` startup backdoor* (`litellm 1.82.7/1.82.8 & 1.107.0`, `>153 GB` leaked globally) and the *Shai-Hulud / CHAINDROP self-propagating `npm` worm & `Rspack` hijack* on server runtimes.
  - **Neutralized at Host / Memory Layer & Honest Scope Boundaries:** *XZ Utils `sshd` backdoor* (`CVE-2024-3094`, eliminated by `adamant-strip` zero-SSH default) and *`tj-actions/changed-files`* (`CVE-2025-30066` `/proc/mem` scraping, blocked by `PR_SET_DUMPABLE=0`), alongside an explicit analysis of out-of-scope vectors (client-browser `@latest` CDN scripts like *Lottie Player*, human helpdesk vishing like *Scattered Spider*, and closed-source VPN hardware appliances like *Ivanti Connect Secure* - where Adamant's internal Ed25519+AEAD Zero-Trust posture still blocks post-VPN lateral movement into backend APIs).

---

## 8. Complete User Manual & Step-by-Step Operational Playbooks

### 8.1 Prerequisites & Building the Security Suite

Requires **Linux** (kernel `>= 5.13` for `Landlock` LSM and unprivileged user/network namespaces) and **Rust stable (`>= 1.85`, Edition 2024)**.

```bash
# Build all 8 crates and CLI binaries (100% #![forbid(unsafe_code)])
cargo build --workspace --release

# Run the complete verification suite (19 integration tests + 14 live adversarial simulations)
cargo test --workspace
cargo run --bin adamant-rogue-sim
```

### 8.2 Playbook A: Generate a New "My-Way-or-the-Highway" Secure API (`adamant-scaffold`)

Generate a single-pattern, 100-point-ready API project in `rust`, `typescript`, `python`, or `java-quarkus`:

```bash
# 1. Generate project (automatically mints Ed25519 & X25519 keys, adamant.toml, closed openapi.json, and .gitignore)
cargo run --bin adamant-scaffold -- new \
  --lang python \
  --name payments-ledger \
  --out ./payments-ledger

# 2. Run static source & AST conformance verification (add this to CI!)
cargo run --bin adamant-scaffold -- verify-source --dir ./payments-ledger
```

Generated files inside `./payments-ledger`:
- `adamant.toml` - Security contract (PKI identities, byte/depth/page budgets, RBAC routes, allowed SQL AST fingerprints, allowed TLS egress domains/URLs).
- `server-secrets.toml` - Server Ed25519 signing key & X25519 decryption key (git-ignored; lives only in the `adamant-capsule` supervisor vault, never inside the sandboxed app!).
- `openapi.json` - Strictly closed OpenAPI 3.0 contract (`additionalProperties: false`, bounded strings/arrays, UUIDv4 IDs).
- `src/` - Prescriptive `ParameterizedSql` store + scoped route handlers (`@app.secure_route(..., scope=...)` / `SecureRouter`).

### 8.3 Playbook B: Wrap Any Existing or Generated API in the Security Sandbox (`adamant-capsule`)

`adamant-capsule` wraps **any** API executable (legacy or greenfield, in any language) behind the 11-stage inbound PKI/AEAD/OpenAPI/BOLA/DLP gate, zero-route `CLONE_NEWNET` + `Landlock` kernel cage, TLS `ClientHello` SNI egress allowlist, and optional PostgreSQL v3 SQL AST wire firewall:

1. **Whitelist ONLY required external TLS domains or exact `[METHOD] https://domain/path-prefix` L7 contracts in `adamant.toml`:**
   ```toml
   [egress_policy]
   default_deny = true
   allowed_domains = [
     # Mode 1 (Domain-only): Zero-CA SNI passthrough on TLS port 443
     "kms.internal.corp",
     # Mode 2 (Opt-in L7 HTTPS Break-and-Inspect DPI): Ephemeral in-memory CA + exact verb/path + outbound DLP + OWASP API10 response sanitization
     "POST https://hooks.slack.com/services/T_YOUR_ORG/B_OPS_ALERTS/*",
     "GET https://s3.amazonaws.com/corp-vault-prod/*",
   ]
   ```
2. **Launch the workload inside `adamant-capsule`:**
   ```bash
   # Mode 1 (Recommended - Zero Host TCP Bridge Ports via AF_UNIX + Full CLONE_NEWNET + seccomp-BPF Airgap):
   # (Tip: add --self-audit-min-score 100 in staging/ephemeral runs to fail-closed before opening --listen)
   APP_UNIX_SOCKET=/var/lib/payments-ledger/app.sock \
   cargo run --bin adamant-capsule -- run \
     --manifest ./payments-ledger/adamant.toml \
     --listen 0.0.0.0:8443 \
     --upstream-url unix:///var/lib/payments-ledger/app.sock \
     --secrets-file ./payments-ledger/server-secrets.toml \
     --read-only-dir ./payments-ledger/src \
     --read-write-dir /var/lib/payments-ledger \
     -- /usr/bin/python3 ./payments-ledger/src/server.py

   # Mode 2 (Wrapping a Legacy TCP Loopback App + PostgreSQL v3 Wire-Protocol SQL AST Firewall):
   cargo run --bin adamant-capsule -- run \
     --manifest ./legacy-orders/adamant.toml \
     --listen 0.0.0.0:8443 \
     --upstream-url http://127.0.0.1:3000 \
     --upstream-postgres 10.0.5.20:5432 \
     --secrets-file ./legacy-orders/server-secrets.toml \
     --read-only-dir /srv/legacy-orders \
     --read-write-dir /var/lib/legacy-orders \
     --share-host-loopback \
     -- /usr/bin/node /srv/legacy-orders/server.js
   ```

### 8.4 Playbook C: Audit Any API on the Standalone 127-Check `0–100` Rubric (`adamant-api-audit`)

```bash
# Enforces 100/100 zero-compromise threshold (exits non-zero if score < 100 or any Critical Gate triggers)
# Automatically generates a 7-artifact report bundle in ./adamant-reports/api-<app_name>/
cargo run --bin adamant-api-audit -- \
  --manifest ./payments-ledger/adamant.toml \
  --base-url http://127.0.0.1:8443 \
  --min-score 100 \
  --report-dir ./adamant-reports/payments-api \
  --show-all-checks
```

At the end of the run, inspect `./adamant-reports/payments-api/`:
- `report.html` - Interactive zero-CDN executive & engineering dashboard (radial score gauge, SHA-256 attestation digest, 6-framework compliance readiness, prioritized `P0`/`P1`/`P2` remediation roadmap, searchable 127-check explorer).
- `scorecard.svg` & `github-summary.md` - Pure vector SVG scorecard and collapsible `<details>` Markdown (automatically published to `$GITHUB_STEP_SUMMARY` in GitHub Actions).
- `report.md`, `report.json`, `report.sarif.json`, and `evidence-ledger.csv`.

### 8.5 Playbook D: Strip a Ubuntu Machine to Bare Bones (`adamant-strip`) & Run the Standalone 88-Check Linux Host Audit (`adamant-host-audit`)

1. **Preview the non-destructive Bare-Bones Provisioning Plan (Dry-Run Default):**
   ```bash
   cargo run --bin adamant-strip -- \
     --manifest ./payments-ledger/adamant.toml \
     --public-port 8443 \
     -- /usr/bin/python3 /srv/payments-ledger/src/server.py
   ```
   `adamant-strip` reads `/var/lib/dpkg/status`, computes the exact transitive `Depends`/`Pre-Depends` closure for `runtime = "python"`, lists every extraneous package to purge (`gcc`, `curl`, `wget`, `nmap`, `snapd`, `nodejs`, `openssh-server`, etc.), and previews the generated `99-adamant.conf` KSPP `sysctl`s, `99-adamant-blacklist.conf` `modprobe` rules, default-drop ingress **and** egress `/etc/nftables.d/adamant.nft`, PAM/SSH/sudoers/umask/journald/NTP configs, and 28-directive `systemd` unit wrapping `adamant-capsule`.
   *(Pass `--apply --execute-apt-purge` as `root` on the target Ubuntu deployment VM to apply live.)*

2. **Audit the Linux Host Independently on the 88-Check `0–100` Host Rubric (`adamant-host-audit`):**
   ```bash
   # Audits live `/` read-only (never mixed with the API score!) and emits 7-artifact host report bundle
   cargo run --bin adamant-host-audit -- \
     --manifest ./payments-ledger/adamant.toml \
     --rootfs / \
     --public-port 8443 \
     --min-score 100 \
     --report-dir ./adamant-reports/payments-host
   ```

### 8.6 Playbook E: Run the Live Benchmarks, Red-Team Simulations & GitHub Pages Showcase

```bash
# Live 3-tier SQLite benchmark: 100/100 Sandboxed Boilerplate vs 56/100 Traditional OWASP vs 0/100 Vulnerable
cargo run --bin adamant-sqlite-bench

# Live 32-vector adversarial containment & Ring-0 capsule torture simulation suite
cargo run --bin adamant-rogue-sim

# Deterministic ARTEX-class TTP emulation (15 intents) + zero-oracle verifier + 10,800-mutation 9-protocol wire fuzzer:
cargo run --bin adamant-artex-sim

# Opt-in live multi-turn LLM Planner + Worker loop (Ollama / OpenAI / Gemini / Anthropic; locked to local 127.0.0.1 fixture):
cargo run --bin adamant-artex-sim -- --llm-model qwen2.5-coder:32b --llm-rounds 5
cargo run --release --bin adamant-artex-sim -- --fuzz-iterations 10000 --seed 20270102 --self-test-mock-llm --json-report ./adamant-reports/artex.json

# Non-destructive dry-run mode (0 state mutations, 0 fuzz floods; emits raw HTTP/1.1 requests strictly for found flaws):
cargo run --bin adamant-artex-sim -- --dry-run --dry-run-profile traditional-owasp --dry-run-report ./adamant-reports/dry-run.md

# Verify adamant-capsule blocks valid legacy username/password credentials on 127.0.0.1 before reaching a badly-designed inner app:
ADAMANT_LEGACY_APP_PASSWORD="LegacyPasswordForInnerApp" cargo run --bin adamant-artex-sim -- --dry-run --username legacy_admin

# Regenerate live README SVG scorecards & the static GitHub Pages interactive portal (./gh-pages-dist/index.html)
cargo run --bin adamant-pages-gen -- --out-dir ./gh-pages-dist --sync-readme-assets
```
