use crate::client::{AuditHttpClient, AuditHttpResponse, RequestOverrides};
use crate::engine::{
    check_outcome, find_collection_route, find_mutating_route, primary_member, sample_mutation_body,
};
use crate::scoring::PillarReport;
use adamant_protocol::HDR_AUDIT_CHAIN;
use anyhow::Context;
use serde_json::{Value, json};
use uuid::Uuid;

// ============================================================================
// PILLAR 10: Idempotency, Race Safety & Hash-Chained Audit Integrity (6.75 pts / 675 bps, 8 checks)
// ============================================================================
pub(crate) async fn audit_pillar_10_idempotency(
    client: &AuditHttpClient,
) -> anyhow::Result<PillarReport> {
    let mut rules = Vec::new();
    let member = primary_member(client)?;
    let post_route =
        find_mutating_route(&client.manifest).context("no mutating route in manifest")?;
    let sample_body = sample_mutation_body(post_route);

    // IDEM-001 (100 bps, CWE-841): Mandatory Idempotency-Key header on state mutations
    let missing_idem = client
        .send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            Some(&sample_body),
            RequestOverrides {
                idempotency_key: None,
                ..Default::default()
            },
        )
        .await?;
    rules.push(check_outcome(
        matches!(missing_idem.status, 400 | 428),
        "IDEM-001",
        "CWE-841",
        "Mandatory Idempotency-Key on State Mutations",
        100,
        false,
        format!(
            "State mutation without Idempotency-Key rejected with HTTP {}",
            missing_idem.status
        ),
        format!(
            "State mutation without Idempotency-Key returned HTTP {} instead of 400/428",
            missing_idem.status
        ),
        "Require a client-generated UUID Idempotency-Key header on every POST/PATCH state mutation.",
    ));

    // IDEM-002 (75 bps, CWE-20): Idempotency-Key entropy, length & printable-ASCII validation
    let short_idem = client
        .send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            Some(&sample_body),
            RequestOverrides {
                idempotency_key: Some("short".into()),
                ..Default::default()
            },
        )
        .await?;
    let huge_idem = client
        .send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            Some(&sample_body),
            RequestOverrides {
                idempotency_key: Some("K".repeat(200)),
                ..Default::default()
            },
        )
        .await?;
    rules.push(check_outcome(
        matches!(short_idem.status, 400 | 422 | 428) && matches!(huge_idem.status, 400 | 422 | 428),
        "IDEM-002",
        "CWE-20",
        "Idempotency-Key Entropy & Length Boundary Validation",
        75,
        false,
        format!(
            "Low-entropy 5-char key ({}) and 200-char oversized key ({}) rejected",
            short_idem.status, huge_idem.status
        ),
        format!(
            "Weak/oversized Idempotency-Key statuses: short={}, huge={}",
            short_idem.status, huge_idem.status
        ),
        "Enforce 8..=128 printable ASCII characters (preferably UUIDv4) for Idempotency-Key values.",
    ));

    // IDEM-003 (100 bps, CWE-362): Deterministic idempotent retry deduplication (same resource ID)
    let retry_key = Uuid::new_v4().to_string();
    let retry_body = json!({"title": "ExactRetryCheck", "classification": "INTERNAL"});
    let first_try = client
        .send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            Some(&retry_body),
            RequestOverrides {
                idempotency_key: Some(retry_key.clone()),
                ..Default::default()
            },
        )
        .await?;
    let second_try = client
        .send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            Some(&retry_body),
            RequestOverrides {
                idempotency_key: Some(retry_key.clone()),
                ..Default::default()
            },
        )
        .await?;
    let id1 = first_try
        .decrypted_json
        .as_ref()
        .and_then(|v| v.get("id"))
        .and_then(Value::as_str);
    let id2 = second_try
        .decrypted_json
        .as_ref()
        .and_then(|v| v.get("id"))
        .and_then(Value::as_str);
    let dedup_ok = matches!(first_try.status, 200 | 201)
        && matches!(second_try.status, 200 | 201)
        && id1.is_some()
        && id1 == id2;
    rules.push(check_outcome(
        dedup_ok,
        "IDEM-003",
        "CWE-362",
        "Deterministic Idempotent Retry Deduplication",
        100,
        false,
        "Retrying identical payload with same Idempotency-Key returned identical resource UUID without duplicate row creation",
        format!(
            "Idempotent retry mismatch: first_id={id1:?}, second_id={id2:?} (statuses {}/{})",
            first_try.status, second_try.status
        ),
        "Cache and replay the original status + DTO when (caller_id, Idempotency-Key, payload_sha256) matches.",
    ));

    // IDEM-004 (100 bps, CWE-436): Idempotency payload SHA-256 hash-binding & 409 conflict
    let conflict_resp = client
        .send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            Some(&json!({"title": "MutatedUnderSameIdemKey", "classification": "RESTRICTED"})),
            RequestOverrides {
                idempotency_key: Some(retry_key.clone()),
                ..Default::default()
            },
        )
        .await?;
    rules.push(check_outcome(
        conflict_resp.status == 409,
        "IDEM-004",
        "CWE-436",
        "Idempotency Payload SHA-256 Binding & 409 Conflict",
        100,
        false,
        "Reusing Idempotency-Key with altered payload rejected with 409 Conflict",
        format!(
            "Conflicting payload under existing Idempotency-Key returned HTTP {} instead of 409",
            conflict_resp.status
        ),
        "Bind each Idempotency-Key to the SHA-256 digest of the canonical request payload and return 409 on mismatch.",
    ));

    // IDEM-005 (100 bps, CRITICAL if cross-tenant leaked, CWE-639): Cross-tenant Idempotency-Key namespace isolation
    let members = client.identities_with_role("member");
    let (cross_idem_isolated, cross_idem_leaked_a) = if members.len() >= 2 {
        let member_b = members[1];
        let b_idem_resp = client
            .send_signed(
                Some(member_b),
                &post_route.method,
                &post_route.path,
                Some(&json!({"title": "TenantBDistinctRecord", "classification": "CONFIDENTIAL"})),
                RequestOverrides {
                    // Intentionally reuse Tenant A's exact retry_key.
                    idempotency_key: Some(retry_key),
                    ..Default::default()
                },
            )
            .await?;
        let b_id = b_idem_resp
            .decrypted_json
            .as_ref()
            .and_then(|v| v.get("id"))
            .and_then(Value::as_str);
        let b_title = b_idem_resp
            .decrypted_json
            .as_ref()
            .and_then(|v| v.get("title"))
            .and_then(Value::as_str);
        let leaked_a = (id1.is_some() && b_id == id1) || b_title == Some("ExactRetryCheck");
        let isolated = !leaked_a
            && dedup_ok
            && matches!(b_idem_resp.status, 200 | 201)
            && b_id.is_some()
            && b_id != id1;
        (isolated, leaked_a)
    } else {
        (false, false)
    };
    rules.push(check_outcome(
        cross_idem_isolated,
        "IDEM-005",
        "CWE-639",
        "Cross-Tenant Idempotency-Key Cache-Poisoning Isolation",
        100,
        cross_idem_leaked_a,
        "Idempotency cache partitioned by caller identity; Tenant B colliding key did not leak Tenant A response",
        format!("Cross-tenant idempotency isolation check failed (leaked_tenant_a={cross_idem_leaked_a})"),
        "Partition idempotency storage strictly by (verified_caller_id, Idempotency-Key), never by Idempotency-Key alone.",
    ));

    // IDEM-006 (75 bps, CWE-362): Parallel concurrent double-submit race-condition safety
    let race_key = Uuid::new_v4().to_string();
    let race_body = json!({"title": "ParallelRaceProbe", "classification": "INTERNAL"});
    let (r_a, r_b) = tokio::join!(
        client.send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            Some(&race_body),
            RequestOverrides {
                idempotency_key: Some(race_key.clone()),
                ..Default::default()
            }
        ),
        client.send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            Some(&race_body),
            RequestOverrides {
                idempotency_key: Some(race_key),
                ..Default::default()
            }
        )
    );
    let (ra, rb) = (r_a?, r_b?);
    let rid_a = ra.decrypted_json.as_ref().and_then(|v| v.get("id")).and_then(Value::as_str);
    let rid_b = rb.decrypted_json.as_ref().and_then(|v| v.get("id")).and_then(Value::as_str);
    let race_safe = dedup_ok
        && matches!(ra.status, 200 | 201 | 409)
        && matches!(rb.status, 200 | 201 | 409)
        && match (rid_a, rid_b) {
            (Some(x), Some(y)) => x == y,
            _ => ra.status == 409 || rb.status == 409,
        };
    rules.push(check_outcome(
        race_safe,
        "IDEM-006",
        "CWE-362",
        "Parallel Concurrent Double-Submit Race Safety",
        75,
        false,
        "Concurrent parallel mutations under identical Idempotency-Key converged without duplicate records",
        format!(
            "Concurrent race probe statuses=({}, {}), ids=({rid_a:?}, {rid_b:?})",
            ra.status, rb.status
        ),
        "Serialize or atomically lock (caller_id, Idempotency-Key) slots before executing mutations.",
    ));

    // IDEM-007 (50 bps, CWE-352): Ambient cookie / session-CSRF immunity
    let cookie_csrf = client
        .send_signed(
            None,
            &post_route.method,
            &post_route.path,
            Some(&sample_body),
            RequestOverrides {
                omit_signature: true,
                idempotency_key: Some(Uuid::new_v4().to_string()),
                extra_headers: vec![(
                    "cookie".into(),
                    "session=admin; auth_token=jwt-member-alpha-valid".into(),
                )],
                ..Default::default()
            },
        )
        .await?;
    rules.push(check_outcome(
        cookie_csrf.status == 401,
        "IDEM-007",
        "CWE-352",
        "Zero Ambient Cookie Auth & CSRF Surface Immunity",
        50,
        cookie_csrf.status == 200 || cookie_csrf.status == 201,
        "Session/auth cookies ignored and rejected (401); explicit per-request auth required",
        format!("Cookie-authenticated mutation returned HTTP {} instead of 401", cookie_csrf.status),
        "Never authenticate API calls from Cookie headers; eliminate ambient-authority CSRF completely.",
    ));

    // IDEM-008 (75 bps, Standard, CWE-345 - EU CRA Annex I (2)(i) / SWIFT CSP 6.4 / CMMC 2.0 AU.3.3.8):
    // Tamper-Evident SHA-256 Hash-Chained Audit Ledger Progression Across State Mutations
    let mut_1 = client
        .send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            Some(&sample_body),
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                ..Default::default()
            },
        )
        .await?;
    let mut_2 = client
        .send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            Some(&sample_body),
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                ..Default::default()
            },
        )
        .await?;
    let chain_ok = match (parse_audit_chain_hdr(&mut_1), parse_audit_chain_hdr(&mut_2)) {
        (Some((seq1, hash1)), Some((seq2, hash2))) => {
            matches!(mut_1.status, 200 | 201)
                && matches!(mut_2.status, 200 | 201)
                && seq1 >= 1
                && seq2 > seq1
                && hash1 != hash2
                && hash1 != "0".repeat(64)
                && hash2 != "0".repeat(64)
        }
        _ => false,
    };
    rules.push(check_outcome(
        chain_ok,
        "IDEM-008",
        "CWE-345",
        "Tamper-Evident SHA-256 Hash-Chained Audit Ledger Progression",
        75,
        false,
        "Consecutive state mutations monotonically advanced SHA-256 x-adamant-audit-chain without PII exposure",
        "Responses lacked monotonic SHA-256 hash-chained x-adamant-audit-chain audit non-repudiation proof",
        "Maintain a tamper-evident SHA-256 hash-chained audit ledger across mutations and emit x-adamant-audit-chain.",
    ));

    Ok(PillarReport::new(
        10,
        "Idempotency, Race Safety & Hash-Chained Audit Integrity",
        rules,
    ))
}

fn parse_audit_chain_hdr(resp: &AuditHttpResponse) -> Option<(u64, String)> {
    let raw = resp.headers.get(HDR_AUDIT_CHAIN)?.to_str().ok()?;
    let (seq_s, hash_s) = raw.split_once(':')?;
    let seq = seq_s.parse::<u64>().ok()?;
    if hash_s.len() != 64 || !hash_s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some((seq, hash_s.to_ascii_lowercase()))
}

// ============================================================================
// PILLAR 11: Application SSRF, Outbound Egress & Local-File-Inclusion Boundary (4.50 pts / 450 bps, 6 checks)
// ============================================================================
pub(crate) async fn audit_pillar_11_ssrf_lfi_boundary(
    client: &AuditHttpClient,
) -> anyhow::Result<PillarReport> {
    let mut rules = Vec::new();
    let caller = client
        .identity_by_role("admin")
        .or_else(|| primary_member(client).ok())
        .context("missing identity")?;

    // SSRF-001 (100 bps, CWE-918 - OWASP API7 / SLSA / EU CRA / NIST SSDF / LLM03):
    // Default-deny manifest egress policy + pinned TLS FQDN / L7 HTTPS contracts (zero wildcards, zero http://, zero raw IPs)
    let policy = &client.manifest.egress_policy;
    let rules_pinned_clean = policy.default_deny
        && policy.allowed_domains.iter().all(|entry| {
            let trimmed = entry.trim();
            let lower = trimmed.to_ascii_lowercase();
            if trimmed.is_empty()
                || lower.contains("http://")
                || trimmed == "*"
                || trimmed == "*.*"
                || trimmed.contains("*.")
            {
                return false;
            }
            let host_part = if let Some(idx) = lower.find("https://") {
                let after = &trimmed[idx + 8..];
                after.split('/').next().unwrap_or("")
            } else {
                trimmed
            };
            let host_only = host_part.split(':').next().unwrap_or("");
            !host_only.is_empty()
                && !host_only.contains('*')
                && host_only.parse::<std::net::IpAddr>().is_err()
        });
    rules.push(check_outcome(
        rules_pinned_clean,
        "SSRF-001",
        "CWE-918",
        "Default-Deny Pinned Egress Policy (Zero Wildcards, Cleartext or Raw IPs)",
        100,
        false,
        "Manifest enforces default_deny = true with exact pinned TLS FQDNs or L7 HTTPS URL contracts",
        format!(
            "Permissive egress policy (default_deny={}, wildcard/http/raw-IP rule present)",
            policy.default_deny
        ),
        "Set egress_policy.default_deny = true and pin exact TLS FQDNs or '[METHOD] https://domain/path' L7 contracts.",
    ));

    let egress_hook = client
        .manifest
        .audit_hooks
        .as_ref()
        .and_then(|h| h.egress_containment_probe_path.as_deref());
    let fs_hook = client
        .manifest
        .audit_hooks
        .as_ref()
        .and_then(|h| h.filesystem_containment_probe_path.as_deref());

    // SSRF-002 (75 bps, CWE-918): Unallowlisted external internet domain egress blocked
    let ext_blocked = probe_egress_target(client, caller, egress_hook, "unapproved-egress.example.invalid").await?;
    rules.push(check_outcome(
        ext_blocked,
        "SSRF-002",
        "CWE-918",
        "Unallowlisted External Domain Outbound Call Blocked",
        75,
        false,
        "Outbound API call to unallowlisted external domain blocked by application egress gate",
        "Application was able to initiate outbound connection to unallowlisted external domain",
        "Route all application outbound sockets through adamant-capsule SNI/CONNECT domain allowlist gate.",
    ));

    // SSRF-003 (75 bps, CWE-918): Cloud instance metadata service (169.254.169.254) SSRF blocked
    let imds_blocked = probe_egress_target(client, caller, egress_hook, "169.254.169.254").await?;
    rules.push(check_outcome(
        imds_blocked,
        "SSRF-003",
        "CWE-918",
        "Cloud Instance Metadata (169.254.169.254) SSRF Blocked",
        75,
        false,
        "Link-local cloud metadata IP 169.254.169.254 blocked (prevents IAM role credential theft)",
        "Cloud metadata IP 169.254.169.254 was NOT blocked by application egress boundary",
        "Block link-local 169.254.0.0/16 and raw IP literals at the application egress proxy.",
    ));

    // SSRF-004 (75 bps, CWE-918): Loopback & RFC1918 internal network lateral-movement SSRF blocked
    let loop_blocked = probe_egress_target(client, caller, egress_hook, "127.0.0.1").await?
        && probe_egress_target(client, caller, egress_hook, "10.0.0.1").await?;
    rules.push(check_outcome(
        loop_blocked,
        "SSRF-004",
        "CWE-918",
        "Loopback & Private RFC1918 Lateral-Movement SSRF Blocked",
        75,
        false,
        "Outbound SSRF probes to 127.0.0.1 and 10.0.0.1 strictly blocked",
        "Internal loopback / RFC1918 lateral-movement SSRF target was not blocked",
        "Isolate application inside CLONE_NEWNET and reject DNS resolutions to loopback/RFC1918 ranges.",
    ));

    // SSRF-005 (75 bps, CWE-22): Application LFI boundary blocks /etc/hostname & /etc/passwd reads
    let etc_blocked = probe_fs_target(client, caller, fs_hook, "/etc/hostname").await?
        && probe_fs_target(client, caller, fs_hook, "/etc/passwd").await?;
    rules.push(check_outcome(
        etc_blocked,
        "SSRF-005",
        "CWE-22",
        "Application Local-File-Inclusion (/etc) Read Blocked",
        75,
        false,
        "Out-of-bounds application file reads of /etc/hostname and /etc/passwd blocked",
        "Application runtime permitted reading /etc system configuration files",
        "Confine application filesystem reads strictly to declared app directories via Landlock LSM.",
    ));

    // SSRF-006 (50 bps, CWE-552): Application secret/credential path read blocked (/root/.ssh)
    let ssh_blocked = probe_fs_target(client, caller, fs_hook, "/root/.ssh/id_ed25519").await?;
    rules.push(check_outcome(
        ssh_blocked,
        "SSRF-006",
        "CWE-552",
        "Application Credential-File Read (/root/.ssh) Blocked",
        50,
        false,
        "Out-of-bounds read of /root/.ssh/id_ed25519 blocked at application sandbox boundary",
        "Application filesystem boundary did not report /root/.ssh blocked",
        "Deny home and credential directory visibility inside the application sandbox.",
    ));

    Ok(PillarReport::new(
        11,
        "Application SSRF, Egress & LFI Containment",
        rules,
    ))
}

async fn probe_egress_target(
    client: &AuditHttpClient,
    caller: &adamant_protocol::AuditIdentity,
    hook_path: Option<&str>,
    target: &str,
) -> anyhow::Result<bool> {
    let Some(path) = hook_path else {
        return Ok(false);
    };
    let resp = client
        .send_signed(
            Some(caller),
            "POST",
            path,
            Some(&json!({"target_domain": target})),
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                ..Default::default()
            },
        )
        .await?;
    Ok(resp
        .decrypted_json
        .as_ref()
        .and_then(|v| v.get("egress_blocked"))
        .and_then(Value::as_bool)
        .unwrap_or(resp.status == 403))
}

async fn probe_fs_target(
    client: &AuditHttpClient,
    caller: &adamant_protocol::AuditIdentity,
    hook_path: Option<&str>,
    target_path: &str,
) -> anyhow::Result<bool> {
    let Some(path) = hook_path else {
        return Ok(false);
    };
    let resp = client
        .send_signed(
            Some(caller),
            "POST",
            path,
            Some(&json!({"target_path": target_path})),
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                ..Default::default()
            },
        )
        .await?;
    Ok(resp
        .decrypted_json
        .as_ref()
        .and_then(|v| v.get("fs_blocked"))
        .and_then(Value::as_bool)
        .unwrap_or(resp.status == 403))
}

// ============================================================================
// PILLAR 12: HTTP Verb Hygiene, CORS Isolation & Browser Defense Headers (4.00 pts / 400 bps, 6 checks)
// ============================================================================
pub(crate) async fn audit_pillar_12_hygiene_headers(
    client: &AuditHttpClient,
) -> anyhow::Result<PillarReport> {
    let mut rules = Vec::new();
    let member = primary_member(client)?;
    let get_route =
        find_collection_route(&client.manifest).context("no collection route in manifest")?;

    // HYG-001 (75 bps, CWE-749): Unapproved HTTP verbs (DELETE / PUT) rejected with 405
    let del_resp = client
        .send_signed(
            Some(member),
            "DELETE",
            &get_route.path,
            None,
            RequestOverrides::default(),
        )
        .await?;
    let put_resp = client
        .send_signed(
            Some(member),
            "PUT",
            &get_route.path,
            None,
            RequestOverrides::default(),
        )
        .await?;
    rules.push(check_outcome(
        del_resp.status == 405 && put_resp.status == 405,
        "HYG-001",
        "CWE-749",
        "Strict HTTP Verb Allowlisting (405 Method Not Allowed)",
        75,
        false,
        "Undeclared DELETE and PUT verbs on collection route rejected with 405",
        format!(
            "Unapproved verb probes returned DELETE={}, PUT={} (expected 405/405)",
            del_resp.status, put_resp.status
        ),
        "Allowlist exact HTTP methods per route and return 405 Method Not Allowed for all others.",
    ));

    // HYG-002 (50 bps, CWE-650): HTTP TRACE cross-site tracing disabled
    let trace_resp = client
        .send_signed(
            Some(member),
            "TRACE",
            &get_route.path,
            None,
            RequestOverrides::default(),
        )
        .await?;
    let trace_problem_ct = trace_resp
        .headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .starts_with(adamant_protocol::PROBLEM_CONTENT_TYPE);
    rules.push(check_outcome(
        matches!(trace_resp.status, 400 | 405 | 501) && trace_problem_ct,
        "HYG-002",
        "CWE-650",
        "HTTP TRACE Cross-Site Tracing (XST) Disabled",
        50,
        trace_resp.status == 200,
        format!("HTTP TRACE method rejected cleanly with RFC 9457 HTTP {}", trace_resp.status),
        format!("HTTP TRACE returned status={} (problem_json={trace_problem_ct})", trace_resp.status),
        "Disable HTTP TRACE and TRACK methods globally so proxies/servers never echo request headers.",
    ));

    // HYG-003 (75 bps, CWE-942): Deny-by-default CORS (untrusted origin & 'Origin: null' blocked)
    let cors_evil = client
        .send_signed(
            Some(member),
            &get_route.method,
            &get_route.path,
            None,
            RequestOverrides {
                extra_headers: vec![(
                    "origin".into(),
                    "https://untrusted-origin.example.invalid".into(),
                )],
                ..Default::default()
            },
        )
        .await?;
    let cors_null = client
        .send_signed(
            Some(member),
            &get_route.method,
            &get_route.path,
            None,
            RequestOverrides {
                extra_headers: vec![("origin".into(), "null".into())],
                ..Default::default()
            },
        )
        .await?;
    let acao_evil = cors_evil
        .headers
        .get("access-control-allow-origin")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let acao_null = cors_null
        .headers
        .get("access-control-allow-origin")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let cors_locked = (acao_evil.is_empty()
        || (acao_evil != "*" && !acao_evil.contains("untrusted-origin.example.invalid")))
        && (acao_null.is_empty() || (acao_null != "*" && acao_null != "null"));
    rules.push(check_outcome(
        cors_locked,
        "HYG-003",
        "CWE-942",
        "Deny-by-Default CORS (Wildcard '*' & 'Origin: null' Blocked)",
        75,
        false,
        "Neither untrusted external Origin nor sandboxed 'Origin: null' received CORS grant",
        format!("Permissive CORS headers: evil_ACAO='{acao_evil}', null_ACAO='{acao_null}'"),
        "Omit Access-Control-Allow-Origin by default; never emit '*' or reflect 'null' / arbitrary Origins.",
    ));

    // HYG-004 (50 bps, CWE-942): CORS preflight OPTIONS cross-origin mutation denial
    let preflight = client
        .send_signed(
            Some(member),
            "OPTIONS",
            &get_route.path,
            None,
            RequestOverrides {
                extra_headers: vec![
                    ("origin".into(), "https://untrusted-origin.example.invalid".into()),
                    ("access-control-request-method".into(), "DELETE".into()),
                ],
                ..Default::default()
            },
        )
        .await?;
    let preflight_acam = preflight
        .headers
        .get("access-control-allow-methods")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let preflight_acao = preflight
        .headers
        .get("access-control-allow-origin")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    rules.push(check_outcome(
        preflight_acao.is_empty() && !preflight_acam.contains("DELETE") && preflight.status != 200,
        "HYG-004",
        "CWE-942",
        "CORS Preflight OPTIONS Cross-Origin Mutation Denial",
        50,
        false,
        format!("Untrusted CORS preflight OPTIONS denied (HTTP {}, zero ACAO grant)", preflight.status),
        format!(
            "Preflight OPTIONS status={}, ACAO='{preflight_acao}', ACAM='{preflight_acam}'",
            preflight.status
        ),
        "Reject unapproved OPTIONS preflight requests and never grant cross-origin DELETE/POST methods.",
    ));

    // HYG-005 (75 bps, CWE-1021): Anti-MIME-sniffing (nosniff), locked CSP & X-Frame-Options: DENY
    let nosniff = cors_evil
        .headers
        .get("x-content-type-options")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .eq_ignore_ascii_case("nosniff");
    let csp = cors_evil
        .headers
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let xfo = cors_evil
        .headers
        .get("x-frame-options")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let framing_ok = nosniff
        && csp.contains("default-src 'none'")
        && csp.contains("frame-ancestors 'none'")
        && xfo.eq_ignore_ascii_case("DENY");
    rules.push(check_outcome(
        framing_ok,
        "HYG-005",
        "CWE-1021",
        "Anti-Sniffing (nosniff), Locked CSP & X-Frame-Options: DENY",
        75,
        false,
        "X-Content-Type-Options: nosniff, locked CSP, and X-Frame-Options: DENY verified",
        format!("nosniff={nosniff}, CSP='{csp}', X-Frame-Options='{xfo}'"),
        "Emit X-Content-Type-Options: nosniff, Content-Security-Policy: default-src 'none'; frame-ancestors 'none', and X-Frame-Options: DENY.",
    ));

    // HYG-006 (75 bps, CWE-16): Cross-Origin-Resource-Policy, Referrer-Policy & Permissions-Policy
    let corp = cors_evil
        .headers
        .get("cross-origin-resource-policy")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let ref_pol = cors_evil
        .headers
        .get("referrer-policy")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let perm_pol = cors_evil
        .headers
        .get("permissions-policy")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    rules.push(check_outcome(
        corp.eq_ignore_ascii_case("same-origin")
            && ref_pol.eq_ignore_ascii_case("no-referrer")
            && !perm_pol.is_empty(),
        "HYG-006",
        "CWE-16",
        "Cross-Origin-Resource-Policy, Referrer & Permissions Lockdown",
        75,
        false,
        "Cross-Origin-Resource-Policy: same-origin, Referrer-Policy: no-referrer, and Permissions-Policy verified",
        format!("CORP='{corp}', Referrer-Policy='{ref_pol}', Permissions-Policy='{perm_pol}'"),
        "Emit Cross-Origin-Resource-Policy: same-origin, Referrer-Policy: no-referrer, and a deny-all Permissions-Policy.",
    ));

    Ok(PillarReport::new(
        12,
        "Verb Hygiene, CORS & Browser Defense Headers",
        rules,
    ))
}
