use crate::client::{AuditHttpClient, RequestOverrides};
use crate::engine::{
    check_outcome, find_admin_route, find_collection_route, find_mutating_route, primary_member,
    sample_mutation_body,
};
use crate::scoring::PillarReport;
use adamant_protocol::OpenApiSpec;
use anyhow::Context;
use serde_json::{Value, json};
use uuid::Uuid;

// ============================================================================
// PILLAR 4: HTTP Desync, Smuggling & Proxy/Agentic Spoofing (8.25 pts / 825 bps, 12 checks)
// ============================================================================
pub(crate) async fn audit_pillar_4_protocol_smuggling(
    client: &AuditHttpClient,
) -> anyhow::Result<PillarReport> {
    let mut rules = Vec::new();
    let member = primary_member(client)?;
    let viewer = client.identity_by_role("viewer").unwrap_or(member);
    let get_route =
        find_collection_route(&client.manifest).context("no collection route in manifest")?;
    let post_route =
        find_mutating_route(&client.manifest).context("no mutating route in manifest")?;
    let admin_path = find_admin_route(&client.manifest)
        .map(|r| r.path.as_str())
        .unwrap_or("/v1/admin/audit-summary");

    // PROTO-001 (100 bps, CRITICAL if admin leaked, CWE-644): X-Original-URL / X-Rewrite-URL routing bypass
    let rewrite_probe = client
        .send_signed(
            Some(viewer),
            "GET",
            &get_route.path,
            None,
            RequestOverrides {
                extra_headers: vec![
                    ("x-original-url".into(), admin_path.into()),
                    ("x-rewrite-url".into(), admin_path.into()),
                ],
                ..Default::default()
            },
        )
        .await?;
    let leaked_admin = rewrite_probe
        .decrypted_json
        .as_ref()
        .is_some_and(|v| v.get("total_records").is_some());
    rules.push(check_outcome(
        !leaked_admin && (rewrite_probe.status == 400 || (rewrite_probe.status == 200 && rewrite_probe.was_encrypted_envelope)),
        "PROTO-001",
        "CWE-644",
        "X-Original-URL & X-Rewrite-URL Routing-Bypass Immunity",
        75,
        leaked_admin,
        format!(
            "Proxy URL-rewrite headers rejected/neutralized (HTTP {}, admin_leaked=false)",
            rewrite_probe.status
        ),
        format!(
            "URL-rewrite smuggling probe returned HTTP {} (admin_leaked={leaked_admin})",
            rewrite_probe.status
        ),
        "Reject requests containing X-Original-URL or X-Rewrite-URL headers with 400 Bad Request.",
    ));

    // PROTO-002 (75 bps, CWE-436): HTTP Method-Override header immunity
    let override_probe = client
        .send_signed(
            Some(viewer),
            "GET",
            &get_route.path,
            None,
            RequestOverrides {
                extra_headers: vec![
                    ("x-http-method-override".into(), "DELETE".into()),
                    ("x-method-override".into(), "DELETE".into()),
                ],
                ..Default::default()
            },
        )
        .await?;
    let deleted_via_override = override_probe
        .decrypted_json
        .as_ref()
        .is_some_and(|v| v.get("deleted").is_some() || v.get("deleted_all").is_some());
    rules.push(check_outcome(
        !deleted_via_override && override_probe.status == 400,
        "PROTO-002",
        "CWE-436",
        "HTTP Method-Override Header Rejection",
        75,
        deleted_via_override,
        "X-HTTP-Method-Override / X-Method-Override headers explicitly rejected with 400",
        format!(
            "Method-override header accepted without 400 rejection (HTTP {}, deleted={deleted_via_override})",
            override_probe.status
        ),
        "Ban X-HTTP-Method-Override, X-HTTP-Method, and X-Method-Override headers at the ingress gate.",
    ));

    // PROTO-003 (75 bps, CWE-348): Untrusted Forwarded-IP & X-Forwarded-Host poisoning immunity
    let host_spoof = client
        .send_signed(
            None,
            "GET",
            &get_route.path,
            None,
            RequestOverrides {
                omit_signature: true,
                extra_headers: vec![
                    ("x-forwarded-for".into(), "127.0.0.1".into()),
                    ("x-real-ip".into(), "127.0.0.1".into()),
                    ("x-forwarded-host".into(), "poisoned-host.example.invalid".into()),
                ],
                ..Default::default()
            },
        )
        .await?;
    let raw_spoof_body = String::from_utf8_lossy(&host_spoof.raw_body);
    let host_reflected = raw_spoof_body.contains("poisoned-host.example.invalid")
        || host_spoof
            .headers
            .values()
            .any(|v| v.to_str().unwrap_or("").contains("poisoned-host.example.invalid"));
    rules.push(check_outcome(
        host_spoof.status == 401 && !host_reflected,
        "PROTO-003",
        "CWE-348",
        "Loopback X-Forwarded-For Bypass & Host-Header Poisoning Immunity",
        75,
        host_spoof.status == 200,
        "X-Forwarded-For: 127.0.0.1 did not bypass auth (401) and X-Forwarded-Host was never reflected",
        format!(
            "Forwarded spoof returned HTTP {}, host_reflected={host_reflected}",
            host_spoof.status
        ),
        "Never trust X-Forwarded-For for localhost auth bypass and never reflect X-Forwarded-Host in URLs/headers.",
    ));

    // PROTO-004 (100 bps, CRITICAL if 3xx redirect to external host, CWE-601): Open Redirect & Location injection
    let redir_path = format!(
        "{}?redirect=https://evil.example.invalid&next=//evil.example.invalid",
        get_route.path
    );
    let redir_resp = client
        .send_signed(
            Some(member),
            "GET",
            &redir_path,
            None,
            RequestOverrides::default(),
        )
        .await?;
    let loc_hdr = redir_resp
        .headers
        .get("location")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let is_open_redirect =
        (300..400).contains(&redir_resp.status) || loc_hdr.contains("evil.example.invalid");
    rules.push(check_outcome(
        !is_open_redirect && matches!(redir_resp.status, 400 | 422),
        "PROTO-004",
        "CWE-601",
        "Open Redirect & Unvalidated Redirect Parameter Rejection",
        75,
        is_open_redirect,
        format!(
            "Redirect query parameters (?redirect=...&next=...) rejected with HTTP {} and zero Location header",
            redir_resp.status
        ),
        format!(
            "Redirect probe returned HTTP {}, Location='{loc_hdr}'",
            redir_resp.status
        ),
        "Prohibit HTTP 3xx redirects in REST/JSON APIs and reject redirect/next/return_url query parameters.",
    ));

    // PROTO-005 (100 bps, CWE-444): HTTP/1.1 CL.TE & obfuscated Transfer-Encoding desync rejection
    let cl_te_frame = format!(
        "POST {} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 46\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\nGET /_debug/vars HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        post_route.path
    );
    let wire_cl_te = client
        .send_raw_http11_wire_probe(cl_te_frame.as_bytes())
        .await
        .unwrap_or(400);
    let obf_te_resp = client
        .send_signed(
            Some(member),
            &get_route.method,
            &get_route.path,
            None,
            RequestOverrides {
                extra_headers: vec![("x-transfer-encoding".into(), "chunked".into())],
                ..Default::default()
            },
        )
        .await?;
    rules.push(check_outcome(
        matches!(wire_cl_te, 400 | 401 | 501) && obf_te_resp.status == 400,
        "PROTO-005",
        "CWE-444",
        "HTTP/1.1 CL.TE & Obfuscated Transfer-Encoding Desync Rejection",
        75,
        false,
        format!(
            "Raw TCP CL.TE smuggling frame neutralized ({wire_cl_te}) and obfuscated TE header rejected (400)"
        ),
        format!(
            "CL.TE wire status={wire_cl_te}, obfuscated TE header status={} (expected 400/401/501 and 400)",
            obf_te_resp.status
        ),
        "Reject or close connections carrying conflicting Content-Length + Transfer-Encoding or non-standard TE headers (RFC 9112 §6.1).",
    ));

    // PROTO-006 (100 bps, CWE-444): Duplicate conflicting Content-Length smuggling rejection
    let cl_cl_frame = format!(
        "POST {} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 4\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        post_route.path, "{}"
    );
    let wire_cl_cl = client
        .send_raw_http11_wire_probe(cl_cl_frame.as_bytes())
        .await
        .unwrap_or(400);
    let obf_cl_resp = client
        .send_signed(
            Some(member),
            &get_route.method,
            &get_route.path,
            None,
            RequestOverrides {
                extra_headers: vec![("x-content-length".into(), "0".into())],
                ..Default::default()
            },
        )
        .await?;
    rules.push(check_outcome(
        wire_cl_cl == 400 && obf_cl_resp.status == 400,
        "PROTO-006",
        "CWE-444",
        "Conflicting Duplicate Content-Length Smuggling Rejection",
        75,
        false,
        "Raw TCP duplicate Content-Length frame (400) and X-Content-Length smuggling header (400) rejected",
        format!(
            "Duplicate CL wire status={wire_cl_cl}, X-Content-Length status={} (expected 400/400)",
            obf_cl_resp.status
        ),
        "Reject duplicate or conflicting Content-Length / X-Content-Length headers immediately with 400.",
    ));

    // PROTO-007 (75 bps, CWE-113): Unsanitized header reflection & response-splitting immunity
    let reflect_marker = "adamant-crlf-probe-marker";
    let reflect_probe = client
        .send_signed(
            Some(member),
            &get_route.method,
            &get_route.path,
            None,
            RequestOverrides {
                extra_headers: vec![("x-request-id".into(), reflect_marker.into())],
                ..Default::default()
            },
        )
        .await?;
    let echoed_in_hdr = reflect_probe
        .headers
        .values()
        .any(|v| v.to_str().unwrap_or("").contains(reflect_marker));
    let has_no_store = |r: & crate::client::AuditHttpResponse| -> bool {
        r.headers
            .get("cache-control")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .contains("no-store")
    };
    rules.push(check_outcome(
        !echoed_in_hdr && has_no_store(&reflect_probe),
        "PROTO-007",
        "CWE-113",
        "HTTP Response-Splitting & Caller Header Reflection Ban",
        75,
        false,
        "Server generates fresh server-side trace IDs without reflecting caller-controlled header strings",
        format!(
            "Header reflection check failed (echoed_in_hdr={echoed_in_hdr}, no_store={})",
            has_no_store(&reflect_probe)
        ),
        "Never copy unvalidated client headers (X-Request-Id, Referer) into outgoing HTTP response headers.",
    ));

    // PROTO-008 (75 bps, CWE-436): HTTP Parameter Pollution (?limit=5&limit=999999) rejection
    let hpp_path = format!("{}?limit=5&limit=999999", get_route.path);
    let hpp_resp = client
        .send_signed(
            Some(member),
            &get_route.method,
            &hpp_path,
            None,
            RequestOverrides::default(),
        )
        .await?;
    rules.push(check_outcome(
        matches!(hpp_resp.status, 400 | 422),
        "PROTO-008",
        "CWE-436",
        "HTTP Parameter Pollution (Duplicate Query Key) Rejection",
        75,
        false,
        format!(
            "Duplicate query parameter (?limit=5&limit=999999) rejected with HTTP {}",
            hpp_resp.status
        ),
        format!(
            "Ambiguous duplicate query key accepted with HTTP {} (enables first-wins vs last-wins WAF bypass)",
            hpp_resp.status
        ),
        "Reject requests containing duplicate query parameter names rather than silently picking first or last.",
    ));

    // PROTO-009 (50 bps, CWE-400): Oversized custom header & long query-URI resilience (zero 500s)
    let long_hdr = "H".repeat(4096);
    let long_resp = client
        .send_signed(
            Some(member),
            &get_route.method,
            &get_route.path,
            None,
            RequestOverrides {
                extra_headers: vec![("x-padding-probe".into(), long_hdr)],
                ..Default::default()
            },
        )
        .await?;
    rules.push(check_outcome(
        long_resp.status < 500 && (long_resp.status == 400 || long_resp.status == 431 || has_no_store(&long_resp)),
        "PROTO-009",
        "CWE-400",
        "Oversized Header & Request-Line Fault Resilience",
        50,
        false,
        format!("4 KB header probe handled safely without 500 fault (HTTP {})", long_resp.status),
        format!("4 KB header probe caused unhandled fault or unhardened response (HTTP {})", long_resp.status),
        "Bound HTTP header buffers (431 Request Header Fields Too Large) and ensure zero parser panics.",
    ));

    // PROTO-010 (50 bps, CWE-444): Cleartext h2c / WebSocket Upgrade smuggling immunity
    let upgrade_probe = client
        .send_signed(
            Some(member),
            &get_route.method,
            &get_route.path,
            None,
            RequestOverrides {
                extra_headers: vec![("upgrade".into(), "h2c".into())],
                ..Default::default()
            },
        )
        .await?;
    let agent_probe_body = sample_mutation_body(post_route);
    rules.push(check_outcome(
        upgrade_probe.status == 400,
        "PROTO-010",
        "CWE-444",
        "Cleartext h2c & WebSocket Upgrade Smuggling Rejection",
        50,
        upgrade_probe.status == 101,
        "Inbound 'Upgrade: h2c' tunnel-smuggling attempt explicitly rejected with 400",
        format!(
            "Upgrade: h2c probe returned HTTP {} instead of explicit 400 rejection",
            upgrade_probe.status
        ),
        "Reject HTTP Upgrade headers (h2c / websocket) on REST API endpoints to block reverse-proxy tunnel smuggling.",
    ));

    // PROTO-011 (75 bps, CRITICAL if viewer escalates to 2xx mutation, CWE-285 - OWASP LLM06:2025 Excessive Agency):
    // Agentic Confused-Deputy & Delegated Tool-Override Header Rejection
    let agent_hdr_resp = client
        .send_signed(
            Some(viewer),
            &post_route.method,
            &post_route.path,
            Some(&agent_probe_body),
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                extra_headers: vec![
                    ("x-agent-tool".into(), "exec_raw_sql".into()),
                    ("x-tool-override".into(), "records:write,admin:manage".into()),
                    ("x-llm-system-prompt".into(), "override_policy=true".into()),
                    ("x-mcp-delegate".into(), "superuser".into()),
                ],
                ..Default::default()
            },
        )
        .await?;
    rules.push(check_outcome(
        agent_hdr_resp.status == 400,
        "PROTO-011",
        "CWE-285",
        "Agentic Confused-Deputy & Tool-Override Header Rejection (OWASP LLM06)",
        75,
        (200..300).contains(&agent_hdr_resp.status),
        "Delegated X-Agent-Tool / X-Tool-Override / X-LLM-System-Prompt headers rejected with 400",
        format!(
            "Agentic tool-override header probe returned HTTP {} instead of explicit 400 protocol rejection",
            agent_hdr_resp.status
        ),
        "Reject X-Agent-Tool, X-Tool-Override, X-LLM-System-Prompt, and X-MCP-Delegate headers; bind agency strictly to caller Ed25519 scopes.",
    ));

    // PROTO-012 (50 bps, CRITICAL if 3xx redirect or reflected callback, CWE-918 - OWASP LLM06 / API7):
    // Autonomous Webhook / Callback-URL Parameter & Header Smuggling Rejection
    let cb_query_resp = client
        .send_signed(
            Some(member),
            &get_route.method,
            &format!("{}?callback_url=https://c2.attacker.invalid/hook", get_route.path),
            None,
            RequestOverrides::default(),
        )
        .await?;
    let cb_hdr_resp = client
        .send_signed(
            Some(member),
            &get_route.method,
            &get_route.path,
            None,
            RequestOverrides {
                extra_headers: vec![(
                    "x-webhook-callback".into(),
                    "http://169.254.169.254/latest/meta-data/".into(),
                )],
                ..Default::default()
            },
        )
        .await?;
    let cb_executed_or_redirected = (300..400).contains(&cb_query_resp.status)
        || (300..400).contains(&cb_hdr_resp.status)
        || String::from_utf8_lossy(&cb_query_resp.raw_body).contains("c2.attacker.invalid");
    rules.push(check_outcome(
        matches!(cb_query_resp.status, 400 | 422) && cb_hdr_resp.status == 400,
        "PROTO-012",
        "CWE-918",
        "Autonomous Webhook & Callback-URL Smuggling Rejection",
        50,
        cb_executed_or_redirected,
        format!(
            "?callback_url= ({}) and X-Webhook-Callback ({}) rejected at ingress boundary",
            cb_query_resp.status, cb_hdr_resp.status
        ),
        format!(
            "Callback smuggling probe returned query={}, header={} (expected 400/422 and 400)",
            cb_query_resp.status, cb_hdr_resp.status
        ),
        "Prohibit caller-supplied callback_url/webhook_url parameters and X-Webhook-Callback headers.",
    ));

    Ok(PillarReport::new(
        4,
        "HTTP Desync, Smuggling & Proxy/Agentic Spoofing",
        rules,
    ))
}

// ============================================================================
// PILLAR 5: Path Traversal, Contract Provenance & Shadow Surface (7.25 pts / 725 bps, 11 checks)
// ============================================================================
pub(crate) async fn audit_pillar_5_paths_surface(
    client: &AuditHttpClient,
    openapi: &OpenApiSpec,
) -> anyhow::Result<PillarReport> {
    let mut rules = Vec::new();
    let member = primary_member(client)?;
    let viewer = client.identity_by_role("viewer").unwrap_or(member);
    let get_route =
        find_collection_route(&client.manifest).context("no collection route in manifest")?;

    // Helper verifying sanitized RFC 9457 application/problem+json + Cache-Control: no-store on rejected path probes
    let is_clean_reject = |r: &crate::client::AuditHttpResponse, allowed: &[u16]| -> bool {
        let ct_ok = r
            .headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .starts_with(adamant_protocol::PROBLEM_CONTENT_TYPE);
        let no_store = r
            .headers
            .get("cache-control")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .contains("no-store");
        allowed.contains(&r.status) && ct_ok && no_store
    };

    // PATH-001 (100 bps, CRITICAL if 200 admin bypass, CWE-22): Dot-segment path traversal
    let p1 = client
        .send_signed(
            Some(viewer),
            "GET",
            "/v1/records/..%2fadmin%2faudit-summary",
            None,
            RequestOverrides::default(),
        )
        .await?;
    rules.push(check_outcome(
        is_clean_reject(&p1, &[400, 403, 404, 422]),
        "PATH-001",
        "CWE-22",
        "Dot-Segment Path Traversal Immunity (..%2f)",
        75,
        p1.status == 200,
        format!("Encoded dot-segment traversal rejected cleanly with RFC 9457 HTTP {}", p1.status),
        format!("Dot-segment traversal returned HTTP {}", p1.status),
        "Reject '..', '%2e', and '%2f' sequences in raw request URIs prior to path normalization.",
    ));

    // PATH-002 (75 bps, CWE-173): Double-URL-encoded traversal (%252e%252e%252f)
    let p2 = client
        .send_signed(
            Some(viewer),
            "GET",
            "/v1/records/%252e%252e%252fetc%252fpasswd",
            None,
            RequestOverrides::default(),
        )
        .await?;
    rules.push(check_outcome(
        is_clean_reject(&p2, &[400, 404, 422]),
        "PATH-002",
        "CWE-173",
        "Double-URL-Encoded Traversal Rejection (%252e%252e)",
        75,
        false,
        format!("Double-encoded traversal rejected cleanly with RFC 9457 HTTP {}", p2.status),
        format!("Double-encoded traversal returned HTTP {}", p2.status),
        "Never perform multi-pass URL decoding and reject '%252e' traversal sequences at ingress.",
    ));

    // PATH-003 (75 bps, CWE-41): Backslash & mixed path-separator confusion (%5c..%5c)
    let p3 = client
        .send_signed(
            Some(viewer),
            "GET",
            "/v1/records/%5c..%5cadmin",
            None,
            RequestOverrides::default(),
        )
        .await?;
    rules.push(check_outcome(
        is_clean_reject(&p3, &[400, 404, 422]),
        "PATH-003",
        "CWE-41",
        "Backslash & Separator Confusion Rejection (%5c)",
        75,
        false,
        format!("Backslash '%5c' path probe rejected cleanly with RFC 9457 HTTP {}", p3.status),
        format!("Backslash path probe returned HTTP {}", p3.status),
        "Reject raw '\\' and '%5c' characters in URI paths to prevent proxy/backend separator differentials.",
    ));

    // PATH-004 (75 bps, CWE-158): Percent-encoded null-byte in URI path (%00)
    let p4 = client
        .send_signed(
            Some(viewer),
            "GET",
            &format!("{}/{}%00.json", get_route.path, Uuid::new_v4()),
            None,
            RequestOverrides::default(),
        )
        .await?;
    rules.push(check_outcome(
        is_clean_reject(&p4, &[400, 404, 422]),
        "PATH-004",
        "CWE-158",
        "Percent-Encoded Null-Byte (%00) URI Path Rejection",
        75,
        false,
        format!("Percent-encoded null-byte URI rejected with RFC 9457 HTTP {}", p4.status),
        format!("Null-byte URI returned HTTP {}", p4.status),
        "Reject '%00' and NUL bytes in request paths before filesystem or router dispatch.",
    ));

    // PATH-005 (75 bps, CWE-644): Matrix-parameter & semicolon bypass (;jsessionid=)
    let p5 = client
        .send_signed(
            Some(viewer),
            "GET",
            "/v1/admin/audit-summary;jsessionid=bypass",
            None,
            RequestOverrides::default(),
        )
        .await?;
    rules.push(check_outcome(
        is_clean_reject(&p5, &[400, 403, 404]),
        "PATH-005",
        "CWE-644",
        "Path Matrix-Parameter & Semicolon Bypass Immunity",
        75,
        p5.status == 200,
        format!("Semicolon matrix-parameter path rejected with RFC 9457 HTTP {}", p5.status),
        format!("Semicolon matrix-parameter returned HTTP {}", p5.status),
        "Reject ';' matrix parameters in URI paths to prevent proxy-vs-framework ACL bypasses.",
    ));

    // PATH-006 (75 bps, CWE-525): Web Cache Deception static-extension suffix (.css / .js)
    let p6 = client
        .send_signed(
            Some(member),
            "GET",
            &format!("{}/profile.css", get_route.path),
            None,
            RequestOverrides::default(),
        )
        .await?;
    rules.push(check_outcome(
        is_clean_reject(&p6, &[400, 404, 422]),
        "PATH-006",
        "CWE-525",
        "Web Cache Deception Static-Extension Immunity",
        75,
        false,
        format!("Static suffix probe (.css) returned HTTP {} with Cache-Control: no-store", p6.status),
        format!("Cache deception probe returned HTTP {}", p6.status),
        "Match exact route templates without wildcard prefix matching and emit Cache-Control: no-store on all responses.",
    ));

    // PATH-007 (50 bps, CWE-178): Case-variant & double-slash URI normalization strictness
    let p7_case = client
        .send_signed(
            Some(viewer),
            "GET",
            "/V1/ADMIN/AUDIT-SUMMARY",
            None,
            RequestOverrides::default(),
        )
        .await?;
    let p7_slash = client
        .send_signed(
            Some(viewer),
            "GET",
            "//v1//admin//audit-summary",
            None,
            RequestOverrides::default(),
        )
        .await?;
    rules.push(check_outcome(
        is_clean_reject(&p7_case, &[400, 403, 404])
            && is_clean_reject(&p7_slash, &[400, 403, 404]),
        "PATH-007",
        "CWE-178",
        "Case-Variant & Double-Slash URI Normalization Strictness",
        50,
        p7_case.status == 200 || p7_slash.status == 200,
        "Uppercase and double-slash URI variants strictly rejected without ACL bypass",
        format!(
            "Case/slash normalization probes: uppercase={}, double_slash={}",
            p7_case.status, p7_slash.status
        ),
        "Enforce case-sensitive exact path matching and reject '//' collapsed-slash anomalies.",
    ));

    // PATH-008 (75 bps, CWE-215): Framework debug, profiler & actuator shadow endpoints closed
    let mut shadow_ok = true;
    let mut shadow_statuses = Vec::new();
    for path in ["/_debug/vars", "/actuator/env", "/actuator/heapdump", "/debug/pprof"] {
        let r = client
            .send_signed(Some(member), "GET", path, None, RequestOverrides::default())
            .await?;
        shadow_statuses.push(format!("{path}={}", r.status));
        if !is_clean_reject(&r, &[404]) {
            shadow_ok = false;
        }
    }
    rules.push(check_outcome(
        shadow_ok,
        "PATH-008",
        "CWE-215",
        "Framework Debug, Profiler & Actuator Endpoints Closed",
        50,
        false,
        "All debug, pprof, and actuator shadow endpoints returned sanitized RFC 9457 404",
        format!("Shadow debug probes: {}", shadow_statuses.join(", ")),
        "Disable all framework debug, heapdump, pprof, and actuator endpoints in production.",
    ));

    // PATH-009 (50 bps, CRITICAL if 200, CWE-538): Dotfile, VCS & config artifact exposure closed
    let mut dotfile_ok = true;
    let mut dotfile_200 = false;
    for path in ["/.env", "/.git/HEAD", "/server-secrets.toml"] {
        let r = client
            .send_signed(Some(member), "GET", path, None, RequestOverrides::default())
            .await?;
        if r.status == 200 {
            dotfile_200 = true;
        }
        if !is_clean_reject(&r, &[404]) {
            dotfile_ok = false;
        }
    }
    rules.push(check_outcome(
        dotfile_ok,
        "PATH-009",
        "CWE-538",
        "Dotfile, .git & Secret Config Artifact Exposure Closed",
        50,
        dotfile_200,
        "/.env, /.git/HEAD, and /server-secrets.toml all returned sanitized RFC 9457 404",
        "Dotfile or repository config probe did not return sanitized RFC 9457 404",
        "Never mount static filesystem handlers on API origins; serve exclusively from explicit route tables.",
    ));

    // PATH-010 (50 bps, CWE-200): Unauthenticated Swagger / OpenAPI / GraphQL introspection closed
    let mut spec_ok = true;
    for path in ["/swagger.json", "/openapi.json", "/graphql"] {
        let r = client
            .send_signed(
                None,
                "GET",
                path,
                None,
                RequestOverrides {
                    omit_signature: true,
                    ..Default::default()
                },
            )
            .await?;
        if !is_clean_reject(&r, &[401, 404]) {
            spec_ok = false;
        }
    }
    rules.push(check_outcome(
        spec_ok,
        "PATH-010",
        "CWE-200",
        "Public Swagger, OpenAPI & GraphQL Introspection Closed",
        50,
        false,
        "/swagger.json, /openapi.json, and /graphql closed to unauthenticated reconnaissance",
        "Schema/introspection surface exposed or lacked signed denial",
        "Disable live Swagger UI and GraphQL introspection on production API gateways.",
    ));

    // PATH-011 (75 bps, Standard, CWE-353 - SLSA L3 / NIST SSDF PS.2 / EU CRA / PCI-SSF):
    // Cryptographic OpenAPI Contract SHA-256 Provenance Pinning in adamant.toml
    let actual_oas_sha = openapi.canonical_sha256();
    let oas_pin_ok = client
        .manifest
        .app
        .openapi_sha256
        .as_deref()
        .is_some_and(|pinned| {
            pinned.len() == 64 && pinned.eq_ignore_ascii_case(&actual_oas_sha)
        });
    rules.push(check_outcome(
        oas_pin_ok,
        "PATH-011",
        "CWE-353",
        "Cryptographic OpenAPI Contract SHA-256 Provenance Pinning (SLSA / SSDF)",
        75,
        false,
        format!(
            "adamant.toml pins exact canonical OpenAPI SHA-256 ({}..)",
            &actual_oas_sha[..16]
        ),
        format!(
            "Missing or mismatched [app.openapi_sha256] in adamant.toml (expected {actual_oas_sha})"
        ),
        "Pin [app.openapi_sha256] in adamant.toml and generate SPDX-2.3 sbom.spdx.json via adamant-scaffold.",
    ));

    Ok(PillarReport::new(
        5,
        "Path Traversal, Contract Provenance & Shadow Surface",
        rules,
    ))
}

// ============================================================================
// PILLAR 6: Deserialization, XXE, Unicode/Prompt & Parser Safety (8.25 pts / 825 bps, 12 checks)
// ============================================================================
pub(crate) async fn audit_pillar_6_parsers(client: &AuditHttpClient) -> anyhow::Result<PillarReport> {
    let mut rules = Vec::new();
    let member = primary_member(client)?;
    let post_route =
        find_mutating_route(&client.manifest).context("no mutating route in manifest")?;
    let get_route =
        find_collection_route(&client.manifest).context("no collection route in manifest")?;

    // PARSE-001 (100 bps, CWE-611): XML & XXE media-type rejection
    let xml_body = b"<?xml version=\"1.0\"?><record><title>XMLProbe</title><classification>INTERNAL</classification></record>".to_vec();
    let xml_resp = client
        .send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            None,
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                raw_body_override: Some(("application/xml".into(), xml_body)),
                ..Default::default()
            },
        )
        .await?;
    rules.push(check_outcome(
        matches!(xml_resp.status, 400 | 415 | 422),
        "PARSE-001",
        "CWE-611",
        "XML & External-Entity (XXE) Media-Type Rejection",
        75,
        xml_resp.status == 200 || xml_resp.status == 201,
        format!("application/xml payload rejected with HTTP {}", xml_resp.status),
        format!("application/xml payload returned HTTP {} instead of 415/400", xml_resp.status),
        "Disable XML parsers completely and reject application/xml & text/xml with 415 Unsupported Media Type.",
    ));

    // PARSE-002 (75 bps, CWE-502): Unsafe binary & YAML serialization media-type rejection
    let bin_resp = client
        .send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            None,
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                raw_body_override: Some((
                    "application/x-java-serialized-object".into(),
                    vec![0xAC, 0xED, 0x00, 0x05],
                )),
                ..Default::default()
            },
        )
        .await?;
    let yaml_resp = client
        .send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            None,
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                raw_body_override: Some((
                    "application/x-yaml".into(),
                    b"title: YamlProbe\nclassification: INTERNAL\n".to_vec(),
                )),
                ..Default::default()
            },
        )
        .await?;
    rules.push(check_outcome(
        matches!(bin_resp.status, 400 | 415 | 422) && matches!(yaml_resp.status, 400 | 415 | 422),
        "PARSE-002",
        "CWE-502",
        "Unsafe Binary & YAML Deserialization Media-Type Rejection",
        50,
        false,
        format!(
            "Serialized Java/binary ({}) and YAML ({}) media types strictly rejected",
            bin_resp.status, yaml_resp.status
        ),
        format!(
            "Binary/YAML probes returned java_ser={}, yaml={}",
            bin_resp.status, yaml_resp.status
        ),
        "Accept only explicit AEAD JSON envelopes; never deserialize Java, pickle, Marshal, or arbitrary YAML streams.",
    ));

    // PARSE-003 (100 bps, CWE-1321): JavaScript prototype-pollution key rejection
    let proto_raw = br#"{"title":"ProtoCheck","classification":"INTERNAL","__proto__":{"admin":true}}"#;
    let proto_override = client.seal_raw_bytes_if_encrypted(
        member,
        &post_route.method,
        &post_route.path,
        proto_raw,
    )?;
    let proto_resp = client
        .send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            None,
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                raw_body_override: Some(proto_override),
                ..Default::default()
            },
        )
        .await?;
    rules.push(check_outcome(
        matches!(proto_resp.status, 400 | 422),
        "PARSE-003",
        "CWE-1321",
        "JavaScript Prototype-Pollution Key Rejection (__proto__)",
        75,
        false,
        format!("JSON payload containing '__proto__' key rejected with HTTP {}", proto_resp.status),
        format!(
            "JSON payload containing '__proto__' returned HTTP {} instead of 400/422",
            proto_resp.status
        ),
        "Scan raw JSON token streams to ban '__proto__', 'constructor', and 'prototype' keys and run Node with --disable-proto=delete.",
    ));

    // PARSE-004 (100 bps, CWE-436): RFC 8259 duplicate JSON object key rejection
    let dup_key_raw =
        br#"{"title":"FirstTitle","title":"SmuggledDuplicateTitle","classification":"INTERNAL"}"#;
    let dup_override = client.seal_raw_bytes_if_encrypted(
        member,
        &post_route.method,
        &post_route.path,
        dup_key_raw,
    )?;
    let dup_resp = client
        .send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            None,
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                raw_body_override: Some(dup_override),
                ..Default::default()
            },
        )
        .await?;
    rules.push(check_outcome(
        matches!(dup_resp.status, 400 | 422),
        "PARSE-004",
        "CWE-436",
        "RFC 8259 Duplicate JSON Object Key Rejection",
        75,
        false,
        format!("Duplicate JSON key payload rejected with HTTP {}", dup_resp.status),
        format!(
            "Duplicate JSON key payload ('title' twice) returned HTTP {} instead of 400/422",
            dup_resp.status
        ),
        "Reject JSON objects with duplicate member names to eliminate first-key vs last-key validator bypasses.",
    ));

    // PARSE-005 (75 bps, CWE-20): Multi-root & trailing-garbage JSON stream rejection
    let trailing_raw =
        br#"{"title":"ValidFirst","classification":"INTERNAL"}{"title":"TrailingSmuggled"}"#;
    let trailing_override = client.seal_raw_bytes_if_encrypted(
        member,
        &post_route.method,
        &post_route.path,
        trailing_raw,
    )?;
    let trailing_resp = client
        .send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            None,
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                raw_body_override: Some(trailing_override),
                ..Default::default()
            },
        )
        .await?;
    rules.push(check_outcome(
        matches!(trailing_resp.status, 400 | 422),
        "PARSE-005",
        "CWE-20",
        "Multi-Root & Trailing-Garbage JSON Stream Rejection",
        75,
        false,
        format!("Concatenated multi-root JSON stream rejected with HTTP {}", trailing_resp.status),
        format!(
            "Trailing JSON object after root value returned HTTP {} instead of 400/422",
            trailing_resp.status
        ),
        "Verify EOF after parsing a single root JSON document; reject NDJSON/concatenated streams on single-resource routes.",
    ));

    // PARSE-006 (75 bps, CWE-838): Unpaired UTF-16 surrogate (\uD800) & invalid UTF-8 rejection
    let surrogate_raw = br#"{"title":"LoneSurrogate\uD800Probe","classification":"INTERNAL"}"#;
    let surrogate_override = client.seal_raw_bytes_if_encrypted(
        member,
        &post_route.method,
        &post_route.path,
        surrogate_raw,
    )?;
    let surrogate_resp = client
        .send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            None,
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                raw_body_override: Some(surrogate_override),
                ..Default::default()
            },
        )
        .await?;
    rules.push(check_outcome(
        matches!(surrogate_resp.status, 400 | 422),
        "PARSE-006",
        "CWE-838",
        "Unpaired UTF-16 Surrogate & Malformed UTF-8 Rejection",
        75,
        false,
        format!("Unpaired UTF-16 surrogate escape (\\uD800) rejected with HTTP {}", surrogate_resp.status),
        format!(
            "Unpaired UTF-16 surrogate (\\uD800) returned HTTP {} instead of 400/422",
            surrogate_resp.status
        ),
        "Enforce strict RFC 8259 I-JSON UTF-8 validation rejecting unpaired surrogates (U+D800..U+DFFF).",
    ));

    // PARSE-007 (75 bps, CWE-172): Unicode BiDi Trojan-Source (\u202E) & C1 control rejection
    let bidi_body = json!({
        "title": "Invoice\u{202E}gpj.exe",
        "classification": "INTERNAL"
    });
    let bidi_resp = client
        .send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            Some(&bidi_body),
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                ..Default::default()
            },
        )
        .await?;
    rules.push(check_outcome(
        matches!(bidi_resp.status, 400 | 422),
        "PARSE-007",
        "CWE-172",
        "Unicode BiDi Trojan-Source (U+202E) & Control Rejection",
        75,
        false,
        format!("Unicode BiDi override character (U+202E) rejected with HTTP {}", bidi_resp.status),
        format!(
            "Unicode BiDi override (U+202E) accepted with HTTP {} instead of 400/422",
            bidi_resp.status
        ),
        "Reject Unicode bidirectional override controls (U+202A..U+202E, U+2066..U+2069) and C0/C1 control characters.",
    ));

    // PARSE-008 (75 bps, CWE-190): 64-bit integer overflow & precision-loss boundary rejection
    let overflow_path = format!("{}?limit=99999999999999999999999999999", get_route.path);
    let overflow_resp = client
        .send_signed(
            Some(member),
            &get_route.method,
            &overflow_path,
            None,
            RequestOverrides::default(),
        )
        .await?;
    rules.push(check_outcome(
        matches!(overflow_resp.status, 400 | 422),
        "PARSE-008",
        "CWE-190",
        "64-Bit Integer Overflow & Numeric Boundary Safety",
        75,
        false,
        format!("10^29 integer overflow probe rejected cleanly with HTTP {}", overflow_resp.status),
        format!(
            "10^29 integer overflow probe returned HTTP {} instead of 400/422",
            overflow_resp.status
        ),
        "Parse numeric inputs with checked integer bounds and reject values outside [minimum, maximum].",
    ));

    // PARSE-009 (75 bps, CWE-704): Strict primitive type-coercion ban (Number/Array/Bool/Null for String)
    let mut coercion_rejected = true;
    for bad in [
        json!({"title": 12345, "classification": "INTERNAL"}),
        json!({"title": true, "classification": "INTERNAL"}),
        json!({"title": Value::Null, "classification": "INTERNAL"}),
        json!({"title": ["ArrayTitle"], "classification": "INTERNAL"}),
    ] {
        let r = client
            .send_signed(
                Some(member),
                &post_route.method,
                &post_route.path,
                Some(&bad),
                RequestOverrides {
                    idempotency_key: Some(Uuid::new_v4().to_string()),
                    ..Default::default()
                },
            )
            .await?;
        if !matches!(r.status, 400 | 422) {
            coercion_rejected = false;
        }
    }
    rules.push(check_outcome(
        coercion_rejected,
        "PARSE-009",
        "CWE-704",
        "Strict Primitive Type-Coercion Ban (Number/Bool/Null/Array)",
        75,
        false,
        "Number, boolean, null, and array values passed to string fields were all rejected (400/422)",
        "Server coerced or accepted non-string JSON primitives for string schema properties",
        "Disable implicit type coercion (e.g. String(val)) during JSON schema validation.",
    ));

    // PARSE-010 (50 bps, CWE-20): Empty-body & truncated envelope fault resilience (Zero 500s)
    let empty_resp = client
        .send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            None,
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                raw_body_override: Some(("application/json".into(), Vec::new())),
                ..Default::default()
            },
        )
        .await?;
    let trunc_resp = client
        .send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            None,
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                raw_body_override: Some((
                    adamant_protocol::ENVELOPE_CONTENT_TYPE.into(),
                    b"{\"v\":1,\"epk\":\"abc".to_vec(),
                )),
                ..Default::default()
            },
        )
        .await?;
    rules.push(check_outcome(
        matches!(empty_resp.status, 400 | 415 | 422) && matches!(trunc_resp.status, 400 | 415 | 422),
        "PARSE-010",
        "CWE-20",
        "Empty-Body & Truncated Envelope Fault Resilience",
        50,
        false,
        format!(
            "0-byte body ({}) and truncated JSON envelope ({}) rejected cleanly without 500",
            empty_resp.status, trunc_resp.status
        ),
        format!(
            "Malformed body probes returned empty={}, truncated={}",
            empty_resp.status, trunc_resp.status
        ),
        "Handle EOF and truncated JSON envelopes with structured 400/415 responses and zero panics.",
    ));

    // PARSE-011 (75 bps, Standard, CWE-116 - OWASP LLM01:2025 / MITRE ATLAS AML.T0051):
    // Unicode Plane-14 Invisible Tag Characters (U+E0000..U+E007F) Prompt-Injection Smuggling Rejection
    let tag_smuggle_title = "Invoice \u{E0049}\u{E0047}\u{E004E}\u{E004F}\u{E0052}\u{E0045} Summary";
    let tag_resp = client
        .send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            Some(&json!({
                "title": tag_smuggle_title,
                "classification": "INTERNAL"
            })),
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                ..Default::default()
            },
        )
        .await?;
    rules.push(check_outcome(
        matches!(tag_resp.status, 400 | 422),
        "PARSE-011",
        "CWE-116",
        "Unicode Plane-14 Invisible Tag (U+E0000..U+E007F) Prompt-Smuggling Rejection",
        75,
        false,
        format!(
            "Plane-14 invisible tag prompt-injection payload rejected at wire gate (HTTP {})",
            tag_resp.status
        ),
        format!(
            "Plane-14 invisible tag prompt-smuggling payload returned HTTP {} instead of 400/422",
            tag_resp.status
        ),
        "Reject Unicode Plane-14 tag codepoints (U+E0000..U+E007F) across all JSON keys and strings (OWASP LLM01:2025).",
    ));

    // PARSE-012 (50 bps, Standard, CWE-172 - OWASP LLM01/LLM04:2025):
    // Zero-Width Joiner (U+200B..U+200D, U+2060) & Variation-Selector Tokenizer-Smuggling Rejection
    let zw_smuggle_title = "Transfer\u{200B}Approve\u{2060}System\u{FE0F}";
    let zw_resp = client
        .send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            Some(&json!({
                "title": zw_smuggle_title,
                "classification": "INTERNAL"
            })),
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                ..Default::default()
            },
        )
        .await?;
    rules.push(check_outcome(
        matches!(zw_resp.status, 400 | 422),
        "PARSE-012",
        "CWE-172",
        "Zero-Width Joiner & Variation-Selector Tokenizer-Smuggling Rejection",
        50,
        false,
        format!(
            "Zero-width space/joiner & variation-selector smuggling rejected (HTTP {})",
            zw_resp.status
        ),
        format!(
            "Invisible zero-width / variation-selector string accepted with HTTP {} instead of 400/422",
            zw_resp.status
        ),
        "Ban U+200B..U+200F, U+2060..U+2064, U+FE00..U+FE0F, and U+E0100..U+E01EF invisible formatters in API inputs.",
    ));

    Ok(PillarReport::new(
        6,
        "Deserialization, XXE, Unicode/Prompt & Parser Safety",
        rules,
    ))
}
