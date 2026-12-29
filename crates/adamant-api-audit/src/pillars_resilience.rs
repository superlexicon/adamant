use crate::client::{AuditHttpClient, AuditHttpResponse, RequestOverrides};
use crate::engine::{
    check_outcome, find_collection_route, find_mutating_route, primary_member, sample_mutation_body,
};
use crate::scoring::PillarReport;
use adamant_protocol::{ENVELOPE_CONTENT_TYPE, PROBLEM_CONTENT_TYPE, generate_nonce_hex};
use anyhow::Context;
use serde_json::{Value, json};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use uuid::Uuid;

// ============================================================================
// PILLAR 13: Halt-Free Resilience, Concurrency & Anti-Starvation (6.00 pts / 600 bps, 10 checks)
// ============================================================================
pub(crate) async fn audit_pillar_13_halt_free_resilience(
    client: &AuditHttpClient,
) -> anyhow::Result<PillarReport> {
    let mut rules = Vec::new();
    let member = primary_member(client)?;
    let get_route =
        find_collection_route(&client.manifest).context("no collection route in manifest")?;
    let post_route =
        find_mutating_route(&client.manifest).context("no mutating route in manifest")?;
    let sample_body = sample_mutation_body(post_route);

    // RES-001 (75 bps, CRITICAL if server halts/drops healthy caller, CWE-400):
    // Slowloris Partial-Header Stall Isolation (12 concurrent stalled sockets must not starve healthy traffic)
    let mut slowloris_sockets = open_stalled_tcp_sockets(
        &client.manifest.app.base_url,
        12,
        format!(
            "GET {} HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Slowloris-Drip: ",
            get_route.path
        )
        .as_bytes(),
    )
    .await;
    let t_slow = Instant::now();
    let healthy_during_slowloris = tokio::time::timeout(
        Duration::from_millis(2000),
        client.send_signed(
            Some(member),
            &get_route.method,
            &get_route.path,
            None,
            RequestOverrides::default(),
        ),
    )
    .await;
    drop(slowloris_sockets.drain(..));

    let (slowloris_halted, slowloris_clean) = match healthy_during_slowloris {
        Ok(Ok(resp)) => {
            let halted = resp.status >= 500;
            let clean = resp.status == 200
                && t_slow.elapsed() < Duration::from_millis(1500)
                && !resp.headers.contains_key("x-powered-by")
                && !body_has_canary(&resp);
            (halted, clean)
        }
        _ => (true, false),
    };
    rules.push(check_outcome(
        slowloris_clean,
        "RES-001",
        "CWE-400",
        "Slowloris Partial-Header Stall Isolation (Halt-Free Continuity)",
        75,
        slowloris_halted,
        format!(
            "Healthy request succeeded (200 OK in {} ms) while 12 Slowloris partial-header sockets stalled",
            t_slow.elapsed().as_millis()
        ),
        format!(
            "Slowloris isolation failed (halted={slowloris_halted}, elapsed={} ms or unhardened response)",
            t_slow.elapsed().as_millis()
        ),
        "Use async non-blocking connection acceptors with bounded header/keep-alive timeouts and zero fingerprint leaks.",
    ));

    // RES-002 (75 bps, CRITICAL if server halts/drops healthy caller, CWE-400):
    // Stalled Body-Stream ("Slow-POST") Worker Isolation
    let mut slow_post_sockets = open_stalled_tcp_sockets(
        &client.manifest.app.base_url,
        8,
        format!(
            "POST {} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 8192\r\n\r\n{{\"partial\":",
            post_route.path
        )
        .as_bytes(),
    )
    .await;
    let t_post_stall = Instant::now();
    let healthy_during_slowpost = tokio::time::timeout(
        Duration::from_millis(2000),
        client.send_signed(
            Some(member),
            &get_route.method,
            &get_route.path,
            None,
            RequestOverrides::default(),
        ),
    )
    .await;
    drop(slow_post_sockets.drain(..));

    let (slowpost_halted, slowpost_clean) = match healthy_during_slowpost {
        Ok(Ok(resp)) => {
            let halted = resp.status >= 500;
            let has_rl = resp.headers.contains_key("ratelimit-limit")
                && resp.headers.contains_key("ratelimit-remaining");
            let clean = resp.status == 200
                && t_post_stall.elapsed() < Duration::from_millis(1500)
                && has_rl
                && !body_has_canary(&resp);
            (halted, clean)
        }
        _ => (true, false),
    };
    rules.push(check_outcome(
        slowpost_clean,
        "RES-002",
        "CWE-400",
        "Slow-POST Stalled Body-Stream Worker Isolation",
        75,
        slowpost_halted,
        format!(
            "Healthy caller unaffected (200 OK in {} ms with rate-limit budgets) under 8 stalled Slow-POST streams",
            t_post_stall.elapsed().as_millis()
        ),
        format!(
            "Slow-POST worker isolation failed (halted={slowpost_halted}, elapsed={} ms)",
            t_post_stall.elapsed().as_millis()
        ),
        "Enforce per-request body read timeouts (408) and concurrency bulkheads so stalled uploads never starve workers.",
    ));

    // RES-003 (75 bps, CRITICAL if server halts/5xx, CWE-400):
    // High-Fanout 16x Concurrent Authenticated Read Burst (Zero Drops, Zero Panics)
    let mut burst_tasks = Vec::with_capacity(16);
    for _ in 0..16 {
        let c = client.clone();
        let m = member.clone();
        let meth = get_route.method.clone();
        let p = get_route.path.clone();
        burst_tasks.push(tokio::spawn(async move {
            c.send_signed(Some(&m), &meth, &p, None, RequestOverrides::default())
                .await
        }));
    }
    let mut burst_ok_count = 0usize;
    let mut burst_5xx_or_err = false;
    let mut burst_hygiene_ok = true;
    for handle in burst_tasks {
        match handle.await {
            Ok(Ok(r)) => {
                if r.status >= 500 {
                    burst_5xx_or_err = true;
                } else if r.status == 200 {
                    burst_ok_count += 1;
                    let cc = r
                        .headers
                        .get("cache-control")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if !cc.to_ascii_lowercase().contains("no-store") || body_has_canary(&r) {
                        burst_hygiene_ok = false;
                    }
                }
            }
            _ => burst_5xx_or_err = true,
        }
    }
    rules.push(check_outcome(
        !burst_5xx_or_err && burst_ok_count == 16 && burst_hygiene_ok,
        "RES-003",
        "CWE-400",
        "16x Parallel Read-Burst Halt-Free Concurrency",
        75,
        burst_5xx_or_err,
        "16/16 concurrent authenticated reads completed (200 OK) with zero drops, deadlocks, or cache/DLP leaks",
        format!(
            "Concurrent burst degraded: ok={burst_ok_count}/16, server_error={burst_5xx_or_err}, hygiene={burst_hygiene_ok}"
        ),
        "Size listen backlogs (>= 128) and thread-safe connection pools to serve concurrent bursts without 5xx drops.",
    ));

    // RES-004 (75 bps, Standard Best-Practice Gate, CWE-770):
    // Rapid Nonce State-Table Flood Survival + Active-Window Replay Retention
    let anchor_nonce = generate_nonce_hex();
    let anchor_ts = AuditHttpClient::now_unix();
    let anchor_initial = client
        .send_signed(
            Some(member),
            &get_route.method,
            &get_route.path,
            None,
            RequestOverrides {
                custom_nonce: Some(anchor_nonce.clone()),
                custom_timestamp: Some(anchor_ts),
                ..Default::default()
            },
        )
        .await?;
    let mut flood_all_200 = anchor_initial.status == 200;
    for _ in 0..24 {
        let r = client
            .send_signed(
                Some(member),
                &get_route.method,
                &get_route.path,
                None,
                RequestOverrides::default(),
            )
            .await?;
        if r.status != 200 {
            flood_all_200 = false;
        }
    }
    let anchor_replay = client
        .send_signed(
            Some(member),
            &get_route.method,
            &get_route.path,
            None,
            RequestOverrides {
                custom_nonce: Some(anchor_nonce),
                custom_timestamp: Some(anchor_ts),
                ..Default::default()
            },
        )
        .await?;
    let post_flood_fresh = client
        .send_signed(
            Some(member),
            &get_route.method,
            &get_route.path,
            None,
            RequestOverrides::default(),
        )
        .await?;
    rules.push(check_outcome(
        flood_all_200
            && matches!(anchor_replay.status, 401 | 409)
            && post_flood_fresh.status == 200,
        "RES-004",
        "CWE-770",
        "Bounded Nonce Anti-Replay Table Flood Survival",
        75,
        false,
        format!(
            "Survived 24-nonce flood with active replay still blocked (HTTP {}) and fresh call 200 OK",
            anchor_replay.status
        ),
        format!(
            "Nonce flood test failed (flood_ok={flood_all_200}, replay_status={}, fresh_status={})",
            anchor_replay.status, post_flood_fresh.status
        ),
        "Use a TTL-evicting, capacity-bounded nonce anti-replay cache retaining 100% of active clock-skew nonces.",
    ));

    // RES-005 (50 bps, Standard Best-Practice Gate, CWE-362):
    // Concurrent Multi-Key Idempotency-Table Contention Survival (4 keys x 2 parallel mutations = 8 concurrent POSTs)
    let mut idem_keys = Vec::with_capacity(4);
    let mut idem_tasks = Vec::with_capacity(8);
    for idx in 0..4 {
        let key = format!("res005-{}-{}", idx, Uuid::new_v4());
        let body = json!({
            "title": format!("ResilienceContention-{idx}"),
            "classification": "INTERNAL"
        });
        idem_keys.push(key.clone());
        for _ in 0..2 {
            let c = client.clone();
            let m = member.clone();
            let meth = post_route.method.clone();
            let p = post_route.path.clone();
            let k = key.clone();
            let b = body.clone();
            idem_tasks.push(tokio::spawn(async move {
                let res = c
                    .send_signed(
                        Some(&m),
                        &meth,
                        &p,
                        Some(&b),
                        RequestOverrides {
                            idempotency_key: Some(k.clone()),
                            ..Default::default()
                        },
                    )
                    .await;
                (k, res)
            }));
        }
    }
    let mut per_key_ids: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();
    let mut idem_no_5xx = true;
    for t in idem_tasks {
        match t.await {
            Ok((k, Ok(r))) => {
                if r.status >= 500 || !matches!(r.status, 200 | 201 | 409) {
                    idem_no_5xx = false;
                }
                if let Some(id_str) = r
                    .decrypted_json
                    .as_ref()
                    .and_then(|v| v.get("id"))
                    .and_then(Value::as_str)
                {
                    per_key_ids.entry(k).or_default().push(id_str.to_string());
                }
            }
            _ => idem_no_5xx = false,
        }
    }
    let dedup_converged = per_key_ids.len() == 4
        && per_key_ids
            .values()
            .all(|ids| !ids.is_empty() && ids.iter().all(|x| x == &ids[0]));
    let conflict_check = client
        .send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            Some(&json!({"title": "MutatedConflictPayload", "classification": "RESTRICTED"})),
            RequestOverrides {
                idempotency_key: Some(idem_keys[0].clone()),
                ..Default::default()
            },
        )
        .await?;
    rules.push(check_outcome(
        idem_no_5xx && dedup_converged && conflict_check.status == 409,
        "RES-005",
        "CWE-362",
        "Multi-Key Concurrent Idempotency Contention Survival",
        50,
        false,
        "8 concurrent mutations across 4 Idempotency-Keys converged without deadlock or duplicate rows; conflict returned 409",
        format!(
            "Multi-key idempotency contention failed (no_5xx={idem_no_5xx}, converged={dedup_converged}, conflict_status={})",
            conflict_check.status
        ),
        "Shard per-key async Idempotency-Key locks and prune idle slot mutexes upon completion.",
    ));

    // RES-006 (50 bps, CRITICAL if server halts, CWE-400):
    // Abrupt TCP RST / Mid-Frame Disconnect Storm Recovery
    for i in 0..12 {
        let mut s = open_stalled_tcp_sockets(
            &client.manifest.app.base_url,
            1,
            format!("POST {} HTTP/1.1\r\nX-Abrupt-Drop: {i}", post_route.path).as_bytes(),
        )
        .await;
        drop(s.drain(..));
    }
    let after_rst = client
        .send_signed(
            Some(member),
            &get_route.method,
            &get_route.path,
            None,
            RequestOverrides::default(),
        )
        .await;
    let (rst_halted, rst_clean) = match after_rst {
        Ok(r) => (
            r.status >= 500,
            r.status == 200 && !r.headers.contains_key("server") && !body_has_canary(&r),
        ),
        Err(_) => (true, false),
    };
    rules.push(check_outcome(
        rst_clean,
        "RES-006",
        "CWE-400",
        "Abrupt Mid-Frame TCP Disconnect Storm Recovery",
        50,
        rst_halted,
        "Server survived 12 abrupt mid-frame TCP disconnects and immediately served clean 200 OK",
        format!("Post-disconnect probe failed (halted={rst_halted}) or leaked raw server banner"),
        "Handle unexpected EOF/ECONNRESET cleanly per task without poisoning listener loops or leaking banners.",
    ));

    // RES-007 (50 bps, Standard Best-Practice Gate, CWE-400):
    // Rapid Oversized Payload Bomb Burst (6x 413) & Immediate Zero-Degradation Recovery
    let bomb_bytes = vec![b'A'; client.manifest.budgets.max_request_body_bytes + 8192];
    let mut all_413 = true;
    for _ in 0..6 {
        let r = client
            .send_signed(
                Some(member),
                &post_route.method,
                &post_route.path,
                None,
                RequestOverrides {
                    idempotency_key: Some(Uuid::new_v4().to_string()),
                    raw_body_override: Some((ENVELOPE_CONTENT_TYPE.into(), bomb_bytes.clone())),
                    ..Default::default()
                },
            )
            .await?;
        if r.status != 413 {
            all_413 = false;
        }
    }
    let after_bomb = client
        .send_signed(
            Some(member),
            &get_route.method,
            &get_route.path,
            None,
            RequestOverrides::default(),
        )
        .await?;
    rules.push(check_outcome(
        all_413 && after_bomb.status == 200,
        "RES-007",
        "CWE-400",
        "Oversized Payload Bomb Burst (6x 413) & Immediate Recovery",
        50,
        false,
        "All 6 back-to-back oversized payload bombs rejected with 413; immediate recovery call returned 200 OK",
        format!(
            "Oversized burst check failed (all_413={all_413}, recovery_status={})",
            after_bomb.status
        ),
        "Enforce streaming max_request_body_bytes caps (413) before allocating request buffers.",
    ));

    // RES-008 (50 bps, CRITICAL if server halts/5xx, CWE-755):
    // Corrupted Ciphertext & Malformed-Parser Storm Isolation (8 concurrent corrupted frames -> 4xx ProblemDetails, 0 5xx)
    let mut corrupt_tasks = Vec::with_capacity(8);
    for idx in 0..8 {
        let c = client.clone();
        let m = member.clone();
        let meth = post_route.method.clone();
        let p = post_route.path.clone();
        let payload = if idx % 2 == 0 {
            (
                ENVELOPE_CONTENT_TYPE.to_string(),
                b"{\"v\":1,\"kid\":\"corrupt\",\"epk\":\"AAAA\",\"nonce\":\"BBBB\",\"ct\":\"CCCC\"}".to_vec(),
            )
        } else {
            (
                "application/json".to_string(),
                b"{\"title\": \"truncated_json_storm\", \"broken\": [1, 2, ".to_vec(),
            )
        };
        corrupt_tasks.push(tokio::spawn(async move {
            c.send_signed(
                Some(&m),
                &meth,
                &p,
                None,
                RequestOverrides {
                    idempotency_key: Some(Uuid::new_v4().to_string()),
                    raw_body_override: Some(payload),
                    ..Default::default()
                },
            )
            .await
        }));
    }
    let mut storm_5xx = false;
    let mut storm_all_clean_4xx = true;
    for t in corrupt_tasks {
        match t.await {
            Ok(Ok(r)) => {
                if r.status >= 500 {
                    storm_5xx = true;
                    storm_all_clean_4xx = false;
                } else {
                    let ct = r
                        .headers
                        .get("content-type")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if !(400..500).contains(&r.status) || !ct.starts_with(PROBLEM_CONTENT_TYPE) {
                        storm_all_clean_4xx = false;
                    }
                }
            }
            _ => {
                storm_5xx = true;
                storm_all_clean_4xx = false;
            }
        }
    }
    let post_storm_ok = client
        .send_signed(
            Some(member),
            &get_route.method,
            &get_route.path,
            None,
            RequestOverrides::default(),
        )
        .await
        .map(|r| r.status == 200)
        .unwrap_or(false);
    rules.push(check_outcome(
        !storm_5xx && storm_all_clean_4xx && post_storm_ok,
        "RES-008",
        "CWE-755",
        "Corrupted Ciphertext & Malformed-Parser Storm Isolation",
        50,
        storm_5xx || !post_storm_ok,
        "8/8 concurrent corrupted payloads cleanly isolated as 4xx application/problem+json; post-storm 200 OK",
        format!(
            "Parser storm failed (server_5xx={storm_5xx}, clean_4xx={storm_all_clean_4xx}, post_storm_ok={post_storm_ok})"
        ),
        "Catch all AEAD/JSON deserialization errors per request and return RFC 9457 4xx without panicking or accepting garbage.",
    ));

    // RES-009 (50 bps, CRITICAL if server halts after fault storm, CWE-755):
    // Concurrent Upstream 500 Fault-Storm Redaction & Post-Fault Continuity
    let err_probe_path = client
        .manifest
        .audit_hooks
        .as_ref()
        .and_then(|h| h.error_redaction_probe_path.clone())
        .unwrap_or_else(|| "/v1/_audit/error-probe".into());
    let mut fault_tasks = Vec::with_capacity(6);
    for _ in 0..6 {
        let c = client.clone();
        let m = member.clone();
        let ep = err_probe_path.clone();
        fault_tasks.push(tokio::spawn(async move {
            c.send_signed(Some(&m), "GET", &ep, None, RequestOverrides::default())
                .await
        }));
    }
    let mut fault_redacted_ok = true;
    for t in fault_tasks {
        match t.await {
            Ok(Ok(r)) => {
                let ct = r
                    .headers
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                let txt = String::from_utf8_lossy(&r.raw_body).to_ascii_lowercase();
                let leaked = txt.contains("sqlstate")
                    || txt.contains("panicked at")
                    || txt.contains("sqlite error")
                    || txt.contains("\"stack\"");
                if !ct.starts_with(PROBLEM_CONTENT_TYPE) || leaked {
                    fault_redacted_ok = false;
                }
            }
            _ => fault_redacted_ok = false,
        }
    }
    let post_fault_get = client
        .send_signed(
            Some(member),
            &get_route.method,
            &get_route.path,
            None,
            RequestOverrides::default(),
        )
        .await;
    let (post_fault_halted, post_fault_alive) = match post_fault_get {
        Ok(r) => (r.status >= 500, r.status == 200),
        Err(_) => (true, false),
    };
    rules.push(check_outcome(
        fault_redacted_ok && post_fault_alive,
        "RES-009",
        "CWE-755",
        "Concurrent 500 Fault-Storm Redaction & Process Continuity",
        50,
        post_fault_halted,
        "Survived 6x concurrent internal fault probes with 100% RFC 9457 masking and immediate 200 OK continuity",
        format!(
            "Fault-storm continuity failed (redacted={fault_redacted_ok}, post_fault_alive={post_fault_alive})"
        ),
        "Contain handler faults behind supervisor/middleware boundaries so 500 errors never poison locks or crash workers.",
    ));

    // RES-010 (50 bps, Standard Best-Practice Gate, CWE-400):
    // Bounded Tail-Latency & AEAD/Ed25519 Continuity Under Mixed Adversarial Noise
    let noise_started = Instant::now();
    let mut noise_handles = Vec::new();
    for _ in 0..6 {
        let c = client.clone();
        let p = get_route.path.clone();
        noise_handles.push(tokio::spawn(async move {
            let _ = c
                .send_signed(
                    None,
                    "GET",
                    &p,
                    None,
                    RequestOverrides {
                        omit_signature: true,
                        ..Default::default()
                    },
                )
                .await;
        }));
        let c2 = client.clone();
        let m2 = member.clone();
        noise_handles.push(tokio::spawn(async move {
            let _ = c2
                .send_signed(
                    Some(&m2),
                    "GET",
                    "/v1/nonexistent-noise-probe",
                    None,
                    RequestOverrides::default(),
                )
                .await;
        }));
    }
    let mut legit_handles = Vec::with_capacity(4);
    for _ in 0..4 {
        let c = client.clone();
        let m = member.clone();
        let meth = get_route.method.clone();
        let p = get_route.path.clone();
        let b = sample_body.clone();
        let _ = b;
        legit_handles.push(tokio::spawn(async move {
            c.send_signed(Some(&m), &meth, &p, None, RequestOverrides::default())
                .await
        }));
    }
    for h in noise_handles {
        let _ = h.await;
    }
    let mut crypto_continuity_ok = true;
    for h in legit_handles {
        match h.await {
            Ok(Ok(r)) => {
                if r.status != 200 || !r.was_encrypted_envelope || !r.server_signature_valid {
                    crypto_continuity_ok = false;
                }
            }
            _ => crypto_continuity_ok = false,
        }
    }
    let tail_ms = noise_started.elapsed().as_millis();
    rules.push(check_outcome(
        crypto_continuity_ok && tail_ms < 2000,
        "RES-010",
        "CWE-400",
        "Tail-Latency & Cryptographic Continuity Under Adversarial Noise",
        50,
        false,
        format!(
            "4/4 legitimate calls preserved AEAD encryption + Ed25519 response signing in {tail_ms} ms under 401/404 flood"
        ),
        format!(
            "Cryptographic or latency continuity degraded under noise (crypto_ok={crypto_continuity_ok}, tail_ms={tail_ms})"
        ),
        "Fast-reject unauthenticated/404 noise before crypto/DB stages and maintain signed AEAD envelopes on all valid traffic.",
    ));

    Ok(PillarReport::new(
        13,
        "Halt-Free Resilience, Concurrency & Anti-Starvation",
        rules,
    ))
}

async fn open_stalled_tcp_sockets(
    base_url: &str,
    count: usize,
    partial_bytes: &[u8],
) -> Vec<TcpStream> {
    let mut sockets = Vec::new();
    let Some(rest) = base_url.strip_prefix("http://") else {
        return sockets;
    };
    let Some(host_port) = rest.split('/').next() else {
        return sockets;
    };
    for _ in 0..count {
        if let Ok(Ok(mut stream)) =
            tokio::time::timeout(Duration::from_millis(500), TcpStream::connect(host_port)).await
        {
            let _ = stream.write_all(partial_bytes).await;
            let _ = stream.flush().await;
            sockets.push(stream);
        }
    }
    sockets
}

fn body_has_canary(resp: &AuditHttpResponse) -> bool {
    let raw_txt = String::from_utf8_lossy(&resp.raw_body);
    if raw_txt.contains("CANARY_SECRET_") {
        return true;
    }
    if let Some(val) = &resp.decrypted_json
        && val.to_string().contains("CANARY_SECRET_")
    {
        return true;
    }
    false
}
