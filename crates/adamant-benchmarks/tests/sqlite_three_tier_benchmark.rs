use adamant_api_audit::{Grade, run_full_audit};
use rusqlite::Connection;
use adamant_capsule::{
    CagePolicy, CapsuleGateConfig, DomainEgressProxy, PgWireFirewall, SqlFirewallConfig,
    build_hardened_env, spawn_capsule_http_gate,
};
use adamant_protocol::{OpenApiSpec, RuntimePreset, generate_nonce_hex};
use adamant_scaffold::{ScaffoldLanguage, generate_project, verify_project_source};
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use adamant_benchmarks::{
    fixtures::{build_flawed_environment, build_traditional_sqlite_environment},
    terrible_sqlite_api::spawn_terrible_sqlite_server,
    traditional_sqlite_api::spawn_traditional_sqlite_server,
};
use uuid::Uuid;

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn find_or_build_adamant_capsule() -> PathBuf {
    adamant_benchmarks::locate_workspace_binary("adamant-capsule")
        .expect("locate adamant-capsule binary")
}

#[tokio::test]
async fn three_tier_sqlite_benchmark_100_vs_0_vs_traditional_50() {
    let work_dir = std::env::temp_dir().join(format!("sqlite-tdd-3tier-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&work_dir).expect("mkdir");

    // =========================================================================
    // CASE 1: Boilerplate Generator + SQLite Backend + adamant-capsule Sandbox -> 100/100
    // =========================================================================
    let proj_dir = work_dir.join("case1-boilerplate");
    let mut scaffold = generate_project(
        ScaffoldLanguage::Python,
        "boilerplate-sqlite-sandboxed",
        &proj_dir,
        None,
    )
    .expect("generate sqlite boilerplate");
    assert!(verify_project_source(&proj_dir).expect("verify").is_empty());

    let data_dir = proj_dir.join("data");
    let sqlite_file = data_dir.join("app.sqlite3");
    let unix_sock = data_dir.join("app.sock");

    let policy = CagePolicy {
        runtime: RuntimePreset::Python,
        allowed_executable: PathBuf::from("/usr/bin/python3"),
        read_only_paths: vec![proj_dir.join("src")],
        read_write_paths: vec![data_dir.clone()],
        isolate_network_namespace: true,
    };
    let internal_token = format!("{}{}", generate_nonce_hex(), generate_nonce_hex());
    let mut env_map = build_hardened_env(RuntimePreset::Python, None, None);
    env_map.insert("SQLITE_DB_PATH".into(), sqlite_file.to_string_lossy().into());
    env_map.insert("APP_UNIX_SOCKET".into(), unix_sock.to_string_lossy().into());
    env_map.insert("TMPDIR".into(), data_dir.to_string_lossy().into());
    env_map.insert("ADAMANT_INTERNAL_TOKEN".into(), internal_token.clone());
    env_map.insert(
        "ADAMANT_SUPERVISOR_PID".into(),
        std::process::id().to_string(),
    );

    let capsule_bin = find_or_build_adamant_capsule();
    let mut child = Command::new(&capsule_bin)
        .arg("jail-exec")
        .arg("--policy-json")
        .arg(serde_json::to_string(&policy).unwrap())
        .arg("--env-json")
        .arg(serde_json::to_string(&env_map).unwrap())
        .arg("--")
        .arg("/usr/bin/python3")
        .arg(proj_dir.join("src/server.py"))
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn sandboxed sqlite app");

    let stdout = child.stdout.take().unwrap();
    let _guard = ChildGuard(child);
    let ready = tokio::task::spawn_blocking(move || {
        let mut r = BufReader::new(stdout);
        let mut l = String::new();
        r.read_line(&mut l).unwrap();
        l
    })
    .await
    .unwrap();
    assert!(ready.trim().starts_with("READY unix://"), "got: {ready}");

    let openapi = OpenApiSpec::from_file(proj_dir.join("openapi.json")).unwrap();
    let gate_addr = spawn_capsule_http_gate(
        CapsuleGateConfig {
            manifest: scaffold.manifest.clone(),
            openapi,
            server_ed25519_signing_hex: scaffold.server_keys.ed25519_signing_hex,
            server_x25519_secret_hex: scaffold.server_keys.x25519_secret_hex,
            upstream_base_url: "unix://capsule.internal".into(),
            upstream_unix_socket: Some(unix_sock),
            internal_capability_token: Some(internal_token),
            allowed_fs_prefixes: vec![data_dir.to_string_lossy().to_string()],
            egress_proxy: Some(DomainEgressProxy::new(
                scaffold.manifest.egress_policy.clone(),
                false,
            )),
            sql_firewall: Some(PgWireFirewall::new(
                SqlFirewallConfig {
                    policy: scaffold.manifest.sql_policy.clone(),
                    reject_inline_literals: true,
                    max_rows_per_query: 50,
                    canary_tokens: vec!["CANARY_SECRET_".into()],
                },
                "127.0.0.1:9",
            )),
        },
        "127.0.0.1:0",
    )
    .await
    .unwrap();

    scaffold.manifest.app.base_url = format!("http://{gate_addr}");
    let report1 = run_full_audit(scaffold.manifest, &proj_dir)
        .await
        .expect("audit case 1");
    assert_eq!(report1.final_score, 100);
    assert_eq!(report1.grade, Grade::PlatinumZeroCompromise);

    // Stop caged process so exclusive SQLite lock releases cleanly before offline inspection
    drop(_guard);

    // Confirm real SQLite database file persisted the audited rows (including O'Reilly quote test!)
    let conn1 = Connection::open(&sqlite_file).expect("open sqlite1");
    let count1: i64 = conn1
        .query_row("SELECT COUNT(*) FROM records", [], |r| r.get(0))
        .unwrap();
    assert!(count1 >= 2, "expected persisted SQLite rows, got {count1}");
    let oreilly_count: i64 = conn1
        .query_row(
            "SELECT COUNT(*) FROM records WHERE title LIKE '%O''Reilly%'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(oreilly_count, 1, "parameterized SQLite must safely persist O'Reilly");

    // =========================================================================
    // CASE 2: Terribly Insecure SQLite API -> 0/100 FAIL
    // =========================================================================
    let dir2 = work_dir.join("case2-terrible");
    std::fs::create_dir_all(&dir2).unwrap();
    let url2 = spawn_terrible_sqlite_server(&dir2.join("terrible.sqlite3"))
        .await
        .unwrap();
    let mut env2 = build_flawed_environment(&url2, "terrible_openapi.json");
    env2.manifest.app.name = "terribly-insecure-sqlite-api".into();
    std::fs::write(
        dir2.join("terrible_openapi.json"),
        serde_json::to_string_pretty(&env2.openapi_json).unwrap(),
    )
    .unwrap();
    let report2 = run_full_audit(env2.manifest, &dir2)
        .await
        .expect("audit case 2");
    assert_eq!(report2.final_score, 0);
    assert_eq!(report2.grade, Grade::FailCriticalCap);

    // =========================================================================
    // CASE 3: Traditional OWASP-Compliant SQLite API -> 50/100 BRONZE (COMPROMISED DESIGN)
    // =========================================================================
    let dir3 = work_dir.join("case3-traditional");
    std::fs::create_dir_all(&dir3).unwrap();
    let db3 = dir3.join("traditional.sqlite3");
    let url3 = spawn_traditional_sqlite_server(&db3).await.unwrap();
    let env3 = build_traditional_sqlite_environment(&url3, "traditional_openapi.json");
    std::fs::write(
        dir3.join("traditional_openapi.json"),
        serde_json::to_string_pretty(&env3.openapi_json).unwrap(),
    )
    .unwrap();
    let report3 = run_full_audit(env3.manifest, &dir3)
        .await
        .expect("audit case 3");
    assert!(
        report3.critical_defects.is_empty(),
        "traditional OWASP app should have zero critical breaches, got: {:?}",
        report3.critical_defects
    );
    assert!(
        (45..=65).contains(&report3.final_score),
        "expected traditional OWASP app in Bronze ~50/100 band, got {}",
        report3.final_score
    );
    assert_eq!(report3.grade, Grade::BronzeCompromised);

    let _ = std::fs::remove_dir_all(&work_dir);
}
