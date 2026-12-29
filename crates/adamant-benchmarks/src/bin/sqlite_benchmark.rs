use anyhow::Context;
use adamant_api_audit::{AuditReport, run_full_audit};
use rusqlite::Connection;
use adamant_capsule::{
    CagePolicy, CapsuleGateConfig, DomainEgressProxy, PgWireFirewall, SqlFirewallConfig,
    build_hardened_env, spawn_capsule_http_gate,
};
use adamant_protocol::{OpenApiSpec, RuntimePreset, generate_nonce_hex};
use adamant_scaffold::{ScaffoldLanguage, generate_project, verify_project_source};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use adamant_benchmarks::{
    fixtures::{build_flawed_environment, build_traditional_sqlite_environment},
    terrible_sqlite_api::spawn_terrible_sqlite_server,
    traditional_sqlite_api::spawn_traditional_sqlite_server,
};
use uuid::Uuid;

struct ChildKillGuard(Child);
impl Drop for ChildKillGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn locate_adamant_capsule_binary() -> anyhow::Result<PathBuf> {
    adamant_benchmarks::locate_workspace_binary("adamant-capsule")
}

async fn run_tier_1_boilerplate_in_sandbox(work_dir: &Path) -> anyhow::Result<(AuditReport, i64)> {
    let proj_dir = work_dir.join("tier1-boilerplate-sqlite");
    let mut scaffold = generate_project(
        ScaffoldLanguage::Python,
        "boilerplate-sqlite-sandboxed",
        &proj_dir,
        None,
    )?;

    let violations = verify_project_source(&proj_dir)?;
    if !violations.is_empty() {
        anyhow::bail!("generated boilerplate failed source verification: {violations:?}");
    }

    let data_dir = proj_dir.join("data");
    let sqlite_file = data_dir.join("app.sqlite3");
    let unix_sock = data_dir.join("app.sock");

    let policy = CagePolicy {
        runtime: RuntimePreset::Python,
        allowed_executable: PathBuf::from("/usr/bin/python3"),
        read_only_paths: vec![proj_dir.join("src")],
        read_write_paths: vec![data_dir.clone()],
        isolate_network_namespace: true, // Full airgapped CLONE_NEWUSER | CLONE_NEWNET + Landlock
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

    let capsule_bin = locate_adamant_capsule_binary()?;
    let mut child = Command::new(&capsule_bin)
        .arg("jail-exec")
        .arg("--policy-json")
        .arg(serde_json::to_string(&policy)?)
        .arg("--env-json")
        .arg(serde_json::to_string(&env_map)?)
        .arg("--")
        .arg("/usr/bin/python3")
        .arg(proj_dir.join("src/server.py"))
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .context("spawn adamant-capsule jail-exec around SQLite boilerplate")?;

    let stdout = child.stdout.take().context("missing stdout")?;
    let _guard = ChildKillGuard(child);

    let ready_line = tokio::task::spawn_blocking(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader.read_line(&mut line).expect("read READY line");
        line
    })
    .await?;

    if !ready_line.trim().starts_with("READY unix://") {
        anyhow::bail!("unexpected startup line from sandboxed app: {ready_line}");
    }

    let openapi = OpenApiSpec::from_file(proj_dir.join("openapi.json"))?;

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
    .await?;

    scaffold.manifest.app.base_url = format!("http://{gate_addr}");
    let report = run_full_audit(scaffold.manifest, &proj_dir).await?;
    drop(_guard);

    let verify_conn = Connection::open(&sqlite_file)?;
    let persisted_rows: i64 =
        verify_conn.query_row("SELECT COUNT(*) FROM records", [], |r| r.get(0))?;

    Ok((report, persisted_rows))
}

async fn run_tier_2_terrible_sqlite(work_dir: &Path) -> anyhow::Result<AuditReport> {
    let tier2_dir = work_dir.join("tier2-terrible-sqlite");
    std::fs::create_dir_all(&tier2_dir)?;
    let db_path = tier2_dir.join("terrible.sqlite3");

    let url = spawn_terrible_sqlite_server(&db_path).await?;
    let mut env = build_flawed_environment(&url, "terrible_openapi.json");
    env.manifest.app.name = "terribly-insecure-sqlite-api".into();
    std::fs::write(
        tier2_dir.join("terrible_openapi.json"),
        serde_json::to_string_pretty(&env.openapi_json)?,
    )?;

    run_full_audit(env.manifest, &tier2_dir).await
}

async fn run_tier_3_traditional_sqlite(work_dir: &Path) -> anyhow::Result<(AuditReport, i64)> {
    let tier3_dir = work_dir.join("tier3-traditional-sqlite");
    std::fs::create_dir_all(&tier3_dir)?;
    let db_path = tier3_dir.join("traditional.sqlite3");

    let url = spawn_traditional_sqlite_server(&db_path).await?;
    let env = build_traditional_sqlite_environment(&url, "traditional_openapi.json");
    std::fs::write(
        tier3_dir.join("traditional_openapi.json"),
        serde_json::to_string_pretty(&env.openapi_json)?,
    )?;

    let report = run_full_audit(env.manifest, &tier3_dir).await?;
    let verify_conn = Connection::open(&db_path)?;
    let persisted_rows: i64 =
        verify_conn.query_row("SELECT COUNT(*) FROM records", [], |r| r.get(0))?;

    Ok((report, persisted_rows))
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let work_dir = std::env::temp_dir().join(format!("sqlite-3tier-bench-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&work_dir)?;

    let (r1, rows1) = run_tier_1_boilerplate_in_sandbox(&work_dir).await?;
    let r2 = run_tier_2_terrible_sqlite(&work_dir).await?;
    let (r3, rows3) = run_tier_3_traditional_sqlite(&work_dir).await?;

    let reports_root = Path::new("adamant-reports");
    let b1 = r1.write_report_bundle(&reports_root.join("api-tier1-sandboxed-boilerplate-100"))?;
    let b2 = r2.write_report_bundle(&reports_root.join("api-tier2-terrible-sqlite-0"))?;
    let b3 = r3.write_report_bundle(&reports_root.join("api-tier3-traditional-owasp-58"))?;

    print!("{}", r1.render_terminal_summary());
    print!("{}", b1.render_bundle_banner());
    print!("{}", r2.render_terminal_summary());
    print!("{}", b2.render_bundle_banner());
    print!("{}", r3.render_terminal_summary());
    print!("{}", b3.render_bundle_banner());

    println!("================================================================================");
    println!(" THREE-TIER SQLITE API SECURITY BENCHMARK SUMMARY");
    println!("================================================================================");
    println!(
        " 1. Sandboxed Boilerplate + SQLite : {:>3}/100  [{}] (SQLite rows persisted: {})",
        r1.final_score,
        r1.grade.label(),
        rows1
    );
    println!(
        " 2. Terribly Insecure SQLite API   : {:>3}/100  [{}]",
        r2.final_score,
        r2.grade.label()
    );
    println!(
        " 3. Traditional OWASP SQLite API   : {:>3}/100  [{}] (SQLite rows persisted: {})",
        r3.final_score,
        r3.grade.label(),
        rows3
    );
    println!("================================================================================");

    let _ = std::fs::remove_dir_all(&work_dir);
    Ok(())
}
