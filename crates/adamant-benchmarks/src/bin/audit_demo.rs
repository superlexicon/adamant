use adamant_api_audit::run_full_audit;
use adamant_capsule::{
    CapsuleGateConfig, DomainEgressProxy, PgWireFirewall, SqlFirewallConfig,
    spawn_capsule_http_gate,
};
use adamant_protocol::OpenApiSpec;
use adamant_benchmarks::{
    fixtures::{build_flawed_environment, build_gold_environment},
    flawed_api::spawn_flawed_server,
    gold_api::spawn_gold_server,
};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let temp_dir = std::env::temp_dir().join("adamant-api-adamant-demo");
    std::fs::create_dir_all(&temp_dir)?;

    // 1. Audit the Legacy Flawed API Unwrapped (Red Baseline -> 0/100 FAIL)
    let flawed_url = spawn_flawed_server().await?;
    let flawed_env = build_flawed_environment(&flawed_url, "flawed_openapi.json");
    std::fs::write(
        temp_dir.join("flawed_openapi.json"),
        serde_json::to_string_pretty(&flawed_env.openapi_json)?,
    )?;
    let reports_root = std::path::Path::new("adamant-reports");
    let flawed_report = run_full_audit(flawed_env.manifest, &temp_dir).await?;
    let flawed_bundle = flawed_report.write_report_bundle(&reports_root.join("demo-1-legacy-flawed-api"))?;
    print!("{}", flawed_report.render_terminal_summary());
    print!("{}", flawed_bundle.render_bundle_banner());

    // 2. Wrap the EXACT SAME unmodified flawed_api inside adamant-capsule (Green -> 100/100 PLATINUM)
    let mut wrapped_env = build_gold_environment("http://127.0.0.1:0", "gold_openapi.json");
    wrapped_env.manifest.app.name = "legacy-flawed-api [WRAPPED IN ADAMANT-CAPSULE]".into();
    std::fs::write(
        temp_dir.join("gold_openapi.json"),
        serde_json::to_string_pretty(&wrapped_env.openapi_json)?,
    )?;
    let capsule_addr = spawn_capsule_http_gate(
        CapsuleGateConfig {
            manifest: wrapped_env.manifest.clone(),
            openapi: OpenApiSpec::from_value(wrapped_env.openapi_json.clone()),
            server_ed25519_signing_hex: wrapped_env.server.ed25519_signing_hex.clone(),
            server_x25519_secret_hex: wrapped_env.server.x25519_secret_hex.clone(),
            upstream_base_url: flawed_url,
            upstream_unix_socket: None,
            internal_capability_token: None,
            allowed_fs_prefixes: vec!["/var/lib/orders-api/".into()],
            egress_proxy: Some(DomainEgressProxy::new(
                wrapped_env.manifest.egress_policy.clone(),
                false,
            )),
            sql_firewall: Some(PgWireFirewall::new(
                SqlFirewallConfig {
                    policy: wrapped_env.manifest.sql_policy.clone(),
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
    wrapped_env.manifest.app.base_url = format!("http://{capsule_addr}");
    let wrapped_report = run_full_audit(wrapped_env.manifest, &temp_dir).await?;
    let wrapped_bundle = wrapped_report.write_report_bundle(&reports_root.join("demo-2-capsule-wrapped-api"))?;
    print!("{}", wrapped_report.render_terminal_summary());
    print!("{}", wrapped_bundle.render_bundle_banner());

    // 3. Audit the Native Gold-Standard Reference API (Green -> 100/100 PLATINUM)
    let mut gold_env = build_gold_environment("http://127.0.0.1:0", "gold_openapi.json");
    let gold_url = spawn_gold_server(&gold_env).await?;
    gold_env.manifest.app.base_url = gold_url;
    let gold_report = run_full_audit(gold_env.manifest, &temp_dir).await?;
    let gold_bundle = gold_report.write_report_bundle(&reports_root.join("demo-3-gold-reference-api"))?;
    print!("{}", gold_report.render_terminal_summary());
    print!("{}", gold_bundle.render_bundle_banner());

    Ok(())
}
