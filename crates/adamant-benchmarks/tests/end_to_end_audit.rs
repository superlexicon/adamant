use adamant_api_audit::{Grade, run_full_audit};
use adamant_benchmarks::{
    fixtures::{build_flawed_environment, build_gold_environment},
    flawed_api::spawn_flawed_server,
    gold_api::spawn_gold_server,
};
use uuid::Uuid;

#[tokio::test]
async fn gold_reference_api_earns_100_out_of_100_platinum() {
    let dir = std::env::temp_dir().join(format!("sec-audit-gold-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("mkdir");

    let mut env = build_gold_environment("http://127.0.0.1:0", "gold_openapi.json");
    let url = spawn_gold_server(&env).await.expect("spawn gold server");
    env.manifest.app.base_url = url;

    std::fs::write(
        dir.join("gold_openapi.json"),
        serde_json::to_string_pretty(&env.openapi_json).expect("json"),
    )
    .expect("write openapi");

    let report = run_full_audit(env.manifest, &dir).await.expect("run audit");
    println!("{}", report.render_terminal_summary());

    assert_eq!(report.max_score, 100);
    assert_eq!(report.raw_score, 100);
    assert_eq!(report.final_score, 100);
    assert!(!report.critical_cap_applied);
    assert!(report.critical_defects.is_empty());
    assert_eq!(report.grade, Grade::PlatinumZeroCompromise);
    assert_eq!(report.evidence_sha256.len(), 64);
    assert_eq!(report.compliance_frameworks.len(), 6);

    // Verify 5-artifact comprehensive report bundle generation
    let bundle = report
        .write_report_bundle(&dir.join("report-bundle"))
        .expect("write platinum api report bundle");
    let html = std::fs::read_to_string(&bundle.html_report).expect("read html");
    assert!(html.contains("PLATINUM ZERO-COMPROMISE ATTESTATION"));
    assert!(html.contains(&report.evidence_sha256));
    assert_eq!(html.matches("class=\"rule-row\"").count(), 127);

    let md = std::fs::read_to_string(&bundle.markdown_report).expect("read md");
    assert!(md.contains("Complete Line-Item API Audit Evidence Ledger"));
    assert!(md.contains("OpenID FAPI 2.0 / RFC 9421"));

    let csv = std::fs::read_to_string(&bundle.csv_ledger).expect("read csv");
    assert_eq!(csv.lines().count(), 128, "1 header + 127 API check rows");
    let svg = std::fs::read_to_string(&bundle.scorecard_svg).expect("read svg");
    assert!(svg.starts_with("<svg ") && svg.contains("ADAMANT API SECURITY SCORECARD"));
    let gh_md = std::fs::read_to_string(&bundle.github_summary_md).expect("read gh summary");
    assert!(gh_md.contains("> [!TIP]") && gh_md.contains("<details"));
    assert!(bundle.json_report.exists());
    assert!(bundle.sarif_report.exists());

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn flawed_legacy_api_fails_every_pillar_and_triggers_critical_gates() {
    let dir = std::env::temp_dir().join(format!("sec-audit-flawed-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("mkdir");

    let url = spawn_flawed_server().await.expect("spawn flawed server");
    let env = build_flawed_environment(&url, "flawed_openapi.json");

    std::fs::write(
        dir.join("flawed_openapi.json"),
        serde_json::to_string_pretty(&env.openapi_json).expect("json"),
    )
    .expect("write openapi");

    let report = run_full_audit(env.manifest, &dir).await.expect("run audit");
    println!("{}", report.render_terminal_summary());

    assert_eq!(report.max_score, 100);
    assert_eq!(report.final_score, 0);
    assert!(!report.critical_defects.is_empty());
    assert_eq!(report.grade, Grade::FailCriticalCap);

    // Verify SARIF output captures every violated rule across all 127 API checks
    let sarif = report.to_sarif_json();
    let results = sarif["runs"][0]["results"]
        .as_array()
        .expect("sarif results");
    assert_eq!(
        results.len(),
        127,
        "all 127 zero-compromise API checks should flag flawed_api"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
