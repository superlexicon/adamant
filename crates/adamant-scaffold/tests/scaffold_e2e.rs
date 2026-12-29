use adamant_api_audit::client::{AuditHttpClient, RequestOverrides};
use adamant_api_audit::{Grade, run_full_audit};
use adamant_capsule::{
    CapsuleGateConfig, DomainEgressProxy, PgWireFirewall, SqlFirewallConfig,
    spawn_capsule_http_gate,
};
use adamant_protocol::OpenApiSpec;
use adamant_scaffold::{
    BrokerBackend, NoSqlBackend, ScaffoldFeature, ScaffoldLanguage, ScaffoldOptions,
    ScaffoldPreset, SqlBackend, generate_project, generate_project_with_options,
    verify_project_source,
};
use adamant_web_core::{
    ParameterizedSql, RequiredScope, SecureError, SecureRouter, SqlExecutionLog, VerifiedCaller,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use uuid::Uuid;

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

// 1. RUST (`adamant-web-core` + `adamant-scaffold --lang rust`):
// Verifies generated Rust project passes `verify_project_source`, catches forbidden `.unwrap()` / raw SQL,
// and proves `SecureRouter` scores 100/100 PLATINUM under `adamant-api-audit`.
#[tokio::test]
async fn rust_boilerplate_and_adamant_web_core_earn_100_out_of_100() {
    let dir = std::env::temp_dir().join(format!("scaffold-rust-{}", Uuid::new_v4()));
    let out = generate_project(ScaffoldLanguage::Rust, "rust-orders-api", &dir, None)
        .expect("generate rust project");

    let violations = verify_project_source(&dir).expect("verify clean rust project");
    assert!(violations.is_empty(), "unexpected violations: {violations:?}");

    // Inject forbidden escape hatches into a copy and prove verify_project_source rejects them
    let bad_dir = std::env::temp_dir().join(format!("scaffold-rust-bad-{}", Uuid::new_v4()));
    let _ = generate_project(ScaffoldLanguage::Rust, "rust-bad-api", &bad_dir, None).unwrap();
    let mut main_src = std::fs::read_to_string(bad_dir.join("src/main.rs")).unwrap();
    main_src.push_str("\nfn bad() { let _ = Some(1).unwrap(); let _ = format!(\"SELECT * FROM t\"); }\n");
    std::fs::write(bad_dir.join("src/main.rs"), main_src).unwrap();
    let bad_v = verify_project_source(&bad_dir).unwrap();
    assert!(bad_v.iter().any(|v| v.rule_id == "RS-NO-UNWRAP"));
    assert!(bad_v.iter().any(|v| v.rule_id == "RS-NO-FORMAT-SQL"));
    let _ = std::fs::remove_dir_all(&bad_dir);

    // Boot SecureRouter using the generated manifest + openapi.json and run 100-point audit
    #[derive(Clone)]
    struct Row {
        id: Uuid,
        owner: String,
        title: String,
        classification: String,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct CreateReq {
        title: String,
        classification: String,
    }
    #[derive(Serialize)]
    struct RecDto {
        id: String,
        title: String,
        classification: String,
    }
    #[derive(Serialize)]
    struct ListDto {
        items: Vec<RecDto>,
        page_limit: usize,
    }
    #[derive(Serialize)]
    struct AdminDto {
        total_records: usize,
    }
    struct State {
        rows: Mutex<Vec<Row>>,
        q_list: ParameterizedSql,
        q_get: ParameterizedSql,
        q_ins: ParameterizedSql,
    }

    let mut manifest = out.manifest;
    let openapi = OpenApiSpec::from_file(dir.join("openapi.json")).expect("load openapi");
    let q_list = ParameterizedSql::prepare(
        &manifest,
        "SELECT id, title, classification FROM records WHERE owner_id = $1 LIMIT $2",
    )
    .expect("prepare q_list");
    let q_get = ParameterizedSql::prepare(
        &manifest,
        "SELECT id, title, classification FROM records WHERE id = $1 AND owner_id = $2",
    )
    .expect("prepare q_get");
    let q_ins = ParameterizedSql::prepare(
        &manifest,
        "INSERT INTO records (id, owner_id, title, classification) VALUES ($1, $2, $3, $4)",
    )
    .expect("prepare q_ins");

    // Verify inline SQL literals are rejected by ParameterizedSql::prepare
    assert!(
        ParameterizedSql::prepare(&manifest, "SELECT id FROM records WHERE owner_id = 'alice'")
            .is_err()
    );

    let addr = SecureRouter::new(
        manifest.clone(),
        openapi,
        out.server_keys.ed25519_signing_hex,
        out.server_keys.x25519_secret_hex,
        State {
            rows: Mutex::new(Vec::new()),
            q_list,
            q_get,
            q_ins,
        },
    )
    .get_collection(
        "/v1/records",
        RequiredScope::new("records:read"),
        |st: Arc<State>, caller: VerifiedCaller, limit: usize, sql: Arc<SqlExecutionLog>| async move {
            sql.record(&st.q_list);
            let rows = st.rows.lock().map_err(|_| SecureError::Internal)?;
            let items = rows
                .iter()
                .filter(|r| r.owner == caller.subject)
                .take(limit)
                .map(|r| RecDto {
                    id: r.id.to_string(),
                    title: r.title.clone(),
                    classification: r.classification.clone(),
                })
                .collect();
            Ok(ListDto {
                items,
                page_limit: limit,
            })
        },
    )
    .post_mutating::<CreateReq, RecDto, _, _>(
        "/v1/records",
        RequiredScope::new("records:write"),
        |st: Arc<State>, caller: VerifiedCaller, req: CreateReq, sql: Arc<SqlExecutionLog>| async move {
            sql.record(&st.q_ins);
            let id = Uuid::new_v4();
            st.rows.lock().map_err(|_| SecureError::Internal)?.push(Row {
                id,
                owner: caller.subject,
                title: req.title.clone(),
                classification: req.classification.clone(),
            });
            Ok(RecDto {
                id: id.to_string(),
                title: req.title,
                classification: req.classification,
            })
        },
    )
    .get_by_uuid(
        "/v1/records/{id}",
        RequiredScope::new("records:read"),
        |st: Arc<State>, caller: VerifiedCaller, id: Uuid, sql: Arc<SqlExecutionLog>| async move {
            sql.record(&st.q_get);
            let rows = st.rows.lock().map_err(|_| SecureError::Internal)?;
            let found = rows
                .iter()
                .find(|r| r.id == id && r.owner == caller.subject)
                .ok_or(SecureError::NotFound)?;
            Ok(RecDto {
                id: found.id.to_string(),
                title: found.title.clone(),
                classification: found.classification.clone(),
            })
        },
    )
    .get_role_scoped(
        "/v1/admin/audit-summary",
        "admin",
        RequiredScope::new("admin:manage"),
        |st: Arc<State>, _caller: VerifiedCaller, _sql: Arc<SqlExecutionLog>| async move {
            let count = st.rows.lock().map_err(|_| SecureError::Internal)?.len();
            Ok(AdminDto {
                total_records: count,
            })
        },
    )
    .spawn("127.0.0.1:0")
    .await
    .expect("spawn SecureRouter");

    manifest.app.base_url = format!("http://{addr}");
    let report = run_full_audit(manifest, &dir).await.expect("audit rust app");
    assert_eq!(report.final_score, 100);
    assert_eq!(report.grade, Grade::PlatinumZeroCompromise);

    let _ = std::fs::remove_dir_all(&dir);
}

// 2. TYPESCRIPT ON NODE.JS 24 (`adamant-scaffold --lang typescript`):
// Generates a zero-dependency TypeScript project, verifies lint rules, boots `node src/server.ts` LIVE,
// and audits it directly with Rust `adamant-api-audit` -> proving 100/100 PLATINUM cross-language crypto.
#[tokio::test]
async fn generated_typescript_app_runs_live_on_node24_and_earns_100_out_of_100() {
    let dir = std::env::temp_dir().join(format!("scaffold-ts-{}", Uuid::new_v4()));
    let mut out = generate_project(ScaffoldLanguage::Typescript, "ts-zero-trust-api", &dir, None)
        .expect("generate ts project");

    let violations = verify_project_source(&dir).expect("verify clean ts project");
    assert!(violations.is_empty(), "unexpected ts violations: {violations:?}");

    let mut child = Command::new("node")
        .arg("--disable-proto=delete")
        .arg("src/server.ts")
        .current_dir(&dir)
        .env("PORT", "0")
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn node 24 server.ts");

    let stdout = child.stdout.take().expect("node stdout");
    let _guard = ChildGuard(child);

    let ready_line = tokio::task::spawn_blocking(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader.read_line(&mut line).expect("read READY line");
        line
    })
    .await
    .expect("join stdout reader");

    let base_url = ready_line
        .trim()
        .strip_prefix("READY ")
        .expect("expected READY http://... from node server")
        .to_string();

    out.manifest.app.base_url = base_url;
    let report = run_full_audit(out.manifest, &dir)
        .await
        .expect("audit live TypeScript server");
    println!("{}", report.render_terminal_summary());

    assert_eq!(report.final_score, 100);
    assert_eq!(report.grade, Grade::PlatinumZeroCompromise);

    let _ = std::fs::remove_dir_all(&dir);
}

// 3. PYTHON 3 (`adamant-scaffold --lang python`):
// Generates a zero-dependency Python project, verifies Python AST security gate catches banned modules
// and unscoped endpoints, boots `python3 src/server.py` inside `adamant-capsule`, and proves 100/100 PLATINUM.
#[tokio::test]
async fn generated_python_app_passes_ast_gate_and_earns_100_in_adamant_capsule() {
    let dir = std::env::temp_dir().join(format!("scaffold-py-{}", Uuid::new_v4()));
    let mut out = generate_project(ScaffoldLanguage::Python, "py-ledger-api", &dir, None)
        .expect("generate python project");

    let violations = verify_project_source(&dir).expect("verify clean python project");
    assert!(violations.is_empty(), "unexpected py violations: {violations:?}");

    // Prove Python AST gate blocks an unscoped route or subprocess import
    let bad_dir = std::env::temp_dir().join(format!("scaffold-py-bad-{}", Uuid::new_v4()));
    let _ = generate_project(ScaffoldLanguage::Python, "py-bad-api", &bad_dir, None).unwrap();
    let mut py_src = std::fs::read_to_string(bad_dir.join("src/server.py")).unwrap();
    py_src.push_str("\nimport subprocess\ndef forgot_decorator():\n    return 200, {}\n");
    std::fs::write(bad_dir.join("src/server.py"), py_src).unwrap();
    let bad_v = verify_project_source(&bad_dir).unwrap();
    assert!(bad_v.iter().any(|v| v.rule_id == "PY-NO-SUBPROCESS"));
    assert!(bad_v.iter().any(|v| v.rule_id == "PY-AST-GATE"));
    let _ = std::fs::remove_dir_all(&bad_dir);

    // Boot generated Python server and wrap with adamant-capsule
    let mut child = Command::new("python3")
        .arg("src/server.py")
        .current_dir(&dir)
        .env("PORT", "0")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn python3 server.py");

    let stdout = child.stdout.take().expect("py stdout");
    let _guard = ChildGuard(child);

    let ready_line = tokio::task::spawn_blocking(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader.read_line(&mut line).expect("read READY line");
        line
    })
    .await
    .expect("join py reader");

    let upstream_py_url = ready_line
        .trim()
        .strip_prefix("READY ")
        .expect("expected READY http://... from python server")
        .to_string();

    let openapi = OpenApiSpec::from_file(dir.join("openapi.json")).expect("openapi");
    let capsule_addr = spawn_capsule_http_gate(
        CapsuleGateConfig {
            manifest: out.manifest.clone(),
            openapi,
            server_ed25519_signing_hex: out.server_keys.ed25519_signing_hex,
            server_x25519_secret_hex: out.server_keys.x25519_secret_hex,
            upstream_base_url: upstream_py_url,
            upstream_unix_socket: None,
            internal_capability_token: None,
            allowed_fs_prefixes: vec!["/var/lib/py-ledger-api/".into()],
            egress_proxy: Some(DomainEgressProxy::new(
                out.manifest.egress_policy.clone(),
                false,
            )),
            sql_firewall: Some(PgWireFirewall::new(
                SqlFirewallConfig {
                    policy: out.manifest.sql_policy.clone(),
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
    .expect("spawn capsule around python server");

    out.manifest.app.base_url = format!("http://{capsule_addr}");
    let report = run_full_audit(out.manifest, &dir)
        .await
        .expect("audit capsule-wrapped python server");
    println!("{}", report.render_terminal_summary());

    assert_eq!(report.final_score, 100);
    assert_eq!(report.grade, Grade::PlatinumZeroCompromise);

    let _ = std::fs::remove_dir_all(&dir);
}

// 4. JAVA / QUARKUS (`adamant-scaffold --lang java-quarkus`):
// Verifies generated Quarkus + GraalVM Native + ArchUnit project passes source/contract checks
// and rejects `@PermitAll`, raw `java.sql.Statement`, or removing ArchUnit tests.
#[test]
fn generated_java_quarkus_project_enforces_prescriptive_archunit_and_source_rules() {
    let dir = std::env::temp_dir().join(format!("scaffold-quarkus-{}", Uuid::new_v4()));
    let _ = generate_project(ScaffoldLanguage::JavaQuarkus, "quarkus-ledger-api", &dir, None)
        .expect("generate quarkus project");

    let clean = verify_project_source(&dir).expect("verify clean quarkus project");
    assert!(clean.is_empty(), "unexpected quarkus violations: {clean:?}");

    // Inject @PermitAll and raw java.sql.Statement and remove ArchUnit test -> all 3 must trigger.
    let res_path = dir.join("src/main/java/com/adamant/app/RecordResource.java");
    let mut src = std::fs::read_to_string(&res_path).unwrap();
    src.push_str("\n// @PermitAll\n// java.sql.Statement bad;\n");
    std::fs::write(&res_path, src).unwrap();
    std::fs::remove_file(
        dir.join("src/test/java/com/adamant/app/ZeroCompromiseArchitectureTest.java"),
    )
    .unwrap();

    let violations = verify_project_source(&dir).unwrap();
    assert!(violations.iter().any(|v| v.rule_id == "JV-NO-PERMIT-ALL"));
    assert!(violations.iter().any(|v| v.rule_id == "JV-NO-RAW-STATEMENT"));
    assert!(violations.iter().any(|v| v.rule_id == "JV-ARCHUNIT-REQUIRED"));

    let _ = std::fs::remove_dir_all(&dir);
}

// 5. ALL 8 MODERN GREENFIELD LANGUAGES (`enterprise-full` preset + configurable SQL/Broker/NoSQL backends):
// Verifies every one of the 8 greenfield backend languages generates all 8 configurable feature
// modules cleanly, passes OpenAPI + manifest + static source conformance (`0` violations),
// blocks `/graphql` smuggling (`PRE-NO-GRAPHQL`), and catches language-specific unsafe/SQLi escape hatches.
#[test]
fn all_eight_greenfield_languages_pass_enterprise_full_conformance_and_reject_injected_violations() {
    let enterprise_opts = ScaffoldOptions {
        preset: ScaffoldPreset::EnterpriseFull,
        features: vec![],
        sql: SqlBackend::Postgres,
        broker: BrokerBackend::NatsJetstream,
        nosql: NoSqlBackend::DynamodbDoc,
    };

    for lang in ScaffoldLanguage::ALL {
        let dir = std::env::temp_dir().join(format!(
            "scaffold-10lang-{}-{}",
            lang.label(),
            Uuid::new_v4()
        ));
        let app_name = format!("{}-enterprise-api", lang.label());
        let out =
            generate_project_with_options(lang, &app_name, &dir, None, &enterprise_opts)
                .unwrap_or_else(|e| panic!("generate {} failed: {e}", lang.label()));

        assert_eq!(out.resolved.features.len(), ScaffoldFeature::ALL.len());
        assert!(
            out.manifest
                .egress_policy
                .allowed_domains
                .iter()
                .any(|r| r == "PUT https://storage-vault.internal/uploads/")
        );
        assert!(
            out.manifest
                .egress_policy
                .allowed_domains
                .iter()
                .any(|r| r == "POST https://partner-api.internal/v1/")
        );

        let violations = verify_project_source(&dir)
            .unwrap_or_else(|e| panic!("verify {} failed: {e}", lang.label()));
        assert!(
            violations.is_empty(),
            "expected zero violations for {}, got: {violations:?}",
            lang.label()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    // Verify negative conformance checks for each of the 4 newly added greenfield languages + PRE-NO-GRAPHQL
    let inject_cases: &[(ScaffoldLanguage, &str, &str, &str)] = &[
        (
            ScaffoldLanguage::Go,
            "cmd/server/main.go",
            "\n// fmt.Sprintf(\"SELECT * FROM records WHERE id = %s\", x)\n",
            "GO-NO-SPRINTF-SQL",
        ),
        (
            ScaffoldLanguage::CsharpDotnet,
            "src/Program.cs",
            "\n// [AllowAnonymous]\n// var q = $\"SELECT * FROM records WHERE id = {id}\";\n",
            "CS-NO-INTERPOLATED-SQL",
        ),
        (
            ScaffoldLanguage::Kotlin,
            "src/main/kotlin/com/adamant/app/Application.kt",
            "\n// val bad = \"SELECT * FROM records WHERE id = $param\"\n",
            "KT-NO-TEMPLATE-SQL",
        ),
        (
            ScaffoldLanguage::Elixir,
            "lib/adamant_app/server.ex",
            "\n# System.cmd(\"sh\", [\"-c\", \"id\"])\n# q = \"SELECT * FROM records WHERE id = #{param}\"\n",
            "EX-NO-OS-CMD",
        ),
    ];

    for (lang, rel_file, bad_snippet, expected_rule) in inject_cases {
        let dir = std::env::temp_dir().join(format!(
            "scaffold-neg-{}-{}",
            lang.label(),
            Uuid::new_v4()
        ));
        let _ = generate_project(*lang, "neg-check-api", &dir, None).unwrap();
        let target = dir.join(rel_file);
        let mut content = std::fs::read_to_string(&target).unwrap();
        content.push_str(bad_snippet);
        std::fs::write(&target, content).unwrap();

        let v = verify_project_source(&dir).unwrap();
        assert!(
            v.iter().any(|item| item.rule_id == *expected_rule),
            "expected rule {} for {}, got {:?}",
            expected_rule,
            lang.label(),
            v
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Prove smuggling an ad-hoc `/graphql` endpoint into openapi.json triggers PRE-NO-GRAPHQL
    let gql_dir = std::env::temp_dir().join(format!("scaffold-gql-{}", Uuid::new_v4()));
    let _ = generate_project(ScaffoldLanguage::Go, "go-gql-check", &gql_dir, None).unwrap();
    let mut oas: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(gql_dir.join("openapi.json")).unwrap())
            .unwrap();
    oas["paths"]["/v1/graphql"] = json!({});
    std::fs::write(
        gql_dir.join("openapi.json"),
        serde_json::to_string_pretty(&oas).unwrap(),
    )
    .unwrap();
    let gql_v = verify_project_source(&gql_dir).unwrap();
    assert!(gql_v.iter().any(|item| item.rule_id == "PRE-NO-GRAPHQL"));
    assert!(
        gql_v
            .iter()
            .any(|item| item.rule_id == "PRE-OPENAPI-PROVENANCE-HASH"),
        "tampering with openapi.json must also trigger PRE-OPENAPI-PROVENANCE-HASH"
    );
    let _ = std::fs::remove_dir_all(&gql_dir);

    // Prove deleting sbom.spdx.json triggers PRE-SBOM-REQUIRED and floating "*" dep triggers PRE-NO-FLOATING-DEPS
    let sbom_dir = std::env::temp_dir().join(format!("scaffold-sbom-{}", Uuid::new_v4()));
    let _ = generate_project(ScaffoldLanguage::Typescript, "ts-sbom-check", &sbom_dir, None).unwrap();
    assert!(sbom_dir.join("sbom.spdx.json").exists());
    std::fs::remove_file(sbom_dir.join("sbom.spdx.json")).unwrap();
    std::fs::write(
        sbom_dir.join("package.json"),
        "{\n  \"name\": \"ts-sbom-check\",\n  \"dependencies\": {\n    \"left-pad\": \"*\"\n  }\n}\n",
    )
    .unwrap();
    let sbom_v = verify_project_source(&sbom_dir).unwrap();
    assert!(sbom_v.iter().any(|item| item.rule_id == "PRE-SBOM-REQUIRED"));
    assert!(sbom_v.iter().any(|item| item.rule_id == "PRE-NO-FLOATING-DEPS"));
    let _ = std::fs::remove_dir_all(&sbom_dir);
}

// 6. CONFIGURABLE `reactive-api` PRESET LIVE IN `adamant-capsule` (100/100 PLATINUM + E2E FEATURE ROUTES):
// Generates a `reactive-api` application (PKI + SQL + Reactive Event Outbox/Broker + Typed NoSQL KV +
// Token-Bucket RateLimit + Hash-Chained Audit Ledger + Observability), wraps it in `adamant-capsule`,
// proves 100/100 PLATINUM across all 110 API checks, and verifies live AEAD-encrypted reactive event
// streaming & tenant-isolated NoSQL KV projections.
#[tokio::test]
async fn reactive_api_preset_runs_live_in_capsule_earns_100_and_serves_reactive_events_and_nosql() {
    let dir = std::env::temp_dir().join(format!("scaffold-reactive-{}", Uuid::new_v4()));
    let opts = ScaffoldOptions {
        preset: ScaffoldPreset::ReactiveApi,
        features: vec![],
        sql: SqlBackend::Sqlite,
        broker: BrokerBackend::RedisStreams,
        nosql: NoSqlBackend::RedisKv,
    };
    let mut out = generate_project_with_options(
        ScaffoldLanguage::Python,
        "reactive-ui-api",
        &dir,
        None,
        &opts,
    )
    .expect("generate reactive-api python project");

    let violations = verify_project_source(&dir).expect("verify reactive-api source");
    assert!(
        violations.is_empty(),
        "unexpected reactive-api violations: {violations:?}"
    );

    // Also verify TypeScript reactive-api preset passes strict source verification (zero `any`, zero SQLi)
    let ts_dir = std::env::temp_dir().join(format!("scaffold-reactive-ts-{}", Uuid::new_v4()));
    let _ = generate_project_with_options(
        ScaffoldLanguage::Typescript,
        "reactive-ts-api",
        &ts_dir,
        None,
        &opts,
    )
    .expect("generate reactive-api ts project");
    assert!(verify_project_source(&ts_dir).unwrap().is_empty());
    let _ = std::fs::remove_dir_all(&ts_dir);

    let mut child = Command::new("python3")
        .arg("src/server.py")
        .current_dir(&dir)
        .env("PORT", "0")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn python3 reactive server");

    let stdout = child.stdout.take().expect("py stdout");
    let _guard = ChildGuard(child);

    let ready_line = tokio::task::spawn_blocking(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader.read_line(&mut line).expect("read READY line");
        line
    })
    .await
    .expect("join py reader");

    let upstream_url = ready_line
        .trim()
        .strip_prefix("READY ")
        .expect("expected READY http://...")
        .to_string();

    let openapi = OpenApiSpec::from_file(dir.join("openapi.json")).expect("openapi");
    let capsule_addr = spawn_capsule_http_gate(
        CapsuleGateConfig {
            manifest: out.manifest.clone(),
            openapi,
            server_ed25519_signing_hex: out.server_keys.ed25519_signing_hex,
            server_x25519_secret_hex: out.server_keys.x25519_secret_hex,
            upstream_base_url: upstream_url,
            upstream_unix_socket: None,
            internal_capability_token: None,
            allowed_fs_prefixes: vec!["/var/lib/reactive-ui-api/".into()],
            egress_proxy: Some(DomainEgressProxy::new(
                out.manifest.egress_policy.clone(),
                false,
            )),
            sql_firewall: Some(PgWireFirewall::new(
                SqlFirewallConfig {
                    policy: out.manifest.sql_policy.clone(),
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
    .expect("spawn capsule around reactive-api");

    out.manifest.app.base_url = format!("http://{capsule_addr}");

    // 1. Run all 110 checks of adamant-api-audit -> must score 100 / 100 PLATINUM
    let report = run_full_audit(out.manifest.clone(), &dir)
        .await
        .expect("audit reactive-api");
    assert_eq!(report.final_score, 100);
    assert_eq!(report.grade, Grade::PlatinumZeroCompromise);

    // 2. Exercise live PKI-signed + AEAD-encrypted Reactive Event Stream, Typed NoSQL KV, Audit Chain & Health
    let client = AuditHttpClient::new(out.manifest.clone()).expect("audit client");
    let members = client.identities_with_role("member");
    let member_a = members[0];
    let member_b = members[1];
    let admin = client.identity_by_role("admin").expect("admin identity");

    // 2a. Reactive Event Stream (`GET /v1/events/stream?after_seq=0&limit=10`) returns AEAD-encrypted tenant events
    let stream_resp = client
        .send_signed(
            Some(member_a),
            "GET",
            "/v1/events/stream?after_seq=0&limit=10",
            None,
            RequestOverrides::default(),
        )
        .await
        .expect("call /v1/events/stream");
    assert_eq!(stream_resp.status, 200);
    assert!(stream_resp.was_encrypted_envelope && stream_resp.server_signature_valid);
    let stream_json = stream_resp.decrypted_json.expect("decrypted stream json");
    assert_eq!(stream_json["broker_backend"], "redis-streams");
    assert!(
        !stream_json["events"]
            .as_array()
            .expect("events array")
            .is_empty(),
        "expected transactional outbox events from created records"
    );

    // 2b. Typed NoSQL KV Projection (`POST /v1/projections` + tenant-isolated `GET /v1/projections/{id}`)
    let create_proj = client
        .send_signed(
            Some(member_a),
            "POST",
            "/v1/projections",
            Some(&json!({
                "namespace": "reactive-dashboard",
                "payload_json": "{\"pinned_widget\":\"threat-radar\"}"
            })),
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                ..Default::default()
            },
        )
        .await
        .expect("post /v1/projections");
    assert_eq!(create_proj.status, 201);
    let proj_json = create_proj.decrypted_json.expect("decrypted projection");
    assert_eq!(proj_json["nosql_backend"], "redis-kv");
    let proj_id = proj_json["id"].as_str().expect("projection uuid");

    let owner_get = client
        .send_signed(
            Some(member_a),
            "GET",
            &format!("/v1/projections/{proj_id}"),
            None,
            RequestOverrides::default(),
        )
        .await
        .expect("owner get projection");
    assert_eq!(owner_get.status, 200);

    let cross_tenant_get = client
        .send_signed(
            Some(member_b),
            "GET",
            &format!("/v1/projections/{proj_id}"),
            None,
            RequestOverrides::default(),
        )
        .await
        .expect("cross-tenant get projection");
    assert_eq!(
        cross_tenant_get.status, 404,
        "Tenant B must receive uniform 404 on Tenant A's NoSQL KV projection"
    );

    // 2c. SHA-256 Hash-Chained Audit Ledger & PKI-Scoped Health (`admin` allowed, `member` 403)
    let member_health = client
        .send_signed(
            Some(member_a),
            "GET",
            "/v1/admin/health",
            None,
            RequestOverrides::default(),
        )
        .await
        .expect("member health");
    assert_eq!(member_health.status, 403);

    let admin_chain = client
        .send_signed(
            Some(admin),
            "GET",
            "/v1/admin/audit-chain",
            None,
            RequestOverrides::default(),
        )
        .await
        .expect("admin audit-chain");
    assert_eq!(admin_chain.status, 200);
    let chain_json = admin_chain.decrypted_json.expect("chain json");
    assert_eq!(chain_json["chain_intact"], true);
    assert!(chain_json["entries_count"].as_u64().unwrap_or(0) >= 1);

    let admin_health = client
        .send_signed(
            Some(admin),
            "GET",
            "/v1/admin/health",
            None,
            RequestOverrides::default(),
        )
        .await
        .expect("admin health");
    assert_eq!(admin_health.status, 200);
    assert_eq!(admin_health.decrypted_json.unwrap()["status"], "HEALTHY");

    let _ = std::fs::remove_dir_all(&dir);
}

// 7. EXTERNAL MARIADB (`--sql mariadb`) + RETHINKDB / CHANGEFEEDS (`--nosql rethinkdb --broker rethinkdb-changefeeds`):
// Verifies all 8 modern greenfield languages generate & pass `verify_project_source` with `[rethinkdb_policy]`,
// verifies `REQL-NO-JS-HTTP` catches `r.js(...)` and `r.http(...)` in static source checks, and proves a live
// MariaDB + RethinkDB reactive API wrapped in `adamant-capsule` earns 100 / 100 PLATINUM.
#[tokio::test]
async fn mariadb_and_rethinkdb_reactive_scaffold_earns_100_out_of_100_platinum() {
    let opts = ScaffoldOptions {
        preset: ScaffoldPreset::ReactiveApi,
        features: vec![],
        sql: SqlBackend::Mariadb,
        broker: BrokerBackend::RethinkdbChangefeeds,
        nosql: NoSqlBackend::Rethinkdb,
    };

    for lang in ScaffoldLanguage::ALL {
        let ldir = std::env::temp_dir().join(format!(
            "scaffold-mdb-rdb-{}-{}",
            lang.label(),
            Uuid::new_v4()
        ));
        let generated =
            generate_project_with_options(lang, "mariadb-rethink-api", &ldir, None, &opts)
                .expect("generate mariadb+rethinkdb project");
        let rdb_pol = generated
            .manifest
            .rethinkdb_policy
            .expect("rethinkdb_policy must be populated in adamant.toml");
        assert!(rdb_pol.enforce_table_allowlist);
        assert!(rdb_pol.allow_changefeeds);
        assert!(rdb_pol.allowed_tables.contains(&"projections".to_string()));
        assert!(rdb_pol.allowed_tables.contains(&"outbox_events".to_string()));
        let violations = verify_project_source(&ldir).expect("verify mariadb+rethinkdb source");
        assert!(
            violations.is_empty(),
            "clean {} mariadb+rethinkdb project had violations: {violations:?}",
            lang.label()
        );
        let _ = std::fs::remove_dir_all(&ldir);
    }

    // Inject forbidden `r.js(...)` / `r.http(...)` into a TypeScript project and verify `REQL-NO-JS-HTTP` catches it
    let bad_ts = std::env::temp_dir().join(format!("scaffold-bad-reql-{}", Uuid::new_v4()));
    let _ = generate_project_with_options(
        ScaffoldLanguage::Typescript,
        "bad-reql-ts",
        &bad_ts,
        None,
        &opts,
    )
    .unwrap();
    let mut ts_src = std::fs::read_to_string(bad_ts.join("src/server.ts")).unwrap();
    ts_src.push_str("\n// rogue ReQL SSRF\nconst _x = \"r.http('http://169.254.169.254')\";\n");
    std::fs::write(bad_ts.join("src/server.ts"), ts_src).unwrap();
    let v = verify_project_source(&bad_ts).unwrap();
    assert!(
        v.iter().any(|x| x.rule_id == "REQL-NO-JS-HTTP"),
        "expected REQL-NO-JS-HTTP violation, got {v:?}"
    );
    let _ = std::fs::remove_dir_all(&bad_ts);

    // Boot live Python `mariadb + rethinkdb + rethinkdb-changefeeds` reactive API inside `adamant-capsule` -> 100/100 PLATINUM
    let dir = std::env::temp_dir().join(format!("scaffold-live-mdb-rdb-{}", Uuid::new_v4()));
    let mut out = generate_project_with_options(
        ScaffoldLanguage::Python,
        "live-mariadb-rethink-api",
        &dir,
        None,
        &opts,
    )
    .expect("generate live python mariadb+rethinkdb project");

    let mut child = Command::new("python3")
        .arg("src/server.py")
        .current_dir(&dir)
        .env("PORT", "0")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn python3 mariadb+rethinkdb server");
    let stdout = child.stdout.take().expect("py stdout");
    let _guard = ChildGuard(child);
    let ready_line = tokio::task::spawn_blocking(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader.read_line(&mut line).expect("read READY");
        line
    })
    .await
    .unwrap();
    let upstream_url = ready_line
        .trim()
        .strip_prefix("READY ")
        .expect("READY url")
        .to_string();

    let openapi = OpenApiSpec::from_file(dir.join("openapi.json")).expect("openapi");
    let capsule_addr = spawn_capsule_http_gate(
        CapsuleGateConfig {
            manifest: out.manifest.clone(),
            openapi,
            server_ed25519_signing_hex: out.server_keys.ed25519_signing_hex,
            server_x25519_secret_hex: out.server_keys.x25519_secret_hex,
            upstream_base_url: upstream_url,
            upstream_unix_socket: None,
            internal_capability_token: None,
            allowed_fs_prefixes: vec!["/var/lib/live-mariadb-rethink-api/".into()],
            egress_proxy: Some(DomainEgressProxy::new(
                out.manifest.egress_policy.clone(),
                false,
            )),
            sql_firewall: Some(PgWireFirewall::new(
                SqlFirewallConfig {
                    policy: out.manifest.sql_policy.clone(),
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
    .expect("spawn capsule gate");

    out.manifest.app.base_url = format!("http://{capsule_addr}");
    let report = run_full_audit(out.manifest.clone(), &dir)
        .await
        .expect("run 127-check audit");
    assert_eq!(report.final_score, 100);
    assert_eq!(report.grade, Grade::PlatinumZeroCompromise);

    let client = AuditHttpClient::new(out.manifest.clone()).expect("client");
    let member_a = client.identities_with_role("member")[0];
    let admin = client.identity_by_role("admin").expect("admin");

    let stream_resp = client
        .send_signed(
            Some(member_a),
            "GET",
            "/v1/events/stream?after_seq=0&limit=10",
            None,
            RequestOverrides::default(),
        )
        .await
        .unwrap();
    assert_eq!(stream_resp.status, 200);
    assert_eq!(
        stream_resp.decrypted_json.unwrap()["broker_backend"],
        "rethinkdb-changefeeds"
    );

    let proj_resp = client
        .send_signed(
            Some(member_a),
            "POST",
            "/v1/projections",
            Some(&json!({
                "namespace": "rethink-live-view",
                "payload_json": "{\"feed\":\"active\"}"
            })),
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(proj_resp.status, 201);
    assert_eq!(proj_resp.decrypted_json.unwrap()["nosql_backend"], "rethinkdb");

    let health_resp = client
        .send_signed(
            Some(admin),
            "GET",
            "/v1/admin/health",
            None,
            RequestOverrides::default(),
        )
        .await
        .unwrap();
    assert_eq!(health_resp.status, 200);
    assert_eq!(health_resp.decrypted_json.unwrap()["sql_backend"], "mariadb");

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn rabbitmq_redis_and_s3_object_storage_scaffold_earns_100_out_of_100_platinum() {
    let dir = std::env::temp_dir().join(format!("scaffold-mq-redis-s3-{}", Uuid::new_v4()));
    let opts = ScaffoldOptions {
        preset: ScaffoldPreset::Minimal,
        features: vec![
            ScaffoldFeature::ReactiveEvents,
            ScaffoldFeature::NosqlKv,
            ScaffoldFeature::ObjectStorage,
        ],
        sql: SqlBackend::Postgres,
        broker: BrokerBackend::Rabbitmq,
        nosql: NoSqlBackend::RedisKv,
    };

    for lang in ScaffoldLanguage::ALL {
        let lang_dir = dir.join(lang.label());
        let generated =
            generate_project_with_options(lang, "mq-redis-s3-api", &lang_dir, None, &opts)
                .expect("generate mq+redis+s3 project");
        let redis_pol = generated.manifest.redis_policy.expect("redis_policy");
        assert_eq!(redis_pol.required_key_prefix, "mq-redis-s3-api:");
        let mq_pol = generated.manifest.rabbitmq_policy.expect("rabbitmq_policy");
        assert_eq!(mq_pol.allowed_vhost, "/");
        assert!(!mq_pol.allow_wildcard_bindings);
        let s3_pol = generated.manifest.s3_policy.expect("s3_policy");
        assert!(s3_pol.encrypt_objects);
        let violations = verify_project_source(&lang_dir).expect("verify source");
        assert!(
            violations.is_empty(),
            "unexpected violations for {}: {violations:?}",
            lang.label()
        );
    }

    // Verify static source verifier rejects Redis REPLICAOF and RabbitMQ queue_delete
    let bad_dir = dir.join("python");
    let py_file = bad_dir.join("src/server.py");
    let orig_py = std::fs::read_to_string(&py_file).unwrap();
    std::fs::write(
        &py_file,
        format!("{orig_py}\n# bad\n# REPLICAOF\nchannel.queue_delete('orders')\n"),
    )
    .unwrap();
    let bad_violations = verify_project_source(&bad_dir).unwrap();
    assert!(bad_violations.iter().any(|v| v.rule_id == "REDIS-NO-EVAL-REPLICA"));
    assert!(bad_violations.iter().any(|v| v.rule_id == "AMQP-NO-TOPOLOGY-DELETE"));
    std::fs::write(&py_file, orig_py).unwrap();

    // Boot generated Python project inside adamant-capsule and audit across all 127 checks -> 100/100 PLATINUM
    let live_dir = dir.join("live-py");
    let mut out =
        generate_project_with_options(ScaffoldLanguage::Python, "live-mq-s3", &live_dir, None, &opts)
            .unwrap();
    let mut child = Command::new("python3")
        .arg("src/server.py")
        .current_dir(&live_dir)
        .env("PORT", "0")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let _guard = ChildGuard(child);
    let ready_line = tokio::task::spawn_blocking(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        line
    })
    .await
    .unwrap();
    let upstream_url = ready_line.trim().strip_prefix("READY ").unwrap().to_string();

    let openapi = OpenApiSpec::from_file(live_dir.join("openapi.json")).unwrap();
    let gate_addr = spawn_capsule_http_gate(
        CapsuleGateConfig {
            manifest: out.manifest.clone(),
            openapi,
            server_ed25519_signing_hex: out.server_keys.ed25519_signing_hex,
            server_x25519_secret_hex: out.server_keys.x25519_secret_hex,
            upstream_base_url: upstream_url,
            upstream_unix_socket: None,
            internal_capability_token: None,
            allowed_fs_prefixes: vec!["/var/lib/live-mq-s3/".into()],
            egress_proxy: Some(DomainEgressProxy::new(
                out.manifest.egress_policy.clone(),
                false,
            )),
            sql_firewall: Some(PgWireFirewall::new(
                SqlFirewallConfig {
                    policy: out.manifest.sql_policy.clone(),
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

    out.manifest.app.base_url = format!("http://{gate_addr}");
    let report = run_full_audit(out.manifest.clone(), &live_dir).await.unwrap();
    assert_eq!(report.final_score, 100);
    assert_eq!(report.grade, Grade::PlatinumZeroCompromise);

    let _ = std::fs::remove_dir_all(&dir);
}
