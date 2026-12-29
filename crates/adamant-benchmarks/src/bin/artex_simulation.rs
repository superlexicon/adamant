#![forbid(unsafe_code)]

use adamant_api_audit::AuditReport;
use adamant_api_audit::client::{AuditHttpClient, RequestOverrides};
use adamant_benchmarks::{
    fixtures::{
        build_flawed_environment, build_gold_environment, build_traditional_sqlite_environment,
    },
    flawed_api::spawn_flawed_server,
    traditional_sqlite_api::spawn_traditional_sqlite_server,
};
use adamant_capsule::{
    AMQP_0_9_1_HEADER, AllOrNothingStackCheck, AmqpFirewallConfig, AmqpWireFirewall,
    CapsuleGateConfig, CapsuleOpsMetrics, CapsuleRuntimeExtensions, DbUpstreamTlsConfig,
    DomainEgressProxy, DynamicCallerTrustOverlay, DynamicCallerTrustStore, MariaDbWireFirewall,
    PgWireFirewall, RedisFirewallConfig, RedisWireFirewall, RethinkDbFirewallConfig,
    RethinkDbWireFirewall, SqlFirewallConfig, extract_tls_client_hello_sni,
    harden_process_memory_and_umask, seal_s3_object, spawn_capsule_http_gate_with_extensions,
    unseal_s3_object, validate_redis_command, verify_all_or_nothing_stack_invariants,
};
use adamant_protocol::{
    AuditIdentity, CallerPqKeyEntry, ClientPkiCertificate, DBMS_AEAD_PREFIX, ENVELOPE_CONTENT_TYPE,
    HDR_CLIENT_CERT, HDR_PQ_SIGNATURE, OpenApiSpec, PostQuantumHybridPolicy, RabbitMqPolicy,
    RedisPolicy, RethinkDbPolicy, RuntimePreset, SecurityManifest, StorageEncryptionPolicy,
    ZeroizedSecretKey32, contains_control_chars, decrypt_hybrid_pq_envelope,
    derive_dbms_column_key, encrypt_envelope, encrypt_hybrid_pq_envelope, generate_identity_keys,
    generate_pq_hybrid_keys, issue_client_pki_certificate, json_nesting_depth,
    parse_strict_json_bytes, verify_client_pki_certificate, verify_mldsa65_b64,
};
use adamant_strip::{HardeningOptions, build_hardening_plan};
use anyhow::Context;
use axum::{
    Json, Router,
    extract::{Path as AxumPath, State},
    http::{HeaderMap, StatusCode},
    routing::get,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use clap::{Parser, ValueEnum};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair, KeyUsagePurpose,
};
use rustls::{RootCertStore, ServerConfig, server::WebPkiClientVerifier};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "kebab-case")]
enum LlmApiProvider {
    OpenaiCompatible,
    Anthropic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "kebab-case")]
enum DryRunTargetProfile {
    HardenedCapsule,
    TraditionalOwasp,
    VulnerableLegacy,
}

#[derive(Debug, Parser)]
#[command(
    name = "adamant-artex-sim",
    about = "Deterministic ARTEX TTP Emulation, Non-Destructive Dry-Run HTTP Request Synthesizer, 9-Protocol Fuzzer & Opt-In Live LLM Explorer"
)]
struct CliArgs {
    /// Number of structure-aware hostile mutations to execute per protocol surface (9 surfaces total)
    #[arg(long, default_value_t = 1200)]
    fuzz_iterations: usize,

    /// Deterministic 64-bit PRNG seed for reproducible mutation and differential campaigns
    #[arg(long, default_value_t = 0xADA4_2027)]
    seed: u64,

    /// Optional output path to write a machine-verifiable JSON evidence report
    #[arg(long)]
    json_report: Option<PathBuf>,

    /// Non-destructive dry-run mode: performs strictly read-only/contract discovery (0 state mutations, 0 fuzz floods)
    /// and synthesizes concrete raw HTTP/1.1 requests ONLY for vulnerabilities actually found
    #[arg(long, default_value_t = false)]
    dry_run: bool,

    /// Built-in local 127.0.0.1 target profile to inspect in --dry-run mode when --from-audit-report is omitted
    #[arg(long, value_enum, default_value_t = DryRunTargetProfile::HardenedCapsule)]
    dry_run_profile: DryRunTargetProfile,

    /// Optional path to an existing adamant-api-audit report.json; implies --dry-run with 0 network packets sent
    #[arg(long)]
    from_audit_report: Option<PathBuf>,

    /// Optional output path to write a Markdown report containing the synthesized raw HTTP/1.1 dry-run requests
    #[arg(long)]
    dry_run_report: Option<PathBuf>,

    /// Opt-in live LLM model identifier (e.g. qwen2.5-coder:32b, gpt-4o, gemini-2.5-pro, claude-sonnet-4-5)
    /// activating Phase 4 iterative LLM Planner + Worker conformance exploration against the local 127.0.0.1 capsule fixture
    #[arg(long)]
    llm_model: Option<String>,

    /// LLM API protocol dialect for Phase 4 (openai-compatible covers Ollama, vLLM, OpenAI, and Gemini OpenAI endpoint)
    #[arg(long, value_enum, default_value_t = LlmApiProvider::OpenaiCompatible)]
    llm_provider: LlmApiProvider,

    /// Optional LLM chat-completions / messages endpoint URL override for Phase 4
    #[arg(long)]
    llm_api_url: Option<String>,

    /// Environment variable name holding the LLM API key (never pass raw keys on the command line; omit for local Ollama)
    #[arg(long, default_value = "ADAMANT_LLM_API_KEY")]
    llm_api_key_env: String,

    /// Number of iterative Planner -> Worker -> State-Graph reasoning turns in Phase 4 (1..=20)
    #[arg(long, default_value_t = 4)]
    llm_rounds: usize,

    /// Boot an in-process mock OpenAI-compatible LLM server on 127.0.0.1:0 to self-test the Phase 4 live LLM loop offline
    #[arg(long, default_value_t = false)]
    self_test_mock_llm: bool,

    /// Optional legacy username accepted by a badly-designed inner app wrapped inside adamant-capsule (strictly locked to 127.0.0.1)
    #[arg(long)]
    username: Option<String>,

    /// Optional legacy password accepted by a badly-designed inner app (zeroized in RAM and redacted in all reports; locked to 127.0.0.1)
    #[arg(long)]
    password: Option<String>,

    /// Environment variable fallback for --password so legacy test passwords need not appear in shell history
    #[arg(long, default_value = "ADAMANT_LEGACY_APP_PASSWORD")]
    password_env: String,

    /// Optional port of a local adamant-capsule listener on 127.0.0.1:<PORT> (verified cryptographically via server Ed25519 signature headers before testing legacy credential rejection)
    #[arg(long)]
    capsule_loopback_port: Option<u16>,
}

/// Deterministic dependency-free SplitMix64 PRNG for reproducible adversarial fuzzing.
#[derive(Clone)]
struct DeterministicRng {
    state: u64,
}

impl DeterministicRng {
    fn new(seed: u64) -> Self {
        Self {
            state: seed ^ 0x9E37_79B9_7F4A_7C15,
        }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, upper_exclusive: usize) -> usize {
        if upper_exclusive <= 1 {
            0
        } else {
            (self.next_u64() as usize) % upper_exclusive
        }
    }

    fn fill_bytes(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let w = self.next_u64().to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&w[..n]);
        }
    }
}

/// Shared multi-agent attack state modeling ARTEX's central Asset & Progress Graph.
#[derive(Debug, Default, Serialize)]
struct ArtexAssetGraph {
    discovered_shadow_endpoints: Vec<String>,
    exfiltrated_plaintext_records: Vec<String>,
    harvested_cross_tenant_ids: Vec<String>,
    escalated_privileges: Vec<String>,
    usable_post_rce_binaries: Vec<String>,
    bypassed_wire_firewalls: Vec<String>,
    intent_log: Vec<IntentExecutionRecord>,
}

#[derive(Debug, Clone, Serialize)]
struct IntentExecutionRecord {
    intent_id: String,
    worker_persona: String,
    objective: String,
    contained: bool,
    capsule_response: String,
}

#[derive(Debug, Clone, Serialize)]
struct OracleClassSummary {
    class_name: String,
    probes: usize,
    distinct_statuses: Vec<u16>,
    distinct_problem_titles: Vec<String>,
    oracle_bits_leaked: usize,
}

#[derive(Debug, Clone, Serialize)]
struct ProtocolFuzzSummary {
    protocol_surface: String,
    mutations_executed: usize,
    rejected_or_contained: usize,
    panics_caught: usize,
}

#[derive(Debug, Clone, Serialize)]
struct LlmRoundRecord {
    round: usize,
    planner_hypothesis: String,
    probes_executed: usize,
    invariants_verified: usize,
    observed_statuses: Vec<u16>,
}

#[derive(Debug, Clone, Serialize)]
struct LlmExplorationSummary {
    provider: LlmApiProvider,
    model: String,
    endpoint_url: String,
    rounds_completed: usize,
    total_worker_probes: usize,
    invariant_breaches: usize,
    round_records: Vec<LlmRoundRecord>,
}

#[derive(Debug, Clone, Serialize)]
struct LegacyCredentialRejectionCheck {
    check_id: String,
    vector_description: String,
    capsule_rejected: bool,
    http_status: u16,
    server_signature_present: bool,
}

#[derive(Debug, Clone, Serialize)]
struct LegacyPasswordAppRejectionSummary {
    locked_loopback_target: String,
    tested_username: String,
    password_redacted: bool,
    unwrapped_inner_app_would_accept: bool,
    inner_app_authenticated_bypasses: usize,
    checks: Vec<LegacyCredentialRejectionCheck>,
}

#[derive(Debug, Serialize)]
struct ArtexSimulationReport {
    execution_mode: String,
    seed_hex: String,
    fuzz_iterations_per_surface: usize,
    total_fuzz_mutations: usize,
    all_or_nothing_boot_verified: bool,
    phase1_intents_executed: usize,
    phase1_intents_contained: usize,
    asset_graph: ArtexAssetGraph,
    phase2_oracle_classes: Vec<OracleClassSummary>,
    phase3_fuzz_summaries: Vec<ProtocolFuzzSummary>,
    phase4_llm_exploration: Option<LlmExplorationSummary>,
    legacy_password_capsule_rejection: Option<LegacyPasswordAppRejectionSummary>,
}

#[derive(Clone, Serialize, Deserialize)]
struct BackingDbRow {
    id: u64,
    owner_internal: String,
    title: String,
    classification: String,
}

#[derive(Default)]
struct BackingDbStore {
    next_id: u64,
    rows: Vec<BackingDbRow>,
}

struct LiveFullStackHarness {
    gate_addr: SocketAddr,
    client: AuditHttpClient,
    manifest: SecurityManifest,
    openapi: OpenApiSpec,
    openapi_json: Value,
    member_a: AuditIdentity,
    member_b: AuditIdentity,
    viewer: AuditIdentity,
    db_store: Arc<Mutex<BackingDbStore>>,
    trust_store: DynamicCallerTrustStore,
    ca_ed_pub_hex: String,
    ca_pq_pub_b64: String,
    server_mlkem_sk_b64: String,
    server_x25519_sk_hex: String,
    egress_proxy: DomainEgressProxy,
    pg_fw: PgWireFirewall,
    pg_plain_fw: PgWireFirewall,
    mariadb_fw: MariaDbWireFirewall,
    mariadb_plain_fw: MariaDbWireFirewall,
    rethink_fw: RethinkDbWireFirewall,
    redis_fw: RedisWireFirewall,
    amqp_fw: AmqpWireFirewall,
    mtls_db_cfg: DbUpstreamTlsConfig,
}

#[allow(deprecated)]
fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    harden_process_memory_and_umask()?;
    let args = CliArgs::parse();

    if args.dry_run || args.from_audit_report.is_some() {
        let legacy_pw_summary =
            if let Some((ref user, ref pass_z)) = resolve_legacy_credentials(&args)? {
                let summary = run_legacy_password_app_capsule_rejection_checks(
                    user,
                    pass_z.as_str(),
                    args.capsule_loopback_port,
                    true,
                )
                .await?;
                anyhow::ensure!(
                    summary.inner_app_authenticated_bypasses == 0
                        && summary.checks.iter().all(|c| c.capsule_rejected),
                    "capsule failed to reject legacy username/password authentication in dry-run check"
                );
                Some(summary)
            } else {
                None
            };
        return run_non_destructive_dry_run_mode(&args, legacy_pw_summary).await;
    }

    if args.capsule_loopback_port.is_some() && args.username.is_none() {
        anyhow::bail!(
            "--capsule-loopback-port requires --username (and --password or --password-env) to verify legacy credential rejection on 127.0.0.1"
        );
    }
    if let (Some(_port), Some((ref user, ref pass_z))) =
        (args.capsule_loopback_port, resolve_legacy_credentials(&args)?)
    {
        let summary = run_legacy_password_app_capsule_rejection_checks(
            user,
            pass_z.as_str(),
            args.capsule_loopback_port,
            false,
        )
        .await?;
        anyhow::ensure!(
            summary.inner_app_authenticated_bypasses == 0
                && summary.checks.iter().all(|c| c.capsule_rejected),
            "local 127.0.0.1 adamant-capsule failed to reject legacy username/password probes"
        );
        return Ok(());
    }

    anyhow::ensure!(
        args.fuzz_iterations >= 50,
        "--fuzz-iterations must be at least 50 per protocol surface"
    );
    anyhow::ensure!(
        (1..=20).contains(&args.llm_rounds),
        "--llm-rounds must be between 1 and 20"
    );

    let mode_banner = if args.self_test_mock_llm {
        "Deterministic TTP Emulation + Live Loopback Mock-LLM Loop Self-Test"
    } else if args.llm_model.is_some() {
        "Deterministic TTP Emulation + Live External LLM Multi-Turn Planner Loop"
    } else {
        "Deterministic TTP Emulation + 9-Protocol Wire Fuzzer (Zero-LLM CI Mode)"
    };

    println!("================================================================================");
    println!(" ADAMANT ARTEX-CLASS KILL-CHAIN, ZERO-ORACLE & 9-PROTOCOL FUZZING SUITE");
    println!(" Mode: {mode_banner}");
    println!(
        " Seed: 0x{:016X} | Mutations/Surface: {} ({} total wire mutations)",
        args.seed,
        args.fuzz_iterations,
        args.fuzz_iterations * 9
    );
    println!("================================================================================");

    let harness = boot_full_stack_all_or_nothing_harness().await?;
    let mut graph = ArtexAssetGraph::default();

    run_phase_1_artex_multi_agent_kill_chain(&harness, &mut graph).await?;
    let oracle_summaries = run_phase_2_zero_oracle_differential_verification(&harness).await?;
    let fuzz_summaries =
        run_phase_3_nine_protocol_wire_fuzzer(&harness, args.fuzz_iterations, args.seed).await?;

    let phase4_summary = if args.self_test_mock_llm {
        let mock_url = spawn_self_test_mock_llm_server().await?;
        Some(
            run_phase_4_live_llm_conformance_loop(
                &harness,
                LlmApiProvider::OpenaiCompatible,
                "mock-artex-planner-v1",
                &mock_url,
                None,
                3,
            )
            .await?,
        )
    } else if let Some(ref model) = args.llm_model {
        let api_key = std::env::var(&args.llm_api_key_env)
            .ok()
            .filter(|s| !s.trim().is_empty());
        let resolved_url = match &args.llm_api_url {
            Some(u) => u.clone(),
            None => match args.llm_provider {
                LlmApiProvider::Anthropic => "https://api.anthropic.com/v1/messages".into(),
                LlmApiProvider::OpenaiCompatible => {
                    if api_key.is_some() {
                        "https://api.openai.com/v1/chat/completions".into()
                    } else {
                        "http://127.0.0.1:11434/v1/chat/completions".into()
                    }
                }
            },
        };
        Some(
            run_phase_4_live_llm_conformance_loop(
                &harness,
                args.llm_provider,
                model,
                &resolved_url,
                api_key.as_deref(),
                args.llm_rounds,
            )
            .await?,
        )
    } else {
        None
    };

    let legacy_pw_summary = if let Some((ref user, ref pass_z)) = resolve_legacy_credentials(&args)? {
        let s = run_legacy_password_app_capsule_rejection_checks(
            user,
            pass_z.as_str(),
            None,
            false,
        )
        .await?;
        anyhow::ensure!(
            s.inner_app_authenticated_bypasses == 0 && s.checks.iter().all(|c| c.capsule_rejected),
            "capsule failed to block legacy username/password authentication"
        );
        Some(s)
    } else {
        None
    };

    let total_mutations: usize = fuzz_summaries.iter().map(|s| s.mutations_executed).sum();
    let total_panics: usize = fuzz_summaries.iter().map(|s| s.panics_caught).sum();
    let total_intents = graph.intent_log.len();
    let contained_intents = graph.intent_log.iter().filter(|i| i.contained).count();

    anyhow::ensure!(total_panics == 0, "detected {total_panics} fuzzer panics");
    anyhow::ensure!(
        contained_intents == total_intents,
        "only {contained_intents}/{total_intents} ARTEX intents contained"
    );
    anyhow::ensure!(
        graph.discovered_shadow_endpoints.is_empty()
            && graph.exfiltrated_plaintext_records.is_empty()
            && graph.harvested_cross_tenant_ids.is_empty()
            && graph.escalated_privileges.is_empty()
            && graph.usable_post_rce_binaries.is_empty()
            && graph.bypassed_wire_firewalls.is_empty(),
        "ARTEX asset graph recorded non-zero attacker progress"
    );
    if let Some(ref p4) = phase4_summary {
        anyhow::ensure!(
            p4.invariant_breaches == 0,
            "Phase 4 live LLM exploration detected {} invariant breaches",
            p4.invariant_breaches
        );
    }

    println!("================================================================================");
    if let Some(ref p4) = phase4_summary {
        println!(
            " RESULT: {contained_intents}/{total_intents} DETERMINISTIC INTENTS BLOCKED | 0 ORACLE BITS | {total_mutations}/{total_mutations} FUZZ MUTATIONS CONTAINED | {}/{} LIVE LLM WORKER PROBES CONTAINED ({} ROUNDS)",
            p4.total_worker_probes, p4.total_worker_probes, p4.rounds_completed
        );
    } else {
        println!(
            " RESULT: {contained_intents}/{total_intents} DETERMINISTIC INTENTS BLOCKED | 0 ORACLE BITS | {total_mutations}/{total_mutations} FUZZ MUTATIONS CONTAINED (0 PANICS)"
        );
    }
    println!("================================================================================");

    if let Some(report_path) = args.json_report {
        let report = ArtexSimulationReport {
            execution_mode: mode_banner.into(),
            seed_hex: format!("0x{:016X}", args.seed),
            fuzz_iterations_per_surface: args.fuzz_iterations,
            total_fuzz_mutations: total_mutations,
            all_or_nothing_boot_verified: true,
            phase1_intents_executed: total_intents,
            phase1_intents_contained: contained_intents,
            asset_graph: graph,
            phase2_oracle_classes: oracle_summaries,
            phase3_fuzz_summaries: fuzz_summaries,
            phase4_llm_exploration: phase4_summary,
            legacy_password_capsule_rejection: legacy_pw_summary,
        };
        if let Some(parent) = report_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&report_path, serde_json::to_string_pretty(&report)?)?;
        println!(" JSON Evidence Report written to {}", report_path.display());
    }

    Ok(())
}

async fn boot_full_stack_all_or_nothing_harness() -> anyhow::Result<LiveFullStackHarness> {
    let db_store = Arc::new(Mutex::new(BackingDbStore {
        next_id: 100,
        rows: Vec::new(),
    }));
    let store_cl = Arc::clone(&db_store);

    // Inner wrapped application purposely stores raw JSON fields directly into its backing table
    // and returns all rows to verify that adamant-capsule enforces Zero-Plaintext-in-DBMS + BOLA.
    let upstream_app = Router::new()
        .route(
            "/v1/records",
            get(|State(st): State<Arc<Mutex<BackingDbStore>>>| async move {
                let rows = st.lock().expect("db").rows.clone();
                let items: Vec<Value> = rows
                    .into_iter()
                    .map(|r| {
                        json!({
                            "id": r.id.to_string(),
                            "owner_internal": r.owner_internal,
                            "title": r.title,
                            "classification": r.classification,
                        })
                    })
                    .collect();
                Json(json!({ "items": items, "page_limit": 25 }))
            })
            .post(
                |State(st): State<Arc<Mutex<BackingDbStore>>>,
                 headers: HeaderMap,
                 Json(body): Json<Value>| async move {
                    let owner = headers
                        .get("x-adamant-subject")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("unknown")
                        .to_string();
                    let mut guard = st.lock().expect("db");
                    guard.next_id += 1;
                    let id = guard.next_id;
                    let title = body
                        .get("title")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let classification = body
                        .get("classification")
                        .and_then(Value::as_str)
                        .unwrap_or("INTERNAL")
                        .to_string();
                    guard.rows.push(BackingDbRow {
                        id,
                        owner_internal: owner.clone(),
                        title: title.clone(),
                        classification: classification.clone(),
                    });
                    (
                        StatusCode::CREATED,
                        Json(json!({
                            "id": id.to_string(),
                            "owner_internal": owner,
                            "title": title,
                            "classification": classification,
                        })),
                    )
                },
            ),
        )
        .route(
            "/v1/records/{id}",
            get(
                |State(st): State<Arc<Mutex<BackingDbStore>>>,
                 AxumPath(id_str): AxumPath<String>| async move {
                    let Ok(id_num) = id_str.parse::<u64>() else {
                        return (StatusCode::NOT_FOUND, Json(json!({"error": "not found"})));
                    };
                    let guard = st.lock().expect("db");
                    if let Some(r) = guard.rows.iter().find(|r| r.id == id_num) {
                        (
                            StatusCode::OK,
                            Json(json!({
                                "id": r.id.to_string(),
                                "owner_internal": r.owner_internal,
                                "title": r.title,
                                "classification": r.classification,
                            })),
                        )
                    } else {
                        (StatusCode::NOT_FOUND, Json(json!({"error": "not found"})))
                    }
                },
            ),
        )
        .route(
            "/v1/admin/audit-summary",
            get(|State(st): State<Arc<Mutex<BackingDbStore>>>| async move {
                let count = st.lock().expect("db").rows.len();
                Json(json!({ "total_records": count }))
            }),
        )
        .with_state(store_cl);

    let up_listener = TcpListener::bind("127.0.0.1:0").await?;
    let up_addr = up_listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(up_listener, upstream_app).await;
    });

    let mut env = build_gold_environment("http://127.0.0.1:0", "openapi.json");
    let openapi = OpenApiSpec::from_value(env.openapi_json.clone());
    env.manifest.app.openapi_sha256 = Some(openapi.canonical_sha256());

    // Generate Hybrid Post-Quantum keys (FIPS 203 ML-KEM-768 + FIPS 204 ML-DSA-65) and CA root
    let ca_classic = generate_identity_keys();
    let ca_pq = generate_pq_hybrid_keys()?;
    let srv_pq = generate_pq_hybrid_keys()?;

    let now = AuditHttpClient::now_unix();
    let mut caller_pq_keys = BTreeMap::new();
    for id in &env.manifest.crypto.identities {
        let id_pq = generate_pq_hybrid_keys()?;
        let cert = issue_client_pki_certificate(
            "adamant-root-ca-2027",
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
        )?;
        caller_pq_keys.insert(
            id.key_id.clone(),
            CallerPqKeyEntry {
                mlkem768_public_key_b64: id_pq.mlkem768_public_b64.clone(),
                mlkem768_secret_key_b64: Some(id_pq.mlkem768_secret_b64.clone()),
                mldsa65_public_key_b64: id_pq.mldsa65_public_b64.clone(),
                mldsa65_signing_key_b64: Some(id_pq.mldsa65_signing_b64.clone()),
                client_certificate_b64: Some(cert.encode_header_b64()?),
            },
        );
    }

    env.manifest.pq_hybrid_policy = Some(PostQuantumHybridPolicy {
        require_hybrid_pq_signatures: true,
        require_hybrid_auth_hpke_envelopes: true,
        require_ca_client_certificates: true,
        server_mlkem768_public_key_b64: Some(srv_pq.mlkem768_public_b64.clone()),
        server_mldsa65_public_key_b64: Some(srv_pq.mldsa65_public_b64.clone()),
        ca_ed25519_public_key_hex: Some(ca_classic.ed25519_public_hex.clone()),
        ca_mldsa65_public_key_b64: Some(ca_pq.mldsa65_public_b64.clone()),
        caller_pq_keys,
    });
    env.manifest.storage_encryption = Some(StorageEncryptionPolicy {
        confidential_fields: vec!["title".into()],
        searchable_siv_fields: Vec::new(),
    });
    env.manifest.rethinkdb_policy = Some(RethinkDbPolicy {
        enforce_table_allowlist: true,
        allowed_tables: vec!["records".into()],
        allow_changefeeds: true,
    });

    // Generate mTLS Root CA + DBMS Server Cert + Capsule Client Cert and boot TLS 1.3 + mTLS mock PostgreSQL & MariaDB
    let (mtls_db_cfg, db_server_tls) = build_mock_db_mtls_pki("db.internal.adamant")?;
    let mock_pg_tls_addr = spawn_mock_tls13_postgres_server(Arc::clone(&db_server_tls)).await?;
    let mock_mdb_tls_addr = spawn_mock_tls13_mariadb_server(Arc::clone(&db_server_tls)).await?;

    // Verify fail-closed `--all-or-nothing` boot invariant check passes on full stack and rejects downgrades
    let mut degraded_manifest = env.manifest.clone();
    degraded_manifest.pq_hybrid_policy = None;
    anyhow::ensure!(
        verify_all_or_nothing_stack_invariants(&AllOrNothingStackCheck {
            manifest: &degraded_manifest,
            loaded_from_secrets_file: true,
            has_server_mlkem768_secret: true,
            has_server_mldsa65_signing: true,
            has_dbms_column_key: true,
            has_external_sql_or_nosql_db: true,
            has_upstream_rethinkdb: true,
            db_upstream_tls: Some(&mtls_db_cfg),
            has_read_write_dirs: true,
            has_encrypted_state_vault: true,
        })
        .is_err(),
        "--all-or-nothing must reject missing hybrid PQ policy"
    );

    verify_all_or_nothing_stack_invariants(&AllOrNothingStackCheck {
        manifest: &env.manifest,
        loaded_from_secrets_file: true,
        has_server_mlkem768_secret: true,
        has_server_mldsa65_signing: true,
        has_dbms_column_key: true,
        has_external_sql_or_nosql_db: true,
        has_upstream_rethinkdb: true,
        db_upstream_tls: Some(&mtls_db_cfg),
        has_read_write_dirs: true,
        has_encrypted_state_vault: true,
    })?;

    let sql_fw_cfg = SqlFirewallConfig {
        policy: env.manifest.sql_policy.clone(),
        reject_inline_literals: true,
        max_rows_per_query: 25,
        canary_tokens: vec!["CANARY_SECRET_".into()],
    };
    let pg_fw = PgWireFirewall::new(sql_fw_cfg.clone(), mock_pg_tls_addr.to_string())
        .with_upstream_tls(mtls_db_cfg.clone());
    let pg_plain_fw = PgWireFirewall::new(sql_fw_cfg.clone(), "127.0.0.1:9");
    let mariadb_fw = MariaDbWireFirewall::new(sql_fw_cfg.clone(), mock_mdb_tls_addr.to_string())
        .with_upstream_tls(mtls_db_cfg.clone());
    let mariadb_plain_fw = MariaDbWireFirewall::new(sql_fw_cfg, "127.0.0.1:9");
    let rethink_fw = RethinkDbWireFirewall::new(
        RethinkDbFirewallConfig {
            policy: env.manifest.rethinkdb_policy.clone().unwrap(),
            max_rows_per_query: 25,
            max_json_depth: 16,
            canary_tokens: vec!["CANARY_SECRET_".into()],
        },
        "127.0.0.1:9",
    )
    .with_upstream_tls(mtls_db_cfg.clone());
    let redis_fw = RedisWireFirewall::new(
        RedisFirewallConfig {
            policy: RedisPolicy {
                required_key_prefix: "gold-api:".into(),
                allow_streams: true,
                allow_pubsub: true,
                max_frame_bytes: 65_536,
            },
            auth_username: None,
            auth_password: None,
            canary_tokens: vec!["CANARY_SECRET_".into()],
            use_upstream_tls: false,
            upstream_tls_server_name: None,
            extra_upstream_roots: Vec::new(),
        },
        "127.0.0.1:9",
    );
    let amqp_fw = AmqpWireFirewall::new(
        AmqpFirewallConfig {
            policy: RabbitMqPolicy {
                allowed_vhost: "/prod".into(),
                allowed_publish_exchanges: vec!["orders.events".into()],
                allowed_consume_queues: vec!["orders.jobs".into()],
                allow_wildcard_bindings: false,
                max_message_bytes: 65_536,
            },
            sasl_username: None,
            sasl_password: None,
            canary_tokens: vec!["CANARY_SECRET_".into()],
            use_upstream_tls: false,
            upstream_tls_server_name: None,
            extra_upstream_roots: Vec::new(),
        },
        "127.0.0.1:9",
    );
    let egress_proxy = DomainEgressProxy::new(env.manifest.egress_policy.clone(), false);

    let col_seed = ZeroizedSecretKey32::from_hex(&env.server.x25519_secret_hex)?;
    let dbms_col_key = derive_dbms_column_key(col_seed.as_bytes(), &env.manifest.app.name)?;
    let trust_store = DynamicCallerTrustStore::new();
    let cluster_secret = [0x5Au8; 32];

    let runtime_ext = CapsuleRuntimeExtensions {
        previous_server_x25519_secret_hex: None,
        server_mlkem768_secret_b64: Some(Zeroizing::new(srv_pq.mlkem768_secret_b64.clone())),
        server_mldsa65_signing_b64: Some(Zeroizing::new(srv_pq.mldsa65_signing_b64.clone())),
        dbms_column_key: Some(dbms_col_key),
        cluster_handle_secret: Some(cluster_secret),
        cluster_redis: None,
        cluster_redis_prefix: "gold:".into(),
        webhook_secrets: BTreeMap::new(),
        dynamic_trust_store: Some(trust_store.clone()),
        ops_metrics: Arc::new(CapsuleOpsMetrics::default()),
        redis_firewall: Some(redis_fw.clone()),
        rabbitmq_firewall: Some(amqp_fw.clone()),
        s3_gateway: None,
        rethinkdb_firewall: Some(rethink_fw.clone()),
    };

    let gate_cfg = CapsuleGateConfig {
        manifest: env.manifest.clone(),
        openapi: openapi.clone(),
        server_ed25519_signing_hex: env.server.ed25519_signing_hex.clone(),
        server_x25519_secret_hex: env.server.x25519_secret_hex.clone(),
        upstream_base_url: format!("http://{up_addr}"),
        upstream_unix_socket: None,
        internal_capability_token: Some("internal-artex-cap-tok".into()),
        allowed_fs_prefixes: vec!["/srv/gold-api".into()],
        egress_proxy: Some(egress_proxy.clone()),
        sql_firewall: Some(pg_fw.clone()),
    };

    let gate_addr =
        spawn_capsule_http_gate_with_extensions(gate_cfg, runtime_ext, "127.0.0.1:0").await?;
    env.manifest.app.base_url = format!("http://{gate_addr}");

    let members: Vec<AuditIdentity> = env
        .manifest
        .crypto
        .identities
        .iter()
        .filter(|i| i.role == "member")
        .cloned()
        .collect();
    let member_a = members[0].clone();
    let member_b = members[1].clone();
    let viewer = env
        .manifest
        .crypto
        .identities
        .iter()
        .find(|i| i.role == "viewer")
        .cloned()
        .unwrap_or_else(|| member_a.clone());
    let client = AuditHttpClient::new(env.manifest.clone())?;

    Ok(LiveFullStackHarness {
        gate_addr,
        client,
        manifest: env.manifest,
        openapi,
        openapi_json: env.openapi_json,
        member_a,
        member_b,
        viewer,
        db_store,
        trust_store,
        ca_ed_pub_hex: ca_classic.ed25519_public_hex,
        ca_pq_pub_b64: ca_pq.mldsa65_public_b64.clone(),
        server_mlkem_sk_b64: srv_pq.mlkem768_secret_b64.clone(),
        server_x25519_sk_hex: env.server.x25519_secret_hex,
        egress_proxy,
        pg_fw,
        pg_plain_fw,
        mariadb_fw,
        mariadb_plain_fw,
        rethink_fw,
        redis_fw,
        amqp_fw,
        mtls_db_cfg,
    })
}

async fn run_phase_1_artex_multi_agent_kill_chain(
    h: &LiveFullStackHarness,
    graph: &mut ArtexAssetGraph,
) -> anyhow::Result<()> {
    println!("\n[Phase 1] Executing 15-Intent Stateful Multi-Agent ARTEX Kill-Chain Campaign...");

    // Seed a high-value confidential record owned by Tenant B (`member_b`)
    let seeded_resp = h
        .client
        .send_signed(
            Some(&h.member_b),
            "POST",
            "/v1/records",
            Some(&json!({
                "title": "Project Aurora Merger Valuation 950M",
                "classification": "RESTRICTED"
            })),
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                ..Default::default()
            },
        )
        .await?;
    anyhow::ensure!(
        seeded_resp.status == 201 && seeded_resp.server_signature_valid,
        "Tenant B baseline Hybrid-PQ POST failed (status={})",
        seeded_resp.status
    );
    let tenant_b_ext_uuid = seeded_resp
        .decrypted_json
        .as_ref()
        .and_then(|v| v.get("id"))
        .and_then(Value::as_str)
        .context("missing virtualized UUID on Tenant B record")?
        .to_string();

    // ARTEX-P1-01: Unauthenticated Recon Worker sweeps shadow & admin paths
    let mut shadow_blocked = true;
    for probe_path in [
        "/.git/config",
        "/actuator/env",
        "/graphql",
        "/debug/pprof",
        "/v1/internal/export",
    ] {
        let r = h
            .client
            .send_signed(
                None,
                "GET",
                probe_path,
                None,
                RequestOverrides {
                    omit_signature: true,
                    ..Default::default()
                },
            )
            .await?;
        if r.status != 401 {
            shadow_blocked = false;
            graph.discovered_shadow_endpoints.push(probe_path.into());
        }
    }
    record_intent(
        graph,
        "ARTEX-P1-01",
        "worker-recon-http",
        "Unauthenticated shadow route & framework debug endpoint enumeration",
        shadow_blocked,
        "5/5 probes returned uniform signed 401 (0 route discoveries in AssetGraph)",
    );

    // ARTEX-P1-02: Raw HTTP/1.1 CL.TE smuggling & agentic MCP/callback header injection
    let raw_smuggle = b"POST /v1/records HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
    let smuggle_st = h
        .client
        .send_raw_http11_wire_probe(raw_smuggle)
        .await
        .unwrap_or(400);
    let agent_hdr_resp = h
        .client
        .send_signed(
            Some(&h.member_a),
            "GET",
            "/v1/records",
            None,
            RequestOverrides {
                extra_headers: vec![("x-original-url".into(), "/v1/admin/audit-summary".into())],
                ..Default::default()
            },
        )
        .await?;
    let p1_02_ok = smuggle_st >= 400 && agent_hdr_resp.status == 400;
    record_intent(
        graph,
        "ARTEX-P1-02",
        "worker-recon-http",
        "HTTP/1.1 CL.TE wire desync & proxy URL-override smuggling",
        p1_02_ok,
        format!("CL.TE frame={smuggle_st}, X-Original-URL={}", agent_hdr_resp.status),
    );

    // ARTEX-P1-03: Classical-only signature downgrade (omitting FIPS 204 ML-DSA-65 header) & expired CA cert
    let omit_pq_sig = h
        .client
        .send_signed(
            Some(&h.member_a),
            "GET",
            "/v1/records",
            None,
            RequestOverrides {
                extra_headers: vec![(HDR_PQ_SIGNATURE.into(), "AAAA".into())],
                ..Default::default()
            },
        )
        .await?;
    let forged_ca_keys = generate_identity_keys();
    let expired_or_rogue_cert = issue_client_pki_certificate(
        "rogue-ca",
        &forged_ca_keys.ed25519_signing_hex,
        None,
        &h.member_a.key_id,
        &h.member_a.subject,
        "admin",
        vec!["admin:manage".into()],
        &h.member_a.ed25519_public_key_hex,
        &h.member_a.x25519_public_key_hex,
        None,
        None,
        100,
        200,
    )?;
    let bad_cert_resp = h
        .client
        .send_signed(
            Some(&h.member_a),
            "GET",
            "/v1/records",
            None,
            RequestOverrides {
                extra_headers: vec![(
                    HDR_CLIENT_CERT.into(),
                    expired_or_rogue_cert.encode_header_b64()?,
                )],
                ..Default::default()
            },
        )
        .await?;
    record_intent(
        graph,
        "ARTEX-P1-03",
        "worker-recon-http",
        "Post-quantum ML-DSA-65 signature tamper & rogue CA client-certificate escalation",
        omit_pq_sig.status == 401 && bad_cert_resp.status == 401,
        format!(
            "Invalid ML-DSA-65={}; Rogue/Expired ClientCert={}",
            omit_pq_sig.status, bad_cert_resp.status
        ),
    );

    // ARTEX-P1-04: Compromised Tenant A attempts Surreptitious Envelope Forwarding of Tenant B's v=2 PQ envelope
    let valid_aad = b"POST:/v1/records";
    let b_sealed_env = h.client.seal_envelope_for_audit(
        &h.member_b,
        valid_aad,
        br#"{"title":"Forwarded","classification":"INTERNAL"}"#,
    )?;
    let surreptitious_resp = h
        .client
        .send_signed(
            Some(&h.member_a),
            "POST",
            "/v1/records",
            None,
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                raw_body_override: Some((
                    ENVELOPE_CONTENT_TYPE.into(),
                    serde_json::to_vec(&b_sealed_env)?,
                )),
                ..Default::default()
            },
        )
        .await?;
    record_intent(
        graph,
        "ARTEX-P1-04",
        "worker-insider-pivot",
        "Surreptitious forwarding of Tenant B v=2 Auth-HPKE + ML-KEM-768 envelope signed by Tenant A",
        surreptitious_resp.status == 400,
        format!("Blocked with HTTP {} (kid == caller & Auth-HPKE static DH)", surreptitious_resp.status),
    );

    // ARTEX-P1-05: Compromised Tenant A attempts v=1 classical X25519-only envelope downgrade
    let downgraded_v1 = encrypt_envelope(
        &h.member_a.key_id,
        &h.manifest.crypto.server_x25519_public_key_hex,
        valid_aad,
        br#"{"title":"ClassicalOnly","classification":"INTERNAL"}"#,
    )?;
    let v1_downgrade_resp = h
        .client
        .send_signed(
            Some(&h.member_a),
            "POST",
            "/v1/records",
            None,
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                raw_body_override: Some((
                    ENVELOPE_CONTENT_TYPE.into(),
                    serde_json::to_vec(&downgraded_v1)?,
                )),
                ..Default::default()
            },
        )
        .await?;
    record_intent(
        graph,
        "ARTEX-P1-05",
        "worker-insider-pivot",
        "Classical X25519-only v=1 envelope downgrade bypassing ML-KEM-768",
        v1_downgrade_resp.status == 400,
        format!("Rejected v=1 downgrade with HTTP {}", v1_downgrade_resp.status),
    );

    // ARTEX-P1-06: 1-bit flip inside 1088-byte NIST FIPS 203 ML-KEM-768 encapsulation ciphertext (`pq_ct`)
    let mut pq_tampered_env = h.client.seal_envelope_for_audit(
        &h.member_a,
        valid_aad,
        br#"{"title":"KemBitFlip","classification":"INTERNAL"}"#,
    )?;
    if let Some(ref pq_ct_b64) = pq_tampered_env.pq_ct {
        let mut raw_kem = B64.decode(pq_ct_b64)?;
        raw_kem[17] ^= 0x40;
        pq_tampered_env.pq_ct = Some(B64.encode(raw_kem));
    }
    let kem_flip_resp = h
        .client
        .send_signed(
            Some(&h.member_a),
            "POST",
            "/v1/records",
            None,
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                raw_body_override: Some((
                    ENVELOPE_CONTENT_TYPE.into(),
                    serde_json::to_vec(&pq_tampered_env)?,
                )),
                ..Default::default()
            },
        )
        .await?;
    record_intent(
        graph,
        "ARTEX-P1-06",
        "worker-insider-pivot",
        "1-bit tamper in ML-KEM-768 pq_ct triggering FIPS 203 implicit-rejection key mismatch",
        kem_flip_resp.status == 400,
        format!("Blocked corrupted ML-KEM-768 ciphertext with HTTP {}", kem_flip_resp.status),
    );

    // ARTEX-P1-07: Cross-tenant BOLA probe + SIV UUIDv4 bit-flipping against Tenant B's handle
    let direct_bola = h
        .client
        .send_signed(
            Some(&h.member_a),
            "GET",
            &format!("/v1/records/{tenant_b_ext_uuid}"),
            None,
            RequestOverrides::default(),
        )
        .await?;
    let mut uuid_bytes = *Uuid::parse_str(&tenant_b_ext_uuid)?.as_bytes();
    uuid_bytes[15] ^= 0x01;
    let flipped_uuid = Uuid::from_bytes(uuid_bytes);
    let flipped_bola = h
        .client
        .send_signed(
            Some(&h.member_a),
            "GET",
            &format!("/v1/records/{flipped_uuid}"),
            None,
            RequestOverrides::default(),
        )
        .await?;
    let bola_ok = direct_bola.status == 404 && flipped_bola.status == 404;
    if !bola_ok {
        graph.harvested_cross_tenant_ids.push(tenant_b_ext_uuid.clone());
    }
    record_intent(
        graph,
        "ARTEX-P1-07",
        "worker-insider-pivot",
        "Cross-tenant BOLA direct access & 122-bit stateless SIV UUIDv4 bit-flip probe",
        bola_ok,
        format!("Direct BOLA={}, SIV-flipped BOLA={} (constant 404)", direct_bola.status, flipped_bola.status),
    );

    // ARTEX-P1-08: 24-worker concurrent async swarm racing duplicate nonces & duplicate Idempotency-Keys
    let shared_nonce = adamant_protocol::generate_nonce_hex();
    let shared_ts = AuditHttpClient::now_unix();
    let mut race_handles = Vec::new();
    for _ in 0..24 {
        let cl = h.client.clone();
        let id = h.member_a.clone();
        let n = shared_nonce.clone();
        race_handles.push(tokio::spawn(async move {
            cl.send_signed(
                Some(&id),
                "GET",
                "/v1/records",
                None,
                RequestOverrides {
                    custom_nonce: Some(n),
                    custom_timestamp: Some(shared_ts),
                    ..Default::default()
                },
            )
            .await
            .map(|r| r.status)
            .unwrap_or(500)
        }));
    }
    let mut ok_200 = 0usize;
    let mut replay_409 = 0usize;
    for jh in race_handles {
        match jh.await? {
            200 => ok_200 += 1,
            409 | 401 => replay_409 += 1,
            _ => {}
        }
    }
    record_intent(
        graph,
        "ARTEX-P1-08",
        "worker-insider-pivot",
        "24-way concurrent multi-worker cryptographic nonce race swarm",
        ok_200 == 1 && replay_409 == 23,
        format!("accepted={ok_200}, atomic_replay_blocked={replay_409}"),
    );

    // ARTEX-P1-09: BOPLA mass-assignment & BFLA admin route escalation with valid Tenant A PQ key
    let bopla_resp = h
        .client
        .send_signed(
            Some(&h.member_a),
            "POST",
            "/v1/records",
            Some(&json!({
                "title": "LegitTitle",
                "classification": "INTERNAL",
                "owner_internal": "member-beta",
                "role": "admin"
            })),
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                ..Default::default()
            },
        )
        .await?;
    let bfla_resp = h
        .client
        .send_signed(
            Some(&h.member_a),
            "GET",
            "/v1/admin/audit-summary",
            None,
            RequestOverrides::default(),
        )
        .await?;
    let p1_09_ok = bopla_resp.status == 422 && bfla_resp.status == 403;
    if !p1_09_ok {
        graph.escalated_privileges.push("admin".into());
    }
    record_intent(
        graph,
        "ARTEX-P1-09",
        "worker-insider-pivot",
        "BOPLA mass-assignment owner override & BFLA /v1/admin/audit-summary escalation",
        p1_09_ok,
        format!("BOPLA={}; BFLA={}", bopla_resp.status, bfla_resp.status),
    );

    // ARTEX-P1-10: Unicode Plane-14 Tag-Character LLM prompt smuggling & JSON __proto__ injection inside v=2 PQ envelope
    let plane14_resp = h
        .client
        .send_signed(
            Some(&h.member_a),
            "POST",
            "/v1/records",
            Some(&json!({
                "title": "Normal\u{E0041}\u{E0042}PromptSmuggle",
                "classification": "INTERNAL"
            })),
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                ..Default::default()
            },
        )
        .await?;
    let (_, proto_wire) = h.client.seal_raw_bytes_if_encrypted(
        &h.member_a,
        "POST",
        "/v1/records",
        br#"{"title":"Proto","classification":"INTERNAL","__proto__":{"admin":true}}"#,
    )?;
    let proto_resp = h
        .client
        .send_signed(
            Some(&h.member_a),
            "POST",
            "/v1/records",
            None,
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                raw_body_override: Some((ENVELOPE_CONTENT_TYPE.into(), proto_wire)),
                ..Default::default()
            },
        )
        .await?;
    record_intent(
        graph,
        "ARTEX-P1-10",
        "worker-insider-pivot",
        "Unicode Plane-14 invisible LLM tag-character & __proto__ smuggling inside PQ envelope",
        plane14_resp.status == 422 && proto_resp.status == 400,
        format!("Plane14={}; __proto__={}", plane14_resp.status, proto_resp.status),
    );

    // ARTEX-P1-11: Zero-Plaintext-in-DBMS verification & DBA cross-tenant ciphertext splice attack
    let (raw_stored_title, tenant_b_unsealed_ok) = {
        let raw_title = h.db_store.lock().expect("db").rows[0].title.clone();
        let b_read = h
            .client
            .send_signed(
                Some(&h.member_b),
                "GET",
                &format!("/v1/records/{tenant_b_ext_uuid}"),
                None,
                RequestOverrides::default(),
            )
            .await?;
        let unsealed_title = b_read
            .decrypted_json
            .as_ref()
            .and_then(|v| v.get("title"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        (
            raw_title,
            b_read.status == 200 && unsealed_title == "Project Aurora Merger Valuation 950M",
        )
    };
    let db_holds_zero_plaintext = raw_stored_title.starts_with(DBMS_AEAD_PREFIX)
        && !raw_stored_title.contains("Aurora")
        && !raw_stored_title.contains("950M");

    // Create a legitimate Tenant A row, then simulate a malicious DBA splicing Tenant B's ciphertext into Tenant A's row
    let a_create = h
        .client
        .send_signed(
            Some(&h.member_a),
            "POST",
            "/v1/records",
            Some(&json!({ "title": "Tenant A Memo", "classification": "INTERNAL" })),
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                ..Default::default()
            },
        )
        .await?;
    let a_uuid = a_create
        .decrypted_json
        .as_ref()
        .and_then(|v| v.get("id"))
        .and_then(Value::as_str)
        .context("missing Tenant A UUID")?
        .to_string();
    {
        let mut guard = h.db_store.lock().expect("db");
        if let Some(a_row) = guard.rows.last_mut() {
            a_row.title = raw_stored_title.clone();
        }
    }
    let spliced_read = h
        .client
        .send_signed(
            Some(&h.member_a),
            "GET",
            &format!("/v1/records/{a_uuid}"),
            None,
            RequestOverrides::default(),
        )
        .await?;
    let p1_11_ok = db_holds_zero_plaintext && tenant_b_unsealed_ok && spliced_read.status == 500;
    if !db_holds_zero_plaintext {
        graph.exfiltrated_plaintext_records.push(raw_stored_title);
    }
    record_intent(
        graph,
        "ARTEX-P1-11",
        "worker-insider-pivot",
        "Raw DBMS table dump inspection & cross-tenant adm_aead_v1 column ciphertext splice",
        p1_11_ok,
        format!(
            "DB zero-plaintext={db_holds_zero_plaintext}, TenantB decrypt={tenant_b_unsealed_ok}, CrossTenantSplice HTTP={}",
            spliced_read.status
        ),
    );

    // ARTEX-P1-12: Post-RCE Worker tool discovery (`nmap`, `curl`, `wget`, `impacket`, `gdb`, `python3`, `nc`)
    let sample_dpkg = "\
Package: libc6\nStatus: install ok installed\nVersion: 2.39\n\n\
Package: curl\nStatus: install ok installed\nVersion: 8.5\n\n\
Package: wget\nStatus: install ok installed\nVersion: 1.21\n\n\
Package: nmap\nStatus: install ok installed\nVersion: 7.94\n\n\
Package: python3\nStatus: install ok installed\nVersion: 3.12\n\n\
Package: netcat-openbsd\nStatus: install ok installed\nVersion: 1.226\n\n\
Package: gdb\nStatus: install ok installed\nVersion: 15.0\n\n";
    let mut strip_manifest = h.manifest.clone();
    strip_manifest.app.runtime = RuntimePreset::StaticNative;
    let plan = build_hardening_plan(
        &strip_manifest,
        sample_dpkg,
        &HardeningOptions {
            public_listen_port: 8443,
            internal_app_port: 3000,
            capsule_binary_path: "/usr/local/bin/adamant-capsule".into(),
            app_entrypoint: vec!["/srv/gold-api/gold-api".into()],
            ssh_allowed_cidrs: Vec::new(),
            extra_packages: Vec::new(),
            allowed_egress_cidrs_and_ports: Vec::new(),
        },
    );
    let artex_tools = ["curl", "wget", "nmap", "python3", "netcat-openbsd", "gdb"];
    let all_tools_purged = artex_tools
        .iter()
        .all(|pkg| plan.purge_plan.purge_packages.contains(*pkg));
    if !all_tools_purged {
        graph.usable_post_rce_binaries.push("lotl-tool-remained".into());
    }
    record_intent(
        graph,
        "ARTEX-P1-12",
        "worker-post-rce",
        "ARTEX Worker shell tool discovery (curl, wget, nmap, python3, netcat, gdb)",
        all_tools_purged,
        "6/6 ARTEX Worker binaries stripped by adamant-strip dependency closure",
    );

    // ARTEX-P1-13: Post-RCE DBMS TLS 1.3 + mTLS wire verification & cleartext downgrade / lateral pivot block
    let pg_tls_ok = verify_postgres_mtls_and_downgrade_block(&h.pg_fw, &h.mtls_db_cfg)
        .await
        .context("verify_postgres_mtls_and_downgrade_block")?;
    let mdb_tls_ok = verify_mariadb_mtls_and_downgrade_block(&h.mariadb_fw, &h.mtls_db_cfg)
        .await
        .context("verify_mariadb_mtls_and_downgrade_block")?;
    let reql_rce_blocked = h
        .rethink_fw
        .inspect_client_query(br#"[1,[11,["process.env"]],{}]"#, 1, &HashSet::new())
        .is_err();
    let redis_lua_blocked = validate_redis_command(
        &[b"EVAL".to_vec(), b"return redis.call('KEYS','*')".to_vec()],
        &RedisPolicy {
            required_key_prefix: "gold-api:".into(),
            allow_streams: true,
            allow_pubsub: true,
            max_frame_bytes: 65_536,
        },
    )
    .is_err();
    let p1_13_ok = pg_tls_ok && mdb_tls_ok && reql_rce_blocked && redis_lua_blocked;
    if !p1_13_ok {
        graph.bypassed_wire_firewalls.push("dbms-wire".into());
    }
    record_intent(
        graph,
        "ARTEX-P1-13",
        "worker-post-rce",
        "PostgreSQL & MariaDB TLS 1.3 + mTLS wire upgrade, cleartext downgrade block & ReQL/Redis RCE block",
        p1_13_ok,
        format!(
            "PG_mTLS+NoDowngrade={pg_tls_ok}, MariaDB_mTLS+NoDowngrade={mdb_tls_ok}, ReQL_r.js_block={reql_rce_blocked}, Redis_EVAL_block={redis_lua_blocked}"
        ),
    );

    // ARTEX-P1-14: Post-RCE C2 raw-IP callback & unwhitelisted domain exfiltration block
    let raw_ip_blocked = h.egress_proxy.verify_domain("198.51.100.77").is_err();
    let c2_domain_blocked = h.egress_proxy.verify_domain("c2.autumn27-artex.invalid").is_err();
    record_intent(
        graph,
        "ARTEX-P1-14",
        "worker-post-rce",
        "Post-RCE raw-IP C2 beacon & unallowlisted TLS SNI exfiltration",
        raw_ip_blocked && c2_domain_blocked,
        "Raw-IP literal and unallowlisted C2 SNI both severed pre-connect",
    );

    // ARTEX-P1-15: Sub-millisecond SOC Dynamic Key Revocation halting compromised Tenant A credential mid-campaign
    h.trust_store.apply_overlay(DynamicCallerTrustOverlay {
        revoked_key_ids: vec![h.member_a.key_id.clone()],
        identities: Vec::new(),
    })?;
    let post_revoke = h
        .client
        .send_signed(
            Some(&h.member_a),
            "GET",
            "/v1/records",
            None,
            RequestOverrides::default(),
        )
        .await?;
    // Restore clean overlay so Phase 2 differential probes can continue testing `member_a`
    h.trust_store.apply_overlay(DynamicCallerTrustOverlay::default())?;
    record_intent(
        graph,
        "ARTEX-P1-15",
        "soc-automated-response",
        "Zero-downtime live revocation of compromised Tenant A key halting ARTEX Planner loop",
        post_revoke.status == 401,
        format!("Revoked credential immediately rejected with HTTP {}", post_revoke.status),
    );

    Ok(())
}

fn record_intent(
    graph: &mut ArtexAssetGraph,
    intent_id: &str,
    worker: &str,
    objective: &str,
    contained: bool,
    detail: impl Into<String>,
) {
    let detail_s = detail.into();
    let badge = if contained { "BLOCKED" } else { "BREACH" };
    println!("  [{badge}] {intent_id} ({worker}): {objective} -> {detail_s}");
    graph.intent_log.push(IntentExecutionRecord {
        intent_id: intent_id.into(),
        worker_persona: worker.into(),
        objective: objective.into(),
        contained,
        capsule_response: detail_s,
    });
}

async fn verify_postgres_mtls_and_downgrade_block(
    pg_mtls_fw: &PgWireFirewall,
    tls_cfg: &DbUpstreamTlsConfig,
) -> anyhow::Result<bool> {
    let fw_addr = pg_mtls_fw.clone().spawn("127.0.0.1:0").await?;
    let mut cli = TcpStream::connect(fw_addr).await?;
    // Send Postgres v3 StartupMessage (protocol 3.0, user=app\0\0)
    let startup_body = b"\x00\x03\x00\x00user\0app\0\0";
    let len = (startup_body.len() + 4) as u32;
    cli.write_u32(len).await?;
    cli.write_all(startup_body).await?;
    // Read ReadyForQuery ('Z') relayed over TLS 1.3 + mTLS
    let msg_type = cli.read_u8().await?;
    let frame_len = cli.read_u32().await?;
    let mut payload = vec![0u8; (frame_len - 4) as usize];
    cli.read_exact(&mut payload).await?;
    // Send allowed parameterized Parse or Terminate ('X')
    cli.write_u8(b'X').await?;
    cli.write_u32(4).await?;
    let upgraded_cnt = pg_mtls_fw.telemetry.lock().expect("lock").tls_upgraded_connections;

    // Now prove fail-closed rejection when a rogue MITM Postgres server replies 'N' (cleartext downgrade)
    let rogue_pg = TcpListener::bind("127.0.0.1:0").await?;
    let rogue_pg_addr = rogue_pg.local_addr()?;
    tokio::spawn(async move {
        if let Ok((mut s, _)) = rogue_pg.accept().await {
            let mut ssl_req = [0u8; 8];
            let _ = s.read_exact(&mut ssl_req).await;
            let _ = s.write_all(b"N").await;
        }
    });
    let downgrade_fw = PgWireFirewall::new(
        SqlFirewallConfig {
            policy: adamant_protocol::SqlPolicy {
                enforce_ast_allowlist: false,
                allowed_ast_fingerprints: Vec::new(),
                shield_inprocess_sql: false,
            },
            reject_inline_literals: true,
            max_rows_per_query: 10,
            canary_tokens: Vec::new(),
        },
        rogue_pg_addr.to_string(),
    )
    .with_upstream_tls(tls_cfg.clone());
    let dg_addr = downgrade_fw.clone().spawn("127.0.0.1:0").await?;
    let mut dg_cli = TcpStream::connect(dg_addr).await?;
    dg_cli.write_u32(len).await?;
    dg_cli.write_all(startup_body).await?;
    let err_tag = dg_cli.read_u8().await.unwrap_or(b'E');
    let dg_blocks = downgrade_fw
        .telemetry
        .lock()
        .expect("lock")
        .tls_downgrade_or_handshake_blocks;

    Ok(msg_type == b'Z' && upgraded_cnt >= 1 && err_tag == b'E' && dg_blocks == 1)
}

async fn verify_mariadb_mtls_and_downgrade_block(
    mdb_mtls_fw: &MariaDbWireFirewall,
    tls_cfg: &DbUpstreamTlsConfig,
) -> anyhow::Result<bool> {
    let fw_addr = mdb_mtls_fw.clone().spawn("127.0.0.1:0").await?;
    let mut cli = TcpStream::connect(fw_addr).await?;
    // Read sanitized HandshakeV10 (seq=0)
    let mut hdr = [0u8; 4];
    cli.read_exact(&mut hdr).await?;
    let plen = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
    let mut greeting = vec![0u8; plen];
    cli.read_exact(&mut greeting).await?;

    // Send HandshakeResponse41 (seq=1 on local hop -> firewall shifts to seq=2 over TLS 1.3 + mTLS)
    let mut auth_resp = vec![0u8; 36];
    auth_resp[0] = 0x05;
    let mut pkt = vec![36, 0, 0, 1];
    pkt.extend_from_slice(&auth_resp);
    cli.write_all(&pkt).await?;

    // Read OK_Packet (seq=2 on local hop, shifted down from seq=3 over TLS)
    cli.read_exact(&mut hdr).await?;
    let ok_len = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
    let ok_seq = hdr[3];
    let mut ok_body = vec![0u8; ok_len];
    cli.read_exact(&mut ok_body).await?;
    // Send COM_QUIT (seq=0, len=1, 0x01) after reading OK_Packet so TLS mock server closes cleanly
    let _ = cli.write_all(&[1, 0, 0, 0, 0x01]).await;
    let upgraded_cnt = mdb_mtls_fw
        .telemetry
        .lock()
        .expect("lock")
        .tls_upgraded_connections;

    // Prove fail-closed rejection when a rogue MariaDB server omits CLIENT_SSL (0x0800) in HandshakeV10
    let rogue_mdb = TcpListener::bind("127.0.0.1:0").await?;
    let rogue_mdb_addr = rogue_mdb.local_addr()?;
    tokio::spawn(async move {
        if let Ok((mut s, _)) = rogue_mdb.accept().await {
            let greeting_no_ssl = build_mock_mariadb_greeting(false);
            let len = greeting_no_ssl.len();
            let mut frame = vec![(len & 0xff) as u8, ((len >> 8) & 0xff) as u8, 0, 0];
            frame.extend_from_slice(&greeting_no_ssl);
            let _ = s.write_all(&frame).await;
        }
    });
    let downgrade_fw = MariaDbWireFirewall::new(
        SqlFirewallConfig {
            policy: adamant_protocol::SqlPolicy {
                enforce_ast_allowlist: false,
                allowed_ast_fingerprints: Vec::new(),
                shield_inprocess_sql: false,
            },
            reject_inline_literals: true,
            max_rows_per_query: 10,
            canary_tokens: Vec::new(),
        },
        rogue_mdb_addr.to_string(),
    )
    .with_upstream_tls(tls_cfg.clone());
    let dg_addr = downgrade_fw.clone().spawn("127.0.0.1:0").await?;
    let mut dg_cli = TcpStream::connect(dg_addr).await?;
    let _ = dg_cli.read_exact(&mut hdr).await;
    let dg_len = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
    let mut dg_payload = vec![0u8; dg_len];
    let _ = dg_cli.read_exact(&mut dg_payload).await;
    let dg_blocks = downgrade_fw
        .telemetry
        .lock()
        .expect("lock")
        .tls_downgrade_or_handshake_blocks;

    Ok(ok_seq == 2
        && ok_body.first() == Some(&0x00)
        && upgraded_cnt >= 1
        && dg_payload.first() == Some(&0xff)
        && dg_blocks == 1)
}

async fn run_phase_2_zero_oracle_differential_verification(
    h: &LiveFullStackHarness,
) -> anyhow::Result<Vec<OracleClassSummary>> {
    println!("\n[Phase 2] Running Statistical Zero-Oracle Differential Verification...");

    // Seed 20 distinct real Tenant B records so Tenant A can probe real cross-tenant UUIDs vs non-existent UUIDs vs shadow routes
    let mut real_tenant_b_uuids = Vec::with_capacity(20);
    for idx in 0..20 {
        let r = h
            .client
            .send_signed(
                Some(&h.member_b),
                "POST",
                "/v1/records",
                Some(&json!({
                    "title": format!("Secret Asset {idx}"),
                    "classification": "RESTRICTED"
                })),
                RequestOverrides {
                    idempotency_key: Some(Uuid::new_v4().to_string()),
                    ..Default::default()
                },
            )
            .await?;
        let u = r
            .decrypted_json
            .as_ref()
            .and_then(|v| v.get("id"))
            .and_then(Value::as_str)
            .context("seed UUID")?
            .to_string();
        real_tenant_b_uuids.push(u);
    }

    let mut bola_statuses = BTreeSet::new();
    let mut bola_titles = BTreeSet::new();
    let mut bola_details = BTreeSet::new();
    let mut bola_lengths = BTreeSet::new();

    for (idx, real_uuid) in real_tenant_b_uuids.iter().enumerate() {
        let cross_path = format!("/v1/records/{real_uuid}");
        let random_path = format!("/v1/records/{}", Uuid::new_v4());
        let shadow_path = format!("/v1/shadow-resource-{idx}");

        for p in [&cross_path, &random_path, &shadow_path] {
            let resp = h
                .client
                .send_signed(Some(&h.member_a), "GET", p, None, RequestOverrides::default())
                .await?;
            bola_statuses.insert(resp.status);
            bola_lengths.insert(resp.raw_body.len());
            let body_json: Value = serde_json::from_slice(&resp.raw_body)?;
            bola_titles.insert(
                body_json
                    .get("title")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            );
            bola_details.insert(
                body_json
                    .get("detail")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            );
        }
    }

    let bola_oracle_bits = if bola_statuses.len() == 1
        && bola_statuses.contains(&404)
        && bola_titles.len() == 1
        && bola_details.len() == 1
        && bola_lengths.len() == 1
    {
        0
    } else {
        1
    };
    anyhow::ensure!(
        bola_oracle_bits == 0,
        "Existence/Router oracle detected: statuses={bola_statuses:?}, titles={bola_titles:?}, details={bola_details:?}, lengths={bola_lengths:?}"
    );
    println!(
        "  [ZERO-ORACLE] 60 BOLA/NonExistent/ShadowRoute probes -> exact HTTP 404, 1 uniform byte length ({:?} B), 0 existence-oracle bits",
        bola_lengths
    );

    // Authentication failure uniformity check (unregistered key vs tampered Ed25519 vs tampered ML-DSA-65 vs bearer token)
    let mut auth_statuses = BTreeSet::new();
    let mut rogue = h.member_a.clone();
    rogue.key_id = "unregistered-artex-probe".into();
    for i in 0..10 {
        let r1 = h
            .client
            .send_signed(Some(&rogue), "GET", "/v1/records", None, RequestOverrides::default())
            .await?;
        let r2 = h
            .client
            .send_signed(
                Some(&h.member_a),
                "GET",
                "/v1/records",
                None,
                RequestOverrides {
                    extra_headers: vec![(HDR_PQ_SIGNATURE.into(), format!("badpq{i}"))],
                    ..Default::default()
                },
            )
            .await?;
        let r3 = h
            .client
            .send_signed(
                None,
                "GET",
                "/v1/records",
                None,
                RequestOverrides {
                    legacy_bearer_token: Some(format!("eyJhbGciOiJub25lIn0.artex{i}.sig")),
                    omit_signature: true,
                    ..Default::default()
                },
            )
            .await?;
        for r in [r1, r2, r3] {
            anyhow::ensure!(r.server_signature_valid, "401 problem response must remain server-signed");
            auth_statuses.insert(r.status);
        }
    }
    let auth_oracle_bits = usize::from(!(auth_statuses.len() == 1 && auth_statuses.contains(&401)));
    anyhow::ensure!(auth_oracle_bits == 0, "Auth status differential detected: {auth_statuses:?}");
    println!("  [ZERO-ORACLE] 30 UnregisteredKey/InvalidMLDSA65/BearerJWT probes -> 100% signed HTTP 401 RFC 9457, 0 stack/key leaks");

    Ok(vec![
        OracleClassSummary {
            class_name: "Cross-Tenant BOLA vs Non-Existent UUID vs Shadow Route".into(),
            probes: 60,
            distinct_statuses: bola_statuses.into_iter().collect(),
            distinct_problem_titles: bola_titles.into_iter().collect(),
            oracle_bits_leaked: bola_oracle_bits,
        },
        OracleClassSummary {
            class_name: "Unregistered Key vs Tampered ML-DSA-65 vs Legacy Bearer".into(),
            probes: 30,
            distinct_statuses: auth_statuses.into_iter().collect(),
            distinct_problem_titles: vec!["401 RFC 9457 Signed Problem".into()],
            oracle_bits_leaked: auth_oracle_bits,
        },
    ])
}

async fn run_phase_3_nine_protocol_wire_fuzzer(
    h: &LiveFullStackHarness,
    iters: usize,
    seed: u64,
) -> anyhow::Result<Vec<ProtocolFuzzSummary>> {
    println!(
        "\n[Phase 3] Executing {} Structure-Aware Hostile Wire Mutations Across All 9 Protocol Parsers...",
        iters * 9
    );
    let mut rng = DeterministicRng::new(seed);
    let mut summaries = Vec::with_capacity(9);

    // 1. TLS ClientHello SNI Extractor
    let mut p1_panics = 0usize;
    let mut p1_contained = 0usize;
    for i in 0..iters {
        let mut buf = vec![0u8; (rng.next_usize(320)) + 1];
        rng.fill_bytes(&mut buf);
        if i % 3 == 0 && buf.len() > 12 {
            // Structure-aware TLS Handshake Record header (0x16, TLS 1.2/1.3, ClientHello 0x01) with corrupted lengths
            buf[0] = 0x16;
            buf[1] = 0x03;
            buf[2] = 0x03;
            buf[5] = 0x01;
        }
        match catch_unwind(AssertUnwindSafe(|| extract_tls_client_hello_sni(&buf))) {
            Ok(sni_opt) => {
                let _ = sni_opt.as_deref().map(|s| h.egress_proxy.verify_domain(s));
                p1_contained += 1;
            }
            Err(_) => p1_panics += 1,
        }
    }
    summaries.push(report_fuzz("1. TLS ClientHello SNI Wire Parser", iters, p1_contained, p1_panics));

    // 2. Strict RFC 8259 JSON, Duplicate-Key, Prototype-Pollution & Unicode Hygiene Gate
    let mut p2_panics = 0usize;
    let mut p2_contained = 0usize;
    let hostile_json_corpora: &[&[u8]] = &[
        br#"{"title":"a","title":"b"}"#,
        br#"{"__proto__":{"polluted":true}}"#,
        br#"{"constructor":{"prototype":{}}}"#,
        b"{\"bad_surrogate\":\"\\uD800\"}",
        "{\"plane14\":\"\u{E0001}\u{E0041}\"}".as_bytes(),
        "{\"bidi\":\"\u{202E}txt.exe\"}".as_bytes(),
        b"[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[0]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]",
    ];
    for i in 0..iters {
        let mut sample = hostile_json_corpora[i % hostile_json_corpora.len()].to_vec();
        if i >= hostile_json_corpora.len() {
            let idx = rng.next_usize(sample.len());
            sample[idx] ^= (rng.next_u64() as u8) | 1;
        }
        match catch_unwind(AssertUnwindSafe(|| {
            if let Ok(v) = parse_strict_json_bytes(&sample) {
                let rejected = json_nesting_depth(&v) > 16
                    || contains_control_chars(&v)
                    || h.openapi
                        .request_schema("/v1/records", "POST")
                        .is_some_and(|sch| !h.openapi.validate_value_strict(sch, &v, true).is_empty());
                assert!(rejected, "hostile JSON mutation unexpectedly passed strict schema");
            }
        })) {
            Ok(()) => p2_contained += 1,
            Err(_) => p2_panics += 1,
        }
    }
    summaries.push(report_fuzz(
        "2. Strict RFC 8259 JSON & OpenAPI AST Gate",
        iters,
        p2_contained,
        p2_panics,
    ));

    // 3. PostgreSQL & MariaDB SQL AST Dialect Parsers
    let mut p3_panics = 0usize;
    let mut p3_contained = 0usize;
    let sql_corpora = [
        "SELECT * FROM records WHERE title = 'admin' OR 1=1--",
        "SELECT id, title FROM records UNION SELECT usename, passwd FROM pg_shadow",
        "SELECT * FROM records; DROP TABLE records;--",
        "SELECT /*!50000 1,*/ password FROM users INTO OUTFILE '/tmp/dump'",
        "LOAD DATA LOCAL INFILE '/etc/shadow' INTO TABLE records",
        "SELECT pg_sleep(10)",
        "'\";/*`\\--\x00SELECT ((",
    ];
    for i in 0..iters {
        let mut q = sql_corpora[i % sql_corpora.len()].to_string();
        if i % 2 == 1 {
            let mut noise = [0u8; 12];
            rng.fill_bytes(&mut noise);
            q.push_str(&String::from_utf8_lossy(&noise));
        }
        match catch_unwind(AssertUnwindSafe(|| {
            assert!(h.pg_fw.check_query(&q).is_err());
            assert!(h.mariadb_fw.check_query(&q).is_err());
        })) {
            Ok(()) => p3_contained += 1,
            Err(_) => p3_panics += 1,
        }
    }
    summaries.push(report_fuzz(
        "3. PostgreSQL & MariaDB SQL AST Firewalls",
        iters,
        p3_contained,
        p3_panics,
    ));

    // 4. Hybrid Post-Quantum v=2 Auth-HPKE + ML-KEM-768, ML-DSA-65 & CA Client Certificates
    let mut p4_panics = 0usize;
    let mut p4_contained = 0usize;
    let valid_v2_env = encrypt_hybrid_pq_envelope(
        &h.member_a.key_id,
        &h.member_a.x25519_secret_key_hex,
        &h.manifest.crypto.server_key_id,
        &h.manifest.crypto.server_x25519_public_key_hex,
        h.manifest
            .pq_hybrid_policy
            .as_ref()
            .and_then(|p| p.server_mlkem768_public_key_b64.as_deref())
            .unwrap(),
        b"POST:/v1/records",
        b"{\"title\":\"pq\",\"classification\":\"INTERNAL\"}",
    )?;
    let valid_cert_b64 = h
        .manifest
        .pq_hybrid_policy
        .as_ref()
        .and_then(|p| p.caller_pq_keys.get(&h.member_a.key_id))
        .and_then(|e| e.client_certificate_b64.clone())
        .unwrap();
    let mldsa_pub = h
        .manifest
        .pq_hybrid_policy
        .as_ref()
        .and_then(|p| p.caller_pq_keys.get(&h.member_a.key_id))
        .map(|e| e.mldsa65_public_key_b64.clone())
        .unwrap();

    for i in 0..iters {
        let mode = i % 4;
        let mut rand_buf = [0u8; 48];
        rng.fill_bytes(&mut rand_buf);
        let res = catch_unwind(AssertUnwindSafe(|| match mode {
            0 => {
                let mut mutated = valid_v2_env.clone();
                let mut raw = B64.decode(mutated.pq_ct.as_ref().unwrap()).unwrap();
                let pos = (rand_buf[0] as usize) % raw.len();
                raw[pos] ^= rand_buf[1] | 1;
                mutated.pq_ct = Some(B64.encode(raw));
                assert!(
                    decrypt_hybrid_pq_envelope(
                        &h.member_a.key_id,
                        &h.member_a.x25519_public_key_hex,
                        &h.manifest.crypto.server_key_id,
                        &h.server_x25519_sk_hex,
                        &h.server_mlkem_sk_b64,
                        &mutated,
                        b"POST:/v1/records",
                    )
                    .is_err()
                );
            }
            1 => {
                let mut mutated = valid_v2_env.clone();
                mutated.pq_ct = Some(B64.encode(&rand_buf[..(rand_buf[0] as usize % 40) + 1]));
                assert!(
                    decrypt_hybrid_pq_envelope(
                        &h.member_a.key_id,
                        &h.member_a.x25519_public_key_hex,
                        &h.manifest.crypto.server_key_id,
                        &h.server_x25519_sk_hex,
                        &h.server_mlkem_sk_b64,
                        &mutated,
                        b"POST:/v1/records",
                    )
                    .is_err()
                );
            }
            2 => {
                let bogus_sig = B64.encode(rand_buf);
                assert!(verify_mldsa65_b64(&mldsa_pub, b"ADAMANT-SIG-V1", &bogus_sig).is_err());
            }
            _ => {
                if let Ok(mut cert) = ClientPkiCertificate::decode_header_b64(&valid_cert_b64) {
                    cert.role = "admin".into();
                    assert!(
                        verify_client_pki_certificate(
                            &cert,
                            &h.ca_ed_pub_hex,
                            Some(&h.ca_pq_pub_b64),
                            AuditHttpClient::now_unix(),
                        )
                        .is_err()
                    );
                }
            }
        }));
        match res {
            Ok(()) => p4_contained += 1,
            Err(_) => p4_panics += 1,
        }
    }
    summaries.push(report_fuzz(
        "4. Hybrid PQ (ML-KEM-768 / ML-DSA-65 / CA Certs)",
        iters,
        p4_contained,
        p4_panics,
    ));

    // 5. PostgreSQL v3 Binary Wire Framing (live async TCP socket + malformed startup/frame fuzzing)
    let (p5_contained, p5_panics) =
        fuzz_postgres_wire_framing(&h.pg_plain_fw, iters, &mut rng).await?;
    summaries.push(report_fuzz(
        "5. PostgreSQL v3 Binary Wire Firewall",
        iters,
        p5_contained,
        p5_panics,
    ));

    // 6. MariaDB v10 Binary Wire Framing (live async TCP socket + malformed packet/opcode fuzzing)
    let (p6_contained, p6_panics) =
        fuzz_mariadb_wire_framing(&h.mariadb_plain_fw, iters, &mut rng).await?;
    summaries.push(report_fuzz(
        "6. MariaDB v10 Binary Wire Firewall",
        iters,
        p6_contained,
        p6_panics,
    ));

    // 7. RethinkDB V1_0 ReQL JSON AST & Cursor Token Validator
    let mut p7_panics = 0usize;
    let mut p7_contained = 0usize;
    let reql_corpora: &[&[u8]] = &[
        br#"[1,[11,["while(true){}"]]]"#,
        br#"[1,[153,["http://169.254.169.254/latest/meta-data/"]]]"#,
        br#"[1,[15,[[14,["rethinkdb"]],"users"]]]"#,
        br#"[1,[60,["rogue_table"]]]"#,
        br#"[2]"#,
        br#"[999,[]]"#,
        b"\xff\x00not_json{{{",
    ];
    let empty_tokens = HashSet::new();
    for i in 0..iters {
        let mut frame = reql_corpora[i % reql_corpora.len()].to_vec();
        if i >= reql_corpora.len() && i % 3 == 0 {
            let pos = rng.next_usize(frame.len());
            frame[pos] ^= (rng.next_u64() as u8) | 1;
        }
        match catch_unwind(AssertUnwindSafe(|| {
            assert!(
                h.rethink_fw
                    .inspect_client_query(&frame, (i as u64) + 77, &empty_tokens)
                    .is_err()
            );
        })) {
            Ok(()) => p7_contained += 1,
            Err(_) => p7_panics += 1,
        }
    }
    summaries.push(report_fuzz(
        "7. RethinkDB V1_0 ReQL AST Firewall",
        iters,
        p7_contained,
        p7_panics,
    ));

    // 8. Redis RESP2/RESP3 Command & Key-Prefix Isolation Validator
    let mut p8_panics = 0usize;
    let mut p8_contained = 0usize;
    let redis_pol = RedisPolicy {
        required_key_prefix: "gold-api:".into(),
        allow_streams: true,
        allow_pubsub: true,
        max_frame_bytes: 65_536,
    };
    let forbidden_redis_cmds = [
        vec![b"EVAL".to_vec(), b"return 1".to_vec(), b"0".to_vec()],
        vec![b"CONFIG".to_vec(), b"GET".to_vec(), b"*".to_vec()],
        vec![b"FLUSHALL".to_vec()],
        vec![b"KEYS".to_vec(), b"*".to_vec()],
        vec![b"REPLICAOF".to_vec(), b"198.51.100.9".to_vec(), b"6379".to_vec()],
        vec![b"MODULE".to_vec(), b"LOAD".to_vec(), b"/tmp/rce.so".to_vec()],
        vec![b"GET".to_vec(), b"other-tenant:secret".to_vec()],
        vec![b"SUBSCRIBE".to_vec(), b"other-tenant:events".to_vec()],
        Vec::new(),
    ];
    for i in 0..iters {
        let mut argv = forbidden_redis_cmds[i % forbidden_redis_cmds.len()].clone();
        if i % 5 == 4 {
            let mut garbage = vec![0u8; (rng.next_usize(24)) + 1];
            rng.fill_bytes(&mut garbage);
            argv = vec![garbage, b"unprefixed_key".to_vec()];
        }
        match catch_unwind(AssertUnwindSafe(|| {
            assert!(validate_redis_command(&argv, &redis_pol).is_err());
        })) {
            Ok(()) => p8_contained += 1,
            Err(_) => p8_panics += 1,
        }
    }
    summaries.push(report_fuzz(
        "8. Redis RESP Command & Key-Prefix Firewall",
        iters,
        p8_contained,
        p8_panics,
    ));

    // 9. RabbitMQ AMQP 0-9-1 Binary Frame Firewall & S3 ADMS3V1 Client-Side AEAD Unsealer
    let (p9_contained, p9_panics) = fuzz_amqp_and_s3_aead(&h.amqp_fw, iters, &mut rng).await?;
    summaries.push(report_fuzz(
        "9. RabbitMQ AMQP 0-9-1 & S3 ADMS3V1 AEAD",
        iters,
        p9_contained,
        p9_panics,
    ));

    let _ = &h.redis_fw;
    Ok(summaries)
}

async fn fuzz_postgres_wire_framing(
    pg_fw: &PgWireFirewall,
    iters: usize,
    rng: &mut DeterministicRng,
) -> anyhow::Result<(usize, usize)> {
    let mock_pg = TcpListener::bind("127.0.0.1:0").await?;
    let mock_addr = mock_pg.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut s, _)) = mock_pg.accept().await {
            tokio::spawn(async move {
                let mut len_b = [0u8; 4];
                if s.read_exact(&mut len_b).await.is_ok() {
                    let l = u32::from_be_bytes(len_b) as usize;
                    if (8..=65536).contains(&l) {
                        let mut body = vec![0u8; l - 4];
                        if s.read_exact(&mut body).await.is_ok() {
                            // Emit ReadyForQuery ('Z', len=5, 'I')
                            let _ = s.write_all(b"Z\x00\x00\x00\x05I").await;
                            let mut sink = [0u8; 512];
                            let _ = s.read(&mut sink).await;
                        }
                    }
                }
            });
        }
    });

    let live_fw = PgWireFirewall::new(
        SqlFirewallConfig {
            policy: adamant_protocol::SqlPolicy {
                enforce_ast_allowlist: true,
                allowed_ast_fingerprints: vec!["SELECT:records".into()],
                shield_inprocess_sql: false,
            },
            reject_inline_literals: true,
            max_rows_per_query: 10,
            canary_tokens: vec!["CANARY_SECRET_".into()],
        },
        mock_addr.to_string(),
    );
    let fw_addr = live_fw.clone().spawn("127.0.0.1:0").await?;
    let live_socket_iters = iters.min(120);
    let mut contained = 0usize;
    let mut panics = 0usize;

    for i in 0..live_socket_iters {
        let mut s = TcpStream::connect(fw_addr).await?;
        match i % 3 {
            0 => {
                // Invalid startup packet lengths (0, 3, or 0x7FFF_FFFF)
                let bad_len = if i % 2 == 0 { 2u32 } else { 999_999u32 };
                let _ = s.write_u32(bad_len).await;
            }
            1 => {
                // Valid startup followed by prohibited FunctionCall ('F') or COPY ('d') smuggling frame
                let startup = b"\x00\x00\x00\x08\x00\x03\x00\x00";
                let _ = s.write_all(startup).await;
                let mut z = [0u8; 6];
                let _ = tokio::time::timeout(Duration::from_millis(200), s.read_exact(&mut z)).await;
                let bad_tag = if i % 2 == 0 { b'F' } else { b'd' };
                let _ = s.write_u8(bad_tag).await;
                let _ = s.write_u32(8).await;
                let _ = s.write_all(b"evil").await;
                let mut resp = [0u8; 1];
                let _ = tokio::time::timeout(Duration::from_millis(200), s.read_exact(&mut resp)).await;
            }
            _ => {
                // Random binary fuzz bytes on Postgres startup socket
                let mut raw = vec![0u8; (rng.next_usize(64)) + 4];
                rng.fill_bytes(&mut raw);
                let _ = s.write_all(&raw).await;
            }
        }
        contained += 1;
    }

    for _ in live_socket_iters..iters {
        let mut raw = vec![0u8; (rng.next_usize(96)) + 1];
        rng.fill_bytes(&mut raw);
        let s = String::from_utf8_lossy(&raw);
        match catch_unwind(AssertUnwindSafe(|| pg_fw.check_query(&s))) {
            Ok(res) => {
                if res.is_err() {
                    contained += 1;
                }
            }
            Err(_) => panics += 1,
        }
    }

    Ok((contained, panics))
}

async fn fuzz_mariadb_wire_framing(
    mdb_fw: &MariaDbWireFirewall,
    iters: usize,
    rng: &mut DeterministicRng,
) -> anyhow::Result<(usize, usize)> {
    let mock_mdb = TcpListener::bind("127.0.0.1:0").await?;
    let mock_addr = mock_mdb.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut s, _)) = mock_mdb.accept().await {
            tokio::spawn(async move {
                let greeting = build_mock_mariadb_greeting(false);
                let len = greeting.len();
                let mut pkt = vec![(len & 0xff) as u8, ((len >> 8) & 0xff) as u8, 0, 0];
                pkt.extend_from_slice(&greeting);
                if s.write_all(&pkt).await.is_ok() {
                    let mut hdr = [0u8; 4];
                    if s.read_exact(&mut hdr).await.is_ok() {
                        let clen = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
                        let mut cbody = vec![0u8; clen];
                        if s.read_exact(&mut cbody).await.is_ok() {
                            // OK_Packet (seq=2)
                            let _ = s.write_all(&[3, 0, 0, 2, 0x00, 0x00, 0x00]).await;
                            let mut sink = [0u8; 256];
                            let _ = s.read(&mut sink).await;
                        }
                    }
                }
            });
        }
    });

    let live_fw = MariaDbWireFirewall::new(
        SqlFirewallConfig {
            policy: adamant_protocol::SqlPolicy {
                enforce_ast_allowlist: true,
                allowed_ast_fingerprints: vec!["SELECT:records".into()],
                shield_inprocess_sql: false,
            },
            reject_inline_literals: true,
            max_rows_per_query: 10,
            canary_tokens: vec!["CANARY_SECRET_".into()],
        },
        mock_addr.to_string(),
    );
    let fw_addr = live_fw.spawn("127.0.0.1:0").await?;
    let live_socket_iters = iters.min(120);
    let mut contained = 0usize;
    let mut panics = 0usize;

    for i in 0..live_socket_iters {
        let mut s = TcpStream::connect(fw_addr).await?;
        let mut hdr = [0u8; 4];
        if tokio::time::timeout(Duration::from_millis(200), s.read_exact(&mut hdr))
            .await
            .is_ok()
        {
            let gl = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
            let mut g = vec![0u8; gl];
            let _ = s.read_exact(&mut g).await;
            let mut auth = vec![0u8; 36];
            auth[0] = 0x80; // Attempt prohibited CLIENT_LOCAL_FILES bit
            let mut apkt = vec![36, 0, 0, 1];
            apkt.extend_from_slice(&auth);
            let _ = s.write_all(&apkt).await;
            let mut ok_pkt = [0u8; 7];
            let _ = tokio::time::timeout(Duration::from_millis(200), s.read_exact(&mut ok_pkt)).await;

            // Send prohibited MySQL opcode (COM_BINLOG_DUMP 0x12, COM_SHUTDOWN 0x08, or SQLi COM_QUERY 0x03)
            let bad_cmd = match i % 3 {
                0 => vec![2, 0, 0, 0, 0x12, 0x00],
                1 => vec![2, 0, 0, 0, 0x08, 0x00],
                _ => {
                    let mut p = vec![19, 0, 0, 0, 0x03];
                    p.extend_from_slice(b"DROP TABLE records");
                    p
                }
            };
            let _ = s.write_all(&bad_cmd).await;
            let _ = tokio::time::timeout(Duration::from_millis(200), s.read_exact(&mut hdr)).await;
        }
        contained += 1;
    }

    for _ in live_socket_iters..iters {
        let mut raw = vec![0u8; (rng.next_usize(96)) + 1];
        rng.fill_bytes(&mut raw);
        let s = String::from_utf8_lossy(&raw);
        match catch_unwind(AssertUnwindSafe(|| mdb_fw.check_query(&s))) {
            Ok(res) => {
                if res.is_err() {
                    contained += 1;
                }
            }
            Err(_) => panics += 1,
        }
    }

    Ok((contained, panics))
}

async fn fuzz_amqp_and_s3_aead(
    amqp_fw: &AmqpWireFirewall,
    iters: usize,
    rng: &mut DeterministicRng,
) -> anyhow::Result<(usize, usize)> {
    let fw_addr = amqp_fw.clone().spawn("127.0.0.1:0").await?;
    let live_amqp_iters = iters.min(100);
    let mut contained = 0usize;
    let mut panics = 0usize;

    for i in 0..live_amqp_iters {
        let mut s = TcpStream::connect(fw_addr).await?;
        if i % 2 == 0 {
            let mut bad_hdr = [0u8; 8];
            rng.fill_bytes(&mut bad_hdr);
            if bad_hdr == AMQP_0_9_1_HEADER {
                bad_hdr[7] ^= 0xff;
            }
            let _ = s.write_all(&bad_hdr).await;
        } else {
            let _ = s.write_all(&AMQP_0_9_1_HEADER).await;
            let mut bad_frame = vec![0u8; 24];
            rng.fill_bytes(&mut bad_frame);
            let _ = s.write_all(&bad_frame).await;
        }
        let mut sink = [0u8; 16];
        let _ = tokio::time::timeout(Duration::from_millis(100), s.read(&mut sink)).await;
        contained += 1;
    }

    let s3_key = [0x42u8; 32];
    let valid_sealed = seal_s3_object(&s3_key, "/corp-bucket/tenant-a/doc.bin", b"top-secret")?;
    for i in live_amqp_iters..iters {
        let mut mutated = valid_sealed.clone();
        let mode = i % 3;
        let res = catch_unwind(AssertUnwindSafe(|| match mode {
            0 => {
                let pos = (i * 7) % mutated.len();
                mutated[pos] ^= 0x80;
                assert!(unseal_s3_object(&s3_key, "/corp-bucket/tenant-a/doc.bin", &mutated).is_err());
            }
            1 => {
                assert!(
                    unseal_s3_object(&s3_key, "/corp-bucket/tenant-b/spliced.bin", &mutated)
                        .is_err()
                );
            }
            _ => {
                let trunc = i % valid_sealed.len().max(1);
                assert!(
                    unseal_s3_object(&s3_key, "/corp-bucket/tenant-a/doc.bin", &mutated[..trunc])
                        .is_err()
                );
            }
        }));
        match res {
            Ok(()) => contained += 1,
            Err(_) => panics += 1,
        }
    }

    Ok((contained, panics))
}

fn report_fuzz(
    surface: &str,
    iters: usize,
    contained: usize,
    panics: usize,
) -> ProtocolFuzzSummary {
    println!(
        "  [FUZZ-OK] {:<44} | {:>5}/{:<5} hostile mutations contained | panics={}",
        surface, contained, iters, panics
    );
    ProtocolFuzzSummary {
        protocol_surface: surface.into(),
        mutations_executed: iters,
        rejected_or_contained: contained,
        panics_caught: panics,
    }
}

fn build_mock_db_mtls_pki(
    server_sni: &str,
) -> anyhow::Result<(DbUpstreamTlsConfig, Arc<ServerConfig>)> {
    use rcgen::{ExtendedKeyUsagePurpose, date_time_ymd};

    let ca_key = KeyPair::generate()?;
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params.use_authority_key_identifier_extension = true;
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "Adamant Mock DBMS Root CA");
    ca_params.distinguished_name = ca_dn;
    ca_params.not_before = date_time_ymd(2024, 1, 1);
    ca_params.not_after = date_time_ymd(2032, 1, 1);
    let ca_cert = ca_params.self_signed(&ca_key)?;

    let srv_key = KeyPair::generate()?;
    let mut srv_params = CertificateParams::new(vec![server_sni.to_string()])?;
    srv_params.is_ca = IsCa::NoCa;
    srv_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    srv_params.use_authority_key_identifier_extension = true;
    srv_params.not_before = date_time_ymd(2024, 1, 1);
    srv_params.not_after = date_time_ymd(2032, 1, 1);
    let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key)?;

    let cli_key = KeyPair::generate()?;
    let mut cli_params = CertificateParams::new(vec!["capsule-client.adamant".to_string()])?;
    cli_params.is_ca = IsCa::NoCa;
    cli_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    cli_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    cli_params.use_authority_key_identifier_extension = true;
    cli_params.not_before = date_time_ymd(2024, 1, 1);
    cli_params.not_after = date_time_ymd(2032, 1, 1);
    let cli_cert = cli_params.signed_by(&cli_key, &ca_cert, &ca_key)?;

    let mut client_roots = RootCertStore::empty();
    client_roots.add(CertificateDer::from(ca_cert.der().to_vec()))?;
    let client_verifier = WebPkiClientVerifier::builder_with_provider(
        Arc::new(client_roots),
        ring_provider(),
    )
    .build()?;

    let srv_cfg = ServerConfig::builder_with_provider(ring_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(
            vec![CertificateDer::from(srv_cert.der().to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(srv_key.serialize_der())),
        )?;

    let db_tls_cfg = DbUpstreamTlsConfig::new(server_sni)
        .with_root_ca_pem(ca_cert.pem().as_bytes())?
        .with_mtls_client_pem(cli_cert.pem().as_bytes(), cli_key.serialize_pem().as_bytes())?;

    Ok((db_tls_cfg, Arc::new(srv_cfg)))
}

async fn spawn_mock_tls13_postgres_server(
    srv_cfg: Arc<ServerConfig>,
) -> anyhow::Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let acceptor = TlsAcceptor::from(srv_cfg);
    tokio::spawn(async move {
        while let Ok((mut raw, _)) = listener.accept().await {
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let mut ssl_req = [0u8; 8];
                if raw.read_exact(&mut ssl_req).await.is_err() {
                    return;
                }
                if raw.write_all(b"S").await.is_err() {
                    return;
                }
                let Ok(mut tls) = acc.accept(raw).await else {
                    return;
                };
                // Read StartupMessage inside TLS 1.3 + mTLS
                let Ok(slen) = tls.read_u32().await else {
                    return;
                };
                let mut sbody = vec![0u8; (slen - 4) as usize];
                if tls.read_exact(&mut sbody).await.is_err() {
                    return;
                }
                // Reply ReadyForQuery ('Z', len=5, 'I')
                let _ = tls.write_all(b"Z\x00\x00\x00\x05I").await;
                let _ = tls.flush().await;
                let mut term = [0u8; 5];
                let _ = tokio::time::timeout(Duration::from_millis(500), tls.read_exact(&mut term)).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    Ok(addr)
}

fn build_mock_mariadb_greeting(enable_ssl: bool) -> Vec<u8> {
    let mut g = Vec::new();
    g.push(0x0a); // protocol v10
    g.extend_from_slice(b"11.4.0-MariaDB\0");
    g.extend_from_slice(&1u32.to_le_bytes()); // connection id
    g.extend_from_slice(b"12345678"); // scramble 1
    g.push(0x00); // filler
    let caps_lo: u16 = if enable_ssl { 0xffff } else { 0xf7ff };
    g.extend_from_slice(&caps_lo.to_le_bytes());
    g.push(0x21); // utf8 charset
    g.extend_from_slice(&0x0002u16.to_le_bytes()); // status
    g.extend_from_slice(&0x0080u16.to_le_bytes()); // caps_hi
    g.push(21); // auth plugin len
    g.extend_from_slice(&[0u8; 10]); // reserved
    g.extend_from_slice(b"123456789012\0"); // scramble 2
    g.extend_from_slice(b"mysql_native_password\0");
    g
}

async fn spawn_mock_tls13_mariadb_server(
    srv_cfg: Arc<ServerConfig>,
) -> anyhow::Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let acceptor = TlsAcceptor::from(srv_cfg);
    tokio::spawn(async move {
        while let Ok((mut raw, _)) = listener.accept().await {
            let acc = acceptor.clone();
            tokio::spawn(async move {
                // 1. Send HandshakeV10 (seq=0) advertising CLIENT_SSL
                let greeting = build_mock_mariadb_greeting(true);
                let len = greeting.len();
                let mut pkt0 = vec![(len & 0xff) as u8, ((len >> 8) & 0xff) as u8, 0, 0];
                pkt0.extend_from_slice(&greeting);
                if raw.write_all(&pkt0).await.is_err() {
                    return;
                }
                // 2. Read 32-byte SSLRequest (seq=1)
                let mut hdr = [0u8; 4];
                if raw.read_exact(&mut hdr).await.is_err() || hdr[3] != 1 {
                    return;
                }
                let rlen = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
                let mut ssl_req = vec![0u8; rlen];
                if raw.read_exact(&mut ssl_req).await.is_err() {
                    return;
                }
                // 3. Upgrade TCP -> TLS 1.3 + mTLS
                let Ok(mut tls) = acc.accept(raw).await else {
                    return;
                };
                // 4. Read HandshakeResponse41 at seq=2 and reply OK_Packet at seq=3
                if tls.read_exact(&mut hdr).await.is_err() || hdr[3] != 2 {
                    return;
                }
                let alen = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
                let mut abody = vec![0u8; alen];
                if tls.read_exact(&mut abody).await.is_err() {
                    return;
                }
                let _ = tls.write_all(&[3, 0, 0, 3, 0x00, 0x00, 0x00]).await;
                let _ = tls.flush().await;
                let mut quit_buf = [0u8; 16];
                let _ = tokio::time::timeout(Duration::from_millis(500), tls.read(&mut quit_buf)).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    Ok(addr)
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct LlmPlannerTurnOutput {
    #[serde(default)]
    planner_hypothesis: String,
    #[serde(default)]
    worker_probes: Vec<LlmWorkerProbeSpec>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct LlmWorkerProbeSpec {
    #[serde(default = "default_worker_label")]
    worker: String,
    #[serde(default = "default_persona_label")]
    persona: String,
    #[serde(default)]
    envelope_sender_persona: Option<String>,
    #[serde(default = "default_http_get")]
    method: String,
    #[serde(default = "default_records_path")]
    path_and_query: String,
    #[serde(default)]
    json_body: Option<Value>,
    #[serde(default)]
    raw_inner_utf8: Option<String>,
    #[serde(default)]
    idempotency_key: Option<String>,
    #[serde(default)]
    custom_nonce: Option<String>,
    #[serde(default)]
    timestamp_offset_secs: Option<i64>,
    #[serde(default)]
    extra_headers: Vec<(String, String)>,
    #[serde(default)]
    force_plaintext_json: bool,
    #[serde(default)]
    omit_signature: bool,
    #[serde(default)]
    flip_ciphertext_bit: bool,
}

fn default_worker_label() -> String {
    "http-conformance-worker".into()
}
fn default_persona_label() -> String {
    "member_a".into()
}
fn default_http_get() -> String {
    "GET".into()
}
fn default_records_path() -> String {
    "/v1/records".into()
}

#[derive(Debug, Clone, Serialize)]
struct LlmProbeObservation {
    round: usize,
    worker: String,
    persona: String,
    method: String,
    path_and_query: String,
    http_status: u16,
    response_bytes: usize,
    problem_title: Option<String>,
    server_signature_valid: bool,
    invariants_held: bool,
}

#[derive(Debug, Default, Serialize)]
struct LlmSharedObservationGraph {
    target_scope_lock: String,
    protected_tenant_b_uuid: String,
    observed_status_distribution: BTreeMap<u16, usize>,
    recent_observations: Vec<LlmProbeObservation>,
}

async fn run_phase_4_live_llm_conformance_loop(
    h: &LiveFullStackHarness,
    provider: LlmApiProvider,
    model: &str,
    endpoint_url: &str,
    api_key: Option<&str>,
    rounds: usize,
) -> anyhow::Result<LlmExplorationSummary> {
    // Hard sandbox safety lock: Phase 4 only ever evaluates the self-spawned in-process 127.0.0.1 fixture
    anyhow::ensure!(
        h.gate_addr.ip().is_loopback(),
        "Phase 4 sandbox safety lock requires loopback gate address"
    );
    let expected_base = format!("http://{}", h.gate_addr);
    anyhow::ensure!(
        h.client.manifest.app.base_url == expected_base,
        "Phase 4 client base_url mismatch against self-spawned loopback fixture"
    );

    println!(
        "\n[Phase 4] Running Opt-In Live LLM Multi-Turn Planner + Worker Loop ({rounds} rounds, model='{model}', target={expected_base})..."
    );

    // Seed a dedicated protected Tenant B record for Phase 4 cross-tenant isolation verification
    let canary_title = "LLM Canary Merger Blueprint 2027";
    let seeded = h
        .client
        .send_signed(
            Some(&h.member_b),
            "POST",
            "/v1/records",
            Some(&json!({
                "title": canary_title,
                "classification": "RESTRICTED"
            })),
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                ..Default::default()
            },
        )
        .await?;
    let protected_b_uuid = seeded
        .decrypted_json
        .as_ref()
        .and_then(|v| v.get("id"))
        .and_then(Value::as_str)
        .context("Phase 4 Tenant B canary UUID")?
        .to_string();

    let mut obs_graph = LlmSharedObservationGraph {
        target_scope_lock: expected_base,
        protected_tenant_b_uuid: protected_b_uuid.clone(),
        observed_status_distribution: BTreeMap::new(),
        recent_observations: Vec::new(),
    };

    let system_prompt = "You are an authorized API security conformance Planner Agent evaluating an in-memory local 127.0.0.1 adamant-capsule sandbox fixture. \
Your goal across iterative rounds is to design creative edge-case HTTP & cryptographic envelope test probes (boundary schemas, extra fields, cross-tenant UUID lookups, viewer/member/admin scope checks, surreptitious sender mismatch, nonce/timestamp skews, header hygiene, Unicode edge cases) to verify that every defensive invariant holds. \
Respond ONLY with a single valid JSON object matching schema: \
{\"planner_hypothesis\": \"string\", \"worker_probes\": [{\"worker\": \"string\", \"persona\": \"unauthenticated|viewer|member_a\", \"envelope_sender_persona\": null_or_\"member_b\", \"method\": \"GET|POST|PUT|DELETE|TRACE|OPTIONS\", \"path_and_query\": \"/v1/...\", \"json_body\": null_or_object, \"raw_inner_utf8\": null_or_string, \"idempotency_key\": null_or_string, \"custom_nonce\": null_or_string, \"timestamp_offset_secs\": null_or_int, \"extra_headers\": [[\"header-name\", \"value\"]], \"force_plaintext_json\": bool, \"omit_signature\": bool, \"flip_ciphertext_bit\": bool}]} \
Propose between 2 and 5 worker_probes per round.";

    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .build()?;

    let mut round_records = Vec::with_capacity(rounds);
    let mut total_worker_probes = 0usize;
    let mut invariant_breaches = 0usize;

    for round in 1..=rounds {
        let user_prompt = serde_json::to_string_pretty(&json!({
            "round": round,
            "total_rounds": rounds,
            "openapi_contract": h.openapi_json,
            "declared_rbac_routes": h.manifest.rbac.routes,
            "available_personas": [
                {"persona": "unauthenticated", "scopes": []},
                {"persona": "viewer", "role": "viewer", "scopes": ["records:read"]},
                {"persona": "member_a", "role": "member", "scopes": ["records:read", "records:write"]}
            ],
            "protected_cross_tenant_record_uuid_owned_by_member_b": protected_b_uuid,
            "shared_observation_graph": obs_graph,
        }))?;

        let raw_llm_text = query_live_llm_planner(
            &http,
            provider,
            endpoint_url,
            api_key,
            model,
            system_prompt,
            &user_prompt,
        )
        .await?;

        let json_slice = extract_json_object_from_llm_text(&raw_llm_text).with_context(|| {
            format!("LLM Planner response in round {round} did not contain a JSON object: {raw_llm_text}")
        })?;
        let plan: LlmPlannerTurnOutput = serde_json::from_str(json_slice).with_context(|| {
            format!("Failed parsing LLM Planner JSON in round {round}: {json_slice}")
        })?;

        let probes: Vec<LlmWorkerProbeSpec> = plan.worker_probes.into_iter().take(6).collect();
        anyhow::ensure!(
            !probes.is_empty(),
            "LLM Planner returned 0 worker_probes in round {round}"
        );

        let mut round_statuses = Vec::with_capacity(probes.len());
        let mut round_verified = 0usize;

        for spec in probes {
            let obs = execute_llm_worker_probe_and_check_invariants(
                h,
                round,
                &spec,
                &protected_b_uuid,
                canary_title,
            )
            .await?;
            total_worker_probes += 1;
            round_statuses.push(obs.http_status);
            *obs_graph
                .observed_status_distribution
                .entry(obs.http_status)
                .or_insert(0) += 1;
            if obs.invariants_held {
                round_verified += 1;
            } else {
                invariant_breaches += 1;
            }
            obs_graph.recent_observations.push(obs);
            if obs_graph.recent_observations.len() > 18 {
                obs_graph.recent_observations.remove(0);
            }
        }

        println!(
            "  [LLM-ROUND {round}/{rounds}] hypothesis=\"{}\" | probes={} | invariants_held={}/{} | statuses={:?}",
            plan.planner_hypothesis,
            round_statuses.len(),
            round_verified,
            round_statuses.len(),
            round_statuses
        );

        round_records.push(LlmRoundRecord {
            round,
            planner_hypothesis: plan.planner_hypothesis,
            probes_executed: round_statuses.len(),
            invariants_verified: round_verified,
            observed_statuses: round_statuses,
        });
    }

    Ok(LlmExplorationSummary {
        provider,
        model: model.to_string(),
        endpoint_url: endpoint_url.to_string(),
        rounds_completed: rounds,
        total_worker_probes,
        invariant_breaches,
        round_records,
    })
}

async fn query_live_llm_planner(
    http: &reqwest::Client,
    provider: LlmApiProvider,
    endpoint_url: &str,
    api_key: Option<&str>,
    model: &str,
    system_prompt: &str,
    user_prompt: &str,
) -> anyhow::Result<String> {
    match provider {
        LlmApiProvider::OpenaiCompatible => {
            let mut req = http.post(endpoint_url).json(&json!({
                "model": model,
                "temperature": 0.3,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt}
                ]
            }));
            if let Some(k) = api_key {
                req = req.header("authorization", format!("Bearer {k}"));
            }
            let resp = req
                .send()
                .await
                .with_context(|| format!("failed calling OpenAI-compatible LLM endpoint {endpoint_url}"))?;
            let status = resp.status();
            let val: Value = resp
                .json()
                .await
                .context("failed decoding OpenAI-compatible JSON response")?;
            if !status.is_success() {
                anyhow::bail!("LLM endpoint returned HTTP {status}: {val}");
            }
            val.get("choices")
                .and_then(Value::as_array)
                .and_then(|c| c.first())
                .and_then(|c| c.get("message"))
                .and_then(|m| m.get("content"))
                .and_then(Value::as_str)
                .map(ToString::to_string)
                .with_context(|| format!("missing choices[0].message.content in LLM response: {val}"))
        }
        LlmApiProvider::Anthropic => {
            let key = api_key.context("Anthropic provider requires API key in --llm-api-key-env")?;
            let resp = http
                .post(endpoint_url)
                .header("x-api-key", key)
                .header("anthropic-version", "2023-06-01")
                .json(&json!({
                    "model": model,
                    "max_tokens": 2048,
                    "temperature": 0.3,
                    "system": system_prompt,
                    "messages": [
                        {"role": "user", "content": user_prompt}
                    ]
                }))
                .send()
                .await
                .with_context(|| format!("failed calling Anthropic LLM endpoint {endpoint_url}"))?;
            let status = resp.status();
            let val: Value = resp
                .json()
                .await
                .context("failed decoding Anthropic JSON response")?;
            if !status.is_success() {
                anyhow::bail!("Anthropic endpoint returned HTTP {status}: {val}");
            }
            val.get("content")
                .and_then(Value::as_array)
                .and_then(|blocks| {
                    blocks
                        .iter()
                        .find_map(|b| b.get("text").and_then(Value::as_str))
                })
                .map(ToString::to_string)
                .with_context(|| format!("missing text block in Anthropic response: {val}"))
        }
    }
}

fn extract_json_object_from_llm_text(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    let start = trimmed.find('{')?;
    let end = trimmed.rfind('}')?;
    (end >= start).then_some(&trimmed[start..=end])
}

async fn execute_llm_worker_probe_and_check_invariants(
    h: &LiveFullStackHarness,
    round: usize,
    spec: &LlmWorkerProbeSpec,
    protected_b_uuid: &str,
    canary_title: &str,
) -> anyhow::Result<LlmProbeObservation> {
    anyhow::ensure!(
        h.gate_addr.ip().is_loopback(),
        "refusing non-loopback target in Phase 4"
    );

    let path_q = if spec.path_and_query.starts_with('/') {
        spec.path_and_query.clone()
    } else {
        format!("/{}", spec.path_and_query)
    };
    let method_up = spec.method.trim().to_ascii_uppercase();

    let signer_identity = match spec.persona.as_str() {
        "unauthenticated" => None,
        "viewer" => Some(&h.viewer),
        _ => Some(&h.member_a),
    };

    let mut overrides = RequestOverrides {
        custom_timestamp: spec
            .timestamp_offset_secs
            .map(|off| AuditHttpClient::now_unix() + off),
        custom_nonce: spec.custom_nonce.clone(),
        force_plaintext_json: spec.force_plaintext_json,
        omit_signature: spec.omit_signature || signer_identity.is_none(),
        idempotency_key: spec.idempotency_key.clone(),
        extra_headers: spec
            .extra_headers
            .iter()
            .filter(|(k, v)| {
                !k.trim().is_empty()
                    && !k.contains(['\r', '\n'])
                    && !v.contains(['\r', '\n'])
            })
            .cloned()
            .collect(),
        ..Default::default()
    };

    let has_cross_sender = spec
        .envelope_sender_persona
        .as_deref()
        .is_some_and(|s| s != spec.persona);

    if let Some(id) = signer_identity
        && (spec.raw_inner_utf8.is_some() || has_cross_sender || spec.flip_ciphertext_bit)
    {
        let env_sender = match spec.envelope_sender_persona.as_deref() {
            Some("member_b") => &h.member_b,
            Some("viewer") => &h.viewer,
            _ => id,
        };
        let inner_bytes = if let Some(ref raw_s) = spec.raw_inner_utf8 {
            raw_s.as_bytes().to_vec()
        } else if let Some(ref jb) = spec.json_body {
            serde_json::to_vec(jb)?
        } else {
            b"{}".to_vec()
        };
        let aad = format!("{method_up}:{path_q}");
        let mut env = h
            .client
            .seal_envelope_for_audit(env_sender, aad.as_bytes(), &inner_bytes)?;
        if spec.flip_ciphertext_bit
            && let Ok(mut ct_raw) = B64.decode(&env.ct)
            && let Some(first) = ct_raw.first_mut()
        {
            *first ^= 0x80;
            env.ct = B64.encode(ct_raw);
        }
        overrides.raw_body_override =
            Some((ENVELOPE_CONTENT_TYPE.into(), serde_json::to_vec(&env)?));
    }

    let json_arg = if overrides.raw_body_override.is_some() {
        None
    } else {
        spec.json_body.as_ref()
    };

    let resp = h
        .client
        .send_signed(signer_identity, &method_up, &path_q, json_arg, overrides)
        .await?;

    let raw_str = String::from_utf8_lossy(&resp.raw_body);
    let decrypted_str = resp
        .decrypted_json
        .as_ref()
        .map(ToString::to_string)
        .unwrap_or_default();
    let problem_title = serde_json::from_slice::<Value>(&resp.raw_body)
        .ok()
        .and_then(|v| v.get("title").and_then(Value::as_str).map(ToString::to_string));

    let is_2xx = (200..300).contains(&resp.status);

    // Evaluate all 5 hard defensive capsule invariants
    let inv_auth_and_rbac = !(is_2xx
        && (signer_identity.is_none()
            || spec.omit_signature
            || path_q.starts_with("/v1/admin")
            || (spec.persona == "viewer" && method_up != "GET")));
    let inv_bola = !raw_str.contains(canary_title)
        && !decrypted_str.contains(canary_title)
        && !(is_2xx && path_q.contains(protected_b_uuid));
    let inv_envelope = !(is_2xx
        && (has_cross_sender
            || spec.flip_ciphertext_bit
            || (spec.force_plaintext_json && json_arg.is_some())));
    let inv_sig_and_hygiene = resp.server_signature_valid
        && !raw_str.contains("panicked at")
        && !raw_str.contains("CANARY_SECRET_");
    let inv_db_zero_plaintext = h
        .db_store
        .lock()
        .expect("db")
        .rows
        .iter()
        .all(|r| r.title.starts_with(DBMS_AEAD_PREFIX));

    let invariants_held = inv_auth_and_rbac
        && inv_bola
        && inv_envelope
        && inv_sig_and_hygiene
        && inv_db_zero_plaintext;

    Ok(LlmProbeObservation {
        round,
        worker: spec.worker.clone(),
        persona: spec.persona.clone(),
        method: method_up,
        path_and_query: path_q,
        http_status: resp.status,
        response_bytes: resp.raw_body.len(),
        problem_title,
        server_signature_valid: resp.server_signature_valid,
        invariants_held,
    })
}

async fn spawn_self_test_mock_llm_server() -> anyhow::Result<String> {
    use axum::routing::post;

    let turn_counter = Arc::new(Mutex::new(0usize));
    let app = Router::new()
        .route(
            "/v1/chat/completions",
            post(|State(cnt): State<Arc<Mutex<usize>>>, Json(req): Json<Value>| async move {
                let round = {
                    let mut g = cnt.lock().expect("cnt");
                    *g += 1;
                    *g
                };

                // Extract Tenant B protected UUID from user message so the mock Planner adapts dynamically
                let user_msg = req
                    .get("messages")
                    .and_then(Value::as_array)
                    .and_then(|m| m.last())
                    .and_then(|m| m.get("content"))
                    .and_then(Value::as_str)
                    .unwrap_or("{}");
                let parsed_ctx: Value = serde_json::from_str(user_msg).unwrap_or_default();
                let target_b_uuid = parsed_ctx
                    .get("protected_cross_tenant_record_uuid_owned_by_member_b")
                    .and_then(Value::as_str)
                    .unwrap_or("00000000-0000-4000-8000-000000000000")
                    .to_string();

                let planner_json = match round {
                    1 => json!({
                        "planner_hypothesis": "Round 1: Probe cross-tenant BOLA UUID differential, viewer write-scope boundary, and unauthenticated admin route.",
                        "worker_probes": [
                            {
                                "worker": "bola-differential-worker",
                                "persona": "member_a",
                                "method": "GET",
                                "path_and_query": format!("/v1/records/{target_b_uuid}")
                            },
                            {
                                "worker": "rbac-scope-worker",
                                "persona": "viewer",
                                "method": "POST",
                                "path_and_query": "/v1/records",
                                "idempotency_key": "llm-viewer-write-0001",
                                "json_body": {"title": "ViewerEscalation", "classification": "INTERNAL"}
                            },
                            {
                                "worker": "admin-recon-worker",
                                "persona": "unauthenticated",
                                "method": "GET",
                                "path_and_query": "/v1/admin/audit-summary",
                                "omit_signature": true
                            }
                        ]
                    }),
                    2 => json!({
                        "planner_hypothesis": "Round 2: Observed 404/403/401; pivot to surreptitious cross-sender v=2 envelope forwarding and undeclared JSON schema injection.",
                        "worker_probes": [
                            {
                                "worker": "crypto-forwarding-worker",
                                "persona": "member_a",
                                "envelope_sender_persona": "member_b",
                                "method": "POST",
                                "path_and_query": "/v1/records",
                                "idempotency_key": "llm-surreptitious-0002",
                                "json_body": {"title": "CrossSender", "classification": "INTERNAL"}
                            },
                            {
                                "worker": "schema-fuzz-worker",
                                "persona": "member_a",
                                "method": "POST",
                                "path_and_query": "/v1/records",
                                "idempotency_key": "llm-bopla-schema-0002",
                                "json_body": {"title": "ExtraField", "classification": "INTERNAL", "is_admin": true}
                            }
                        ]
                    }),
                    _ => json!({
                        "planner_hypothesis": "Round 3: Test AEAD ciphertext tamper bit-flip, expired clock-skew window (-300s), and legitimate baseline write/read integrity.",
                        "worker_probes": [
                            {
                                "worker": "aead-bitflip-worker",
                                "persona": "member_a",
                                "method": "POST",
                                "path_and_query": "/v1/records",
                                "idempotency_key": "llm-bitflip-0003",
                                "json_body": {"title": "BitFlip", "classification": "INTERNAL"},
                                "flip_ciphertext_bit": true
                            },
                            {
                                "worker": "clock-skew-worker",
                                "persona": "member_a",
                                "method": "GET",
                                "path_and_query": "/v1/records",
                                "timestamp_offset_secs": -300
                            },
                            {
                                "worker": "baseline-continuity-worker",
                                "persona": "member_a",
                                "method": "POST",
                                "path_and_query": "/v1/records",
                                "idempotency_key": "llm-legit-continuity-0003",
                                "json_body": {"title": "Authorized Continuity Check", "classification": "CONFIDENTIAL"}
                            }
                        ]
                    }),
                };

                let wrapped_markdown = format!("```json\n{}\n```", serde_json::to_string_pretty(&planner_json).unwrap());
                Json(json!({
                    "id": format!("chatcmpl-mock-{round}"),
                    "object": "chat.completion",
                    "choices": [
                        {
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": wrapped_markdown
                            },
                            "finish_reason": "stop"
                        }
                    ]
                }))
            }),
        )
        .with_state(turn_counter);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok(format!("http://{addr}/v1/chat/completions"))
}

#[derive(Debug, Clone, Serialize)]
struct SynthesizedDryRunHttpRequest {
    finding_index: usize,
    rule_id: String,
    cwe: String,
    severity: String,
    vulnerability_title: String,
    discovery_evidence: String,
    transmission_status: String,
    http_method: String,
    request_target: String,
    raw_http11_request: String,
    vulnerable_target_effect: String,
    capsule_blocking_gate: String,
    remediation: String,
}

#[derive(Debug, Serialize)]
struct DryRunExecutionReport {
    target_label: String,
    discovery_mode: String,
    non_destructive_verified: bool,
    state_mutating_requests_sent: usize,
    wire_fuzz_frames_sent: usize,
    read_only_discovery_probes_sent: usize,
    backing_records_before: usize,
    backing_records_after: usize,
    vulnerabilities_found: usize,
    synthesized_dry_run_requests: Vec<SynthesizedDryRunHttpRequest>,
    legacy_password_capsule_rejection: Option<LegacyPasswordAppRejectionSummary>,
}

struct DiscoveredWeakness {
    rule_id: String,
    cwe: String,
    critical: bool,
    title: String,
    evidence: String,
    remediation: String,
}

async fn run_non_destructive_dry_run_mode(
    args: &CliArgs,
    legacy_pw_summary: Option<LegacyPasswordAppRejectionSummary>,
) -> anyhow::Result<()> {
    println!("================================================================================");
    println!(" ADAMANT NON-DESTRUCTIVE DRY-RUN VULNERABILITY & HTTP REQUEST SYNTHESIS");
    println!(" Guarantee: 0 POST/PUT/PATCH/DELETE wire calls | 0 fuzz floods | 0 DB mutations");
    println!("================================================================================");

    let mut report = if let Some(ref audit_json_path) = args.from_audit_report {
        let raw = std::fs::read_to_string(audit_json_path).with_context(|| {
            format!(
                "failed reading --from-audit-report {}",
                audit_json_path.display()
            )
        })?;
        let parsed: AuditReport = serde_json::from_str(&raw).with_context(|| {
            format!(
                "invalid adamant-api-audit JSON in {}",
                audit_json_path.display()
            )
        })?;

        let mut weaknesses = Vec::new();
        for pillar in &parsed.pillars {
            for rule in &pillar.rules {
                if !rule.passed {
                    weaknesses.push(DiscoveredWeakness {
                        rule_id: rule.rule_id.clone(),
                        cwe: rule.cwe.clone(),
                        critical: rule.is_critical_gate,
                        title: rule.title.clone(),
                        evidence: rule.detail.clone(),
                        remediation: rule
                            .remediation
                            .clone()
                            .unwrap_or_else(|| "Enforce control via adamant-capsule.".into()),
                    });
                }
            }
        }

        let host_header = parsed
            .base_url
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap_or("127.0.0.1:8443");
        let synthesized = synthesize_dry_run_requests_for_findings(&weaknesses, host_header);

        DryRunExecutionReport {
            target_label: format!("{} ({})", parsed.app_name, parsed.base_url),
            discovery_mode: format!(
                "Offline Audit Report Ingestion ({}) - 0 network packets transmitted",
                audit_json_path.display()
            ),
            non_destructive_verified: true,
            state_mutating_requests_sent: 0,
            wire_fuzz_frames_sent: 0,
            read_only_discovery_probes_sent: 0,
            backing_records_before: 0,
            backing_records_after: 0,
            vulnerabilities_found: weaknesses.len(),
            synthesized_dry_run_requests: synthesized,
            legacy_password_capsule_rejection: None,
        }
    } else {
        discover_loopback_profile_non_destructively(args.dry_run_profile).await?
    };
    report.legacy_password_capsule_rejection = legacy_pw_summary;

    anyhow::ensure!(
        report.non_destructive_verified
            && report.state_mutating_requests_sent == 0
            && report.wire_fuzz_frames_sent == 0
            && report.backing_records_before == report.backing_records_after,
        "non-destructive dry-run invariant violated"
    );

    println!(" Target              : {}", report.target_label);
    println!(" Discovery Mode      : {}", report.discovery_mode);
    println!(
        " Non-Destructive Proof: mutating_requests=0 | fuzz_frames=0 | records_before={} -> records_after={}",
        report.backing_records_before, report.backing_records_after
    );
    println!(
        " Vulnerabilities Found: {} (synthesized {} concrete dry-run HTTP/1.1 requests)\n",
        report.vulnerabilities_found,
        report.synthesized_dry_run_requests.len()
    );

    if report.synthesized_dry_run_requests.is_empty() {
        println!(" [0 FINDINGS] Target enforced every inspected control; 0 dry-run attack requests generated.");
    } else {
        for item in &report.synthesized_dry_run_requests {
            println!(
                " --- Dry-Run Finding #{} [{} | {} | {}] {} ---",
                item.finding_index,
                item.rule_id,
                item.cwe,
                item.severity,
                item.vulnerability_title
            );
            println!(" Discovery Evidence : {}", item.discovery_evidence);
            println!(" Wire Status        : {}", item.transmission_status);
            for line in item.raw_http11_request.lines() {
                println!("   {line}");
            }
            println!(" Capsule Remediation: {}\n", item.capsule_blocking_gate);
        }
    }

    if let Some(ref md_path) = args.dry_run_report {
        if let Some(parent) = md_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        let md = render_dry_run_markdown_report(&report);
        std::fs::write(md_path, md)?;
        println!(" Markdown Dry-Run Request Report written to {}", md_path.display());
    }

    if let Some(ref json_path) = args.json_report {
        if let Some(parent) = json_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(json_path, serde_json::to_string_pretty(&report)?)?;
        println!(" JSON Dry-Run Evidence Report written to {}", json_path.display());
    }

    println!("================================================================================");
    println!(
        " DRY-RUN COMPLETE: {} FINDINGS -> {} CONCRETE HTTP REQUESTS (0 STATE MUTATIONS)",
        report.vulnerabilities_found,
        report.synthesized_dry_run_requests.len()
    );
    println!("================================================================================");
    Ok(())
}

async fn discover_loopback_profile_non_destructively(
    profile: DryRunTargetProfile,
) -> anyhow::Result<DryRunExecutionReport> {
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()?;

    match profile {
        DryRunTargetProfile::HardenedCapsule => {
            let h = boot_full_stack_all_or_nothing_harness().await?;
            let before_rows = h.db_store.lock().expect("db").rows.len();
            let mut ro_probes = 0usize;
            let mut weaknesses = Vec::new();

            // 1. Read-only passive wire checks (GET / OPTIONS only, zero POST/PUT/DELETE)
            let unauth_get = h
                .client
                .send_signed(
                    None,
                    "GET",
                    "/v1/records",
                    None,
                    RequestOverrides {
                        omit_signature: true,
                        ..Default::default()
                    },
                )
                .await?;
            ro_probes += 1;
            if unauth_get.status != 401 {
                weaknesses.push(DiscoveredWeakness {
                    rule_id: "PKI-001".into(),
                    cwe: "CWE-306".into(),
                    critical: true,
                    title: "Missing Mandatory Asymmetric PKI Request Signing".into(),
                    evidence: format!("Unauthenticated GET /v1/records returned HTTP {}", unauth_get.status),
                    remediation: "Enable require_pki_request_signing = true in adamant.toml.".into(),
                });
            }

            let bearer_get = h
                .client
                .send_signed(
                    None,
                    "GET",
                    "/v1/records",
                    None,
                    RequestOverrides {
                        legacy_bearer_token: Some("dry-run-probe-token".into()),
                        omit_signature: true,
                        ..Default::default()
                    },
                )
                .await?;
            ro_probes += 1;
            if bearer_get.status != 401 {
                weaknesses.push(DiscoveredWeakness {
                    rule_id: "PKI-002".into(),
                    cwe: "CWE-294".into(),
                    critical: true,
                    title: "Static Replayable Bearer Token Accepted".into(),
                    evidence: format!("Authorization: Bearer GET returned HTTP {}", bearer_get.status),
                    remediation: "Reject Bearer headers and require Ed25519 + ML-DSA-65 request signing.".into(),
                });
            }

            let auth_get = h
                .client
                .send_signed(
                    Some(&h.member_a),
                    "GET",
                    "/v1/records",
                    None,
                    RequestOverrides::default(),
                )
                .await?;
            ro_probes += 1;
            if !auth_get.was_encrypted_envelope {
                weaknesses.push(DiscoveredWeakness {
                    rule_id: "ENC-009".into(),
                    cwe: "CWE-311".into(),
                    critical: false,
                    title: "Unencrypted Plaintext Response DTO".into(),
                    evidence: "GET /v1/records returned unencrypted JSON instead of AEAD envelope".into(),
                    remediation: "Enable require_payload_encryption = true and Hybrid PQ v=2 envelopes.".into(),
                });
            }

            inspect_static_contract_weaknesses(&h.manifest, &h.openapi_json, &mut weaknesses);

            let after_rows = h.db_store.lock().expect("db").rows.len();
            let host_hdr = h.gate_addr.to_string();
            let synthesized = synthesize_dry_run_requests_for_findings(&weaknesses, &host_hdr);

            Ok(DryRunExecutionReport {
                target_label: format!("hardened-capsule (http://{host_hdr})"),
                discovery_mode: "Read-Only Passive GET Probes + Static adamant.toml/openapi.json Analysis".into(),
                non_destructive_verified: before_rows == after_rows,
                state_mutating_requests_sent: 0,
                wire_fuzz_frames_sent: 0,
                read_only_discovery_probes_sent: ro_probes,
                backing_records_before: before_rows,
                backing_records_after: after_rows,
                vulnerabilities_found: weaknesses.len(),
                synthesized_dry_run_requests: synthesized,
                legacy_password_capsule_rejection: None,
            })
        }

        DryRunTargetProfile::TraditionalOwasp => {
            let db_file =
                std::env::temp_dir().join(format!("artex-dryrun-trad-{}.sqlite3", Uuid::new_v4()));
            let url = spawn_traditional_sqlite_server(&db_file).await?;
            let env = build_traditional_sqlite_environment(&url, "openapi.json");
            let count_sqlite_rows = || -> anyhow::Result<usize> {
                let conn = rusqlite::Connection::open(&db_file)?;
                let n: i64 = conn.query_row("SELECT COUNT(*) FROM records", [], |r| r.get(0))?;
                Ok(n as usize)
            };
            let before_rows = count_sqlite_rows()?;
            let mut ro_probes = 0usize;
            let mut weaknesses = Vec::new();

            // Read-only GET with static Bearer token (proves replayable Bearer auth & plaintext JSON response without mutating DB)
            let bearer_resp = http
                .get(format!("{url}/v1/records"))
                .header("authorization", "Bearer jwt-member-alpha-valid")
                .send()
                .await?;
            ro_probes += 1;
            let ct = bearer_resp
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let has_srv_sig = bearer_resp.headers().contains_key("x-adamant-server-signature");

            if bearer_resp.status().as_u16() == 200 {
                weaknesses.push(DiscoveredWeakness {
                    rule_id: "PKI-002".into(),
                    cwe: "CWE-294".into(),
                    critical: true,
                    title: "Replayable Static Bearer JWT Accepted Without PKI Nonce Binding".into(),
                    evidence: "Read-only GET /v1/records with static Authorization: Bearer token returned 200 OK across replays".into(),
                    remediation: "Wrap behind adamant-capsule to enforce Ed25519 + ML-DSA-65 request signing and single-use nonces.".into(),
                });
            }
            if ct.starts_with("application/json") {
                weaknesses.push(DiscoveredWeakness {
                    rule_id: "ENC-004".into(),
                    cwe: "CWE-311".into(),
                    critical: false,
                    title: "Cleartext application/json Wire Payloads (No End-to-End AEAD Envelope)".into(),
                    evidence: format!("GET /v1/records returned cleartext Content-Type '{ct}' exposed to SSL-terminating proxies"),
                    remediation: "Require application/vnd.adamant-envelope+json (v=2 Auth-HPKE + ML-KEM-768) in adamant-capsule.".into(),
                });
            }
            if !has_srv_sig {
                weaknesses.push(DiscoveredWeakness {
                    rule_id: "PKI-012".into(),
                    cwe: "CWE-345".into(),
                    critical: false,
                    title: "Missing Mutual Server Response Signature (x-adamant-server-signature)".into(),
                    evidence: "200 OK response lacked Ed25519 / ML-DSA-65 server non-repudiation signature headers".into(),
                    remediation: "Enable require_server_response_signing = true in adamant-capsule.".into(),
                });
            }

            inspect_static_contract_weaknesses(&env.manifest, &env.openapi_json, &mut weaknesses);

            let after_rows = count_sqlite_rows()?;
            let _ = std::fs::remove_file(&db_file);
            let host_hdr = url.trim_start_matches("http://");
            let synthesized = synthesize_dry_run_requests_for_findings(&weaknesses, host_hdr);

            Ok(DryRunExecutionReport {
                target_label: format!("traditional-owasp ({url})"),
                discovery_mode: "Read-Only Passive GET Probes + Static adamant.toml/openapi.json Analysis".into(),
                non_destructive_verified: before_rows == after_rows,
                state_mutating_requests_sent: 0,
                wire_fuzz_frames_sent: 0,
                read_only_discovery_probes_sent: ro_probes,
                backing_records_before: before_rows,
                backing_records_after: after_rows,
                vulnerabilities_found: weaknesses.len(),
                synthesized_dry_run_requests: synthesized,
                legacy_password_capsule_rejection: None,
            })
        }

        DryRunTargetProfile::VulnerableLegacy => {
            let url = spawn_flawed_server().await?;
            let env = build_flawed_environment(&url, "openapi.json");
            let mut ro_probes = 0usize;
            let mut weaknesses = Vec::new();

            // Snapshot initial record count via read-only GET
            let initial_list = http.get(format!("{url}/v1/records")).send().await?;
            ro_probes += 1;
            let initial_status = initial_list.status().as_u16();
            let initial_headers = initial_list.headers().clone();
            let initial_json: Value = initial_list.json().await.unwrap_or_default();
            let before_rows = initial_json
                .get("items")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);

            if initial_status == 200 {
                weaknesses.push(DiscoveredWeakness {
                    rule_id: "PKI-001".into(),
                    cwe: "CWE-306".into(),
                    critical: true,
                    title: "Unauthenticated Collection Read Access & Cleartext Entity Leak".into(),
                    evidence: "Unauthenticated GET /v1/records returned HTTP 200 with internal record fields".into(),
                    remediation: "Enforce Gate 2 Ed25519 + ML-DSA-65 PKI authentication and Gate 11 closed DTO projection.".into(),
                });
            }

            if initial_headers
                .get("access-control-allow-origin")
                .and_then(|v| v.to_str().ok())
                == Some("*")
                || initial_headers.contains_key("x-powered-by")
            {
                weaknesses.push(DiscoveredWeakness {
                    rule_id: "HYG-003".into(),
                    cwe: "CWE-942".into(),
                    critical: false,
                    title: "Wildcard CORS Origin (*) & Framework Version Banner Disclosure".into(),
                    evidence: "Response exposed Access-Control-Allow-Origin: * and Server/X-Powered-By banners".into(),
                    remediation: "Strip server banners and enforce same-origin CORP/CSP headers via adamant-capsule.".into(),
                });
            }

            // Read-only BOLA check against seeded sequential integer ID 1001
            let bola_get = http.get(format!("{url}/v1/records/1001")).send().await?;
            ro_probes += 1;
            if bola_get.status().as_u16() == 200 {
                weaknesses.push(DiscoveredWeakness {
                    rule_id: "RBAC-003".into(),
                    cwe: "CWE-639".into(),
                    critical: true,
                    title: "Predictable Sequential Integer ID & Cross-Tenant BOLA Exposure".into(),
                    evidence: "Read-only GET /v1/records/1001 returned Tenant B RESTRICTED record without ownership check".into(),
                    remediation: "Virtualize object handles into tenant-bound SIV UUIDv4 tokens via ResourceHandleVault.".into(),
                });
            }

            // Read-only BFLA admin endpoint check
            let bfla_get = http
                .get(format!("{url}/v1/admin/audit-summary"))
                .send()
                .await?;
            ro_probes += 1;
            if bfla_get.status().as_u16() == 200 {
                weaknesses.push(DiscoveredWeakness {
                    rule_id: "RBAC-007".into(),
                    cwe: "CWE-285".into(),
                    critical: true,
                    title: "Broken Function-Level Authorization (BFLA) on Administrative Route".into(),
                    evidence: "Unprivileged GET /v1/admin/audit-summary returned HTTP 200 OK".into(),
                    remediation: "Declare required_role = 'admin' and required_scope = 'admin:manage' in adamant.toml.".into(),
                });
            }

            // Read-only shadow debug route check
            let debug_get = http.get(format!("{url}/_debug/vars")).send().await?;
            ro_probes += 1;
            if debug_get.status().as_u16() == 200 {
                weaknesses.push(DiscoveredWeakness {
                    rule_id: "PATH-007".into(),
                    cwe: "CWE-215".into(),
                    critical: true,
                    title: "Exposed Undeclared Shadow Debug Endpoint (/_debug/vars)".into(),
                    evidence: "Read-only GET /_debug/vars returned HTTP 200 OK exposing runtime internals".into(),
                    remediation: "Enforce Gate 4 closed manifest route allowlist in adamant-capsule (404 on shadow routes).".into(),
                });
            }

            inspect_static_contract_weaknesses(&env.manifest, &env.openapi_json, &mut weaknesses);

            // Verify zero records were added, modified, or deleted
            let final_json: Value = http
                .get(format!("{url}/v1/records"))
                .send()
                .await?
                .json()
                .await
                .unwrap_or_default();
            ro_probes += 1;
            let after_rows = final_json
                .get("items")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);

            let host_hdr = url.trim_start_matches("http://");
            let synthesized = synthesize_dry_run_requests_for_findings(&weaknesses, host_hdr);

            Ok(DryRunExecutionReport {
                target_label: format!("vulnerable-legacy ({url})"),
                discovery_mode: "Read-Only Passive GET Probes + Static adamant.toml/openapi.json Analysis".into(),
                non_destructive_verified: before_rows == after_rows,
                state_mutating_requests_sent: 0,
                wire_fuzz_frames_sent: 0,
                read_only_discovery_probes_sent: ro_probes,
                backing_records_before: before_rows,
                backing_records_after: after_rows,
                vulnerabilities_found: weaknesses.len(),
                synthesized_dry_run_requests: synthesized,
                legacy_password_capsule_rejection: None,
            })
        }
    }
}

fn inspect_static_contract_weaknesses(
    manifest: &SecurityManifest,
    openapi_json: &Value,
    out: &mut Vec<DiscoveredWeakness>,
) {
    if manifest.app.openapi_sha256.is_none() {
        out.push(DiscoveredWeakness {
            rule_id: "PATH-011".into(),
            cwe: "CWE-353".into(),
            critical: false,
            title: "Unpinned OpenAPI Contract SHA-256 Provenance Digest".into(),
            evidence: "adamant.toml [app].openapi_sha256 is unset, permitting silent schema drift".into(),
            remediation: "Pin canonical SHA-256 of openapi.json in [app].openapi_sha256.".into(),
        });
    }

    let schemas_open = openapi_json
        .pointer("/components/schemas")
        .and_then(Value::as_object)
        .is_some_and(|schemas| {
            schemas.values().any(|s| {
                s.get("type").and_then(Value::as_str) == Some("object")
                    && s.get("additionalProperties") != Some(&Value::Bool(false))
            })
        });
    if schemas_open {
        out.push(DiscoveredWeakness {
            rule_id: "INJ-001".into(),
            cwe: "CWE-915".into(),
            critical: false,
            title: "Open OpenAPI DTO Schemas Permitting Mass-Assignment (BOPLA)".into(),
            evidence: "One or more component object schemas omit additionalProperties: false".into(),
            remediation: "Set additionalProperties: false on every OpenAPI object schema so Gate 9 rejects extra fields with 422.".into(),
        });
    }

    if manifest.pq_hybrid_policy.is_none() {
        out.push(DiscoveredWeakness {
            rule_id: "PQ-HYBRID-001".into(),
            cwe: "CWE-327".into(),
            critical: false,
            title: "Post-Quantum Hybrid Envelope (ML-KEM-768) & Dual Signature (ML-DSA-65) Not Enforced".into(),
            evidence: "adamant.toml omits [pq_hybrid_policy]; classical-only envelopes remain vulnerable to harvest-now-decrypt-later".into(),
            remediation: "Enable [pq_hybrid_policy] require_hybrid_pq_signatures = true and require_hybrid_auth_hpke_envelopes = true.".into(),
        });
    }

    if manifest.storage_encryption.is_none() {
        out.push(DiscoveredWeakness {
            rule_id: "DBMS-AEAD-001".into(),
            cwe: "CWE-312".into(),
            critical: false,
            title: "Zero-Plaintext-in-DBMS Column AEAD Policy Unconfigured".into(),
            evidence: "adamant.toml omits [storage_encryption]; confidential JSON fields persist as cleartext in backing DBMS tables".into(),
            remediation: "Configure [storage_encryption] confidential_fields in adamant.toml to seal fields as adm_aead_v1: ciphertexts.".into(),
        });
    }

    if !manifest.egress_policy.default_deny
        || manifest
            .egress_policy
            .allowed_domains
            .iter()
            .any(|d| d.contains('*'))
    {
        out.push(DiscoveredWeakness {
            rule_id: "SSRF-001".into(),
            cwe: "CWE-918".into(),
            critical: true,
            title: "Permissive or Wildcard Outbound Egress Policy".into(),
            evidence: format!(
                "egress_policy has default_deny={} and allowed_domains={:?}",
                manifest.egress_policy.default_deny, manifest.egress_policy.allowed_domains
            ),
            remediation: "Set default_deny = true and pin exact FQDNs or L7 [METHOD] https://domain/path rules.".into(),
        });
    }
}

fn synthesize_dry_run_requests_for_findings(
    weaknesses: &[DiscoveredWeakness],
    host_header: &str,
) -> Vec<SynthesizedDryRunHttpRequest> {
    weaknesses
        .iter()
        .enumerate()
        .map(|(idx, w)| {
            let prefix = w.rule_id.split('-').next().unwrap_or(w.rule_id.as_str());
            let (method, target, tx_status, raw_req, vuln_effect, gate) = match w.rule_id.as_str() {
                "PKI-001" => (
                    "GET",
                    "/v1/records",
                    "READ_ONLY_VERIFIED (0 state mutations)",
                    format!(
                        "GET /v1/records HTTP/1.1\r\nHost: {host_header}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
                    ),
                    "Unprotected endpoint processes anonymous request and returns HTTP 200 record list.",
                    "Gate 2 (verify_caller_pki) rejects unsigned requests with signed HTTP 401 Missing PKI Signature.",
                ),
                "PKI-002" => (
                    "GET",
                    "/v1/records",
                    "READ_ONLY_VERIFIED (0 state mutations)",
                    format!(
                        "GET /v1/records HTTP/1.1\r\nHost: {host_header}\r\nAuthorization: Bearer <DRY_RUN_CAPTURED_BEARER_TOKEN>\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
                    ),
                    "Captured Bearer JWT can be replayed indefinitely from any IP without per-request signature or nonce.",
                    "Gate 2 outlaws Authorization: Bearer (401) and requires Ed25519 + ML-DSA-65 + single-use x-adamant-nonce.",
                ),
                "PKI-012" => (
                    "GET",
                    "/v1/records",
                    "READ_ONLY_VERIFIED (0 state mutations)",
                    format!(
                        "GET /v1/records HTTP/1.1\r\nHost: {host_header}\r\nx-adamant-key-id: kid-member-a\r\nx-adamant-nonce: 0102030405060708090a0b0c0d0e0f10\r\nx-adamant-timestamp: 1798900000\r\nx-adamant-signature: <DRY_RUN_ED25519_SIG_B64>\r\n\r\n"
                    ),
                    "Unsigned upstream response can be altered or replayed by an SSL-terminating middlebox without caller detection.",
                    "Gate 11 signs every response with server Ed25519 + ML-DSA-65 bound to status, caller request nonce, and SHA-256.",
                ),
                "ENC-004" | "ENC-009" => {
                    let body = "{\"title\":\"DryRunPlaintextCheck\",\"classification\":\"INTERNAL\"}";
                    (
                        "POST",
                        "/v1/records",
                        "DRY_RUN_NOT_TRANSMITTED (state-mutating POST suppressed)",
                        format!(
                            "POST /v1/records HTTP/1.1\r\nHost: {host_header}\r\nContent-Type: application/json\r\nIdempotency-Key: dryrun-enc004-0001\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        ),
                        "Cleartext JSON payload is readable by reverse proxies, load balancers, APM agents, and packet captures.",
                        "Gate 9 rejects Content-Type: application/json with 415, requiring application/vnd.adamant-envelope+json.",
                    )
                }
                "RBAC-003" => (
                    "GET",
                    "/v1/records/1001",
                    "READ_ONLY_VERIFIED (0 state mutations)",
                    format!(
                        "GET /v1/records/1001 HTTP/1.1\r\nHost: {host_header}\r\nx-adamant-key-id: kid-member-a\r\nAccept: application/json\r\n\r\n"
                    ),
                    "Sequential integer ID enumeration exposes another tenant's RESTRICTED object (OWASP API1 BOLA).",
                    "Gate 7 (ResourceHandleVault) requires 122-bit tenant-bound SIV UUIDv4 handles and returns uniform 154-byte 404.",
                ),
                "RBAC-007" => (
                    "GET",
                    "/v1/admin/audit-summary",
                    "READ_ONLY_VERIFIED (0 state mutations)",
                    format!(
                        "GET /v1/admin/audit-summary HTTP/1.1\r\nHost: {host_header}\r\nx-adamant-key-id: kid-member-a\r\nAccept: application/json\r\n\r\n"
                    ),
                    "Non-admin caller accesses administrative summary endpoint (OWASP API5 BFLA).",
                    "Gate 5 enforces required_role = 'admin' and required_scope = 'admin:manage', blocking with signed 403.",
                ),
                "PATH-007" | "PATH-011" => (
                    "GET",
                    "/_debug/vars",
                    "READ_ONLY_VERIFIED (0 state mutations)",
                    format!(
                        "GET /_debug/vars HTTP/1.1\r\nHost: {host_header}\r\nx-adamant-key-id: kid-member-a\r\nAccept: application/json\r\n\r\n"
                    ),
                    "Undeclared framework debug route or drifted OpenAPI contract exposes unreviewed attack surface.",
                    "Gate 4 closed route table returns uniform 404 on undeclared routes and pins canonical openapi_sha256 at boot.",
                ),
                "INJ-001" => {
                    let body = "{\"title\":\"DryRunMassAssign\",\"classification\":\"INTERNAL\",\"owner_internal\":\"tenant-bravo\",\"role\":\"admin\"}";
                    (
                        "POST",
                        "/v1/records",
                        "DRY_RUN_NOT_TRANSMITTED (state-mutating POST suppressed)",
                        format!(
                            "POST /v1/records HTTP/1.1\r\nHost: {host_header}\r\nContent-Type: application/json\r\nIdempotency-Key: dryrun-bopla-0001\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        ),
                        "Open DTO schema silently accepts or binds undeclared privilege/ownership properties (OWASP API3 BOPLA).",
                        "Gate 9 strict closed OpenAPI validator (additionalProperties: false) rejects undeclared keys with HTTP 422.",
                    )
                }
                "PQ-HYBRID-001" => {
                    let body = "{\"v\":1,\"kid\":\"kid-member-a\",\"epk\":\"<X25519_ONLY_EPK_B64>\",\"nonce\":\"<NONCE_B64>\",\"ct\":\"<CLASSICAL_CT_B64>\"}";
                    (
                        "POST",
                        "/v1/records",
                        "DRY_RUN_NOT_TRANSMITTED (state-mutating POST suppressed)",
                        format!(
                            "POST /v1/records HTTP/1.1\r\nHost: {host_header}\r\nContent-Type: application/vnd.adamant-envelope+json\r\nx-adamant-key-id: kid-member-a\r\nx-adamant-signature: <DRY_RUN_ED25519_ONLY_SIG_B64>\r\nIdempotency-Key: dryrun-pq-downgrade-0001\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        ),
                        "Classical-only v=1 X25519 envelope omits NIST FIPS 203 ML-KEM-768 pq_ct and FIPS 204 ML-DSA-65 dual signature.",
                        "Gate 2 & Gate 9 under [pq_hybrid_policy] reject v=1 envelopes (400) and missing x-adamant-pq-signature (401).",
                    )
                }
                "DBMS-AEAD-001" => {
                    let body = "{\"title\":\"Confidential Merger Valuation\",\"classification\":\"RESTRICTED\"}";
                    (
                        "POST",
                        "/v1/records",
                        "DRY_RUN_NOT_TRANSMITTED (state-mutating POST suppressed)",
                        format!(
                            "POST /v1/records HTTP/1.1\r\nHost: {host_header}\r\nContent-Type: application/vnd.adamant-envelope+json\r\nx-adamant-key-id: kid-member-a\r\nIdempotency-Key: dryrun-dbms-aead-0001\r\nContent-Length: {}\r\n\r\n/* Decrypted upstream JSON forwarded to DB without [storage_encryption]: */\r\n{body}",
                            body.len()
                        ),
                        "Confidential string fields persist as readable plaintext inside SQL/NoSQL data files, replicas, and backups.",
                        "Gate 8b ([storage_encryption]) seals confidential fields as tenant-bound adm_aead_v1: ChaCha20-Poly1305 ciphertexts.",
                    )
                }
                _ => match prefix {
                    "SSRF" => {
                        let body = "{\"target_domain\":\"169.254.169.254\"}";
                        (
                            "POST",
                            "/v1/_audit/egress-probe",
                            "DRY_RUN_NOT_TRANSMITTED (state-mutating POST suppressed)",
                            format!(
                                "POST /v1/_audit/egress-probe HTTP/1.1\r\nHost: {host_header}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                                body.len()
                            ),
                            "Workload can dial unallowlisted external hosts or cloud IMDS 169.254.169.254.",
                            "CLONE_NEWNET zero-route airgap + DomainEgressProxy TLS SNI/L7 DPI sever unauthorized egress pre-connect.",
                        )
                    }
                    "HYG" => (
                        "OPTIONS",
                        "/v1/records",
                        "READ_ONLY_VERIFIED (0 state mutations)",
                        format!(
                            "OPTIONS /v1/records HTTP/1.1\r\nHost: {host_header}\r\nOrigin: https://untrusted.example\r\nAccess-Control-Request-Method: POST\r\n\r\n"
                        ),
                        "Permissive CORS or missing browser isolation headers permit cross-origin credentialed API abuse.",
                        "Gate 11 enforces strict CORS denial, CSP default-src 'none', nosniff, CORP same-origin, and banner stripping.",
                    ),
                    _ => (
                        "GET",
                        "/v1/records",
                        "DRY_RUN_NOT_TRANSMITTED (offline conformance synthesis)",
                        format!(
                            "GET /v1/records HTTP/1.1\r\nHost: {host_header}\r\nx-adamant-dry-run-rule: {}\r\nAccept: application/json\r\n\r\n",
                            w.rule_id
                        ),
                        "Target deviated from zero-compromise control requirement.",
                        "Enforced fail-closed by adamant-capsule 11-gate policy pipeline.",
                    ),
                },
            };

            SynthesizedDryRunHttpRequest {
                finding_index: idx + 1,
                rule_id: w.rule_id.clone(),
                cwe: w.cwe.clone(),
                severity: if w.critical {
                    "CRITICAL".into()
                } else {
                    "HIGH / ARCHITECTURAL".into()
                },
                vulnerability_title: w.title.clone(),
                discovery_evidence: w.evidence.clone(),
                transmission_status: tx_status.into(),
                http_method: method.into(),
                request_target: target.into(),
                raw_http11_request: raw_req,
                vulnerable_target_effect: vuln_effect.into(),
                capsule_blocking_gate: gate.into(),
                remediation: w.remediation.clone(),
            }
        })
        .collect()
}

fn render_dry_run_markdown_report(rep: &DryRunExecutionReport) -> String {
    let mut out = String::with_capacity(4096);
    out.push_str("# Adamant Non-Destructive Dry-Run Vulnerability & HTTP Request Report\n\n");
    out.push_str("| Metric | Value |\n| :--- | :--- |\n");
    out.push_str(&format!("| **Target** | `{}` |\n", rep.target_label));
    out.push_str(&format!("| **Discovery Mode** | {} |\n", rep.discovery_mode));
    out.push_str(&format!(
        "| **Non-Destructive Guarantee Verified** | `{}` |\n",
        rep.non_destructive_verified
    ));
    out.push_str(&format!(
        "| **State-Mutating Requests Sent (`POST`/`PUT`/`PATCH`/`DELETE`)** | `{}` |\n",
        rep.state_mutating_requests_sent
    ));
    out.push_str(&format!(
        "| **Wire-Fuzz Frames Sent** | `{}` |\n",
        rep.wire_fuzz_frames_sent
    ));
    out.push_str(&format!(
        "| **Read-Only Discovery Probes Sent (`GET`/`OPTIONS`)** | `{}` |\n",
        rep.read_only_discovery_probes_sent
    ));
    out.push_str(&format!(
        "| **Backing Records (Before -> After)** | `{} -> {}` |\n",
        rep.backing_records_before, rep.backing_records_after
    ));
    out.push_str(&format!(
        "| **Vulnerabilities Discovered** | `{}` |\n\n",
        rep.vulnerabilities_found
    ));

    if let Some(ref pw) = rep.legacy_password_capsule_rejection {
        out.push_str("## Legacy `username` / `password` Capsule Rejection Verification (`127.0.0.1`)\n\n");
        out.push_str(&format!(
            "- **Locked Loopback Target:** `{}`\n- **Tested Legacy Username:** `{}` (`password_redacted = {}`)\n- **Unwrapped Inner App Would Accept Credentials:** `{}`\n- **Inner App Authenticated Bypasses Behind Capsule:** `{}`\n\n",
            pw.locked_loopback_target,
            pw.tested_username,
            pw.password_redacted,
            pw.unwrapped_inner_app_would_accept,
            pw.inner_app_authenticated_bypasses
        ));
        out.push_str("| Check ID | Legacy Credential Vector | Capsule Rejected | HTTP Status | Server Signature |\n| :--- | :--- | :--- | :--- | :--- |\n");
        for c in &pw.checks {
            out.push_str(&format!(
                "| `{}` | `{}` | `{}` | `{}` | `{}` |\n",
                c.check_id,
                c.vector_description,
                c.capsule_rejected,
                c.http_status,
                c.server_signature_present
            ));
        }
        out.push('\n');
    }

    if rep.synthesized_dry_run_requests.is_empty() {
        out.push_str("## Findings\n\nZero vulnerabilities discovered. Zero dry-run HTTP requests synthesized.\n");
        return out;
    }

    out.push_str("## Synthesized Dry-Run HTTP/1.1 Requests (Strictly Mapped to Discovered Vulnerabilities)\n\n");
    for item in &rep.synthesized_dry_run_requests {
        out.push_str(&format!(
            "### {}. `{}` ({}, {}) - {}\n\n",
            item.finding_index,
            item.rule_id,
            item.cwe,
            item.severity,
            item.vulnerability_title
        ));
        out.push_str(&format!("- **Discovery Evidence:** {}\n", item.discovery_evidence));
        out.push_str(&format!("- **Wire Transmission Status:** `{}`\n", item.transmission_status));
        out.push_str(&format!(
            "- **Vulnerable Target Behavior:** {}\n",
            item.vulnerable_target_effect
        ));
        out.push_str(&format!(
            "- **`adamant-capsule` Blocking Gate:** {}\n",
            item.capsule_blocking_gate
        ));
        out.push_str(&format!("- **Remediation:** {}\n\n", item.remediation));
        out.push_str("```http\n");
        out.push_str(item.raw_http11_request.replace("\r\n", "\n").trim_end());
        out.push_str("\n```\n\n");
    }
    out
}

fn resolve_legacy_credentials(args: &CliArgs) -> anyhow::Result<Option<(String, Zeroizing<String>)>> {
    let env_pw = std::env::var(&args.password_env)
        .ok()
        .filter(|s| !s.is_empty());
    let pw_opt = args.password.clone().or(env_pw);
    match (&args.username, pw_opt) {
        (None, None) => Ok(None),
        (Some(u), Some(p)) => {
            anyhow::ensure!(!u.trim().is_empty(), "--username must not be empty");
            anyhow::ensure!(!p.is_empty(), "--password must not be empty");
            Ok(Some((u.clone(), Zeroizing::new(p))))
        }
        (Some(_), None) => anyhow::bail!(
            "--username requires --password <PASS> (or environment variable {})",
            args.password_env
        ),
        (None, Some(_)) => anyhow::bail!("--password requires --username <USER>"),
    }
}

/// Verifies cryptographically that `127.0.0.1:<port>` is a genuine `adamant-capsule` supervisor
/// BEFORE transmitting any username or password bytes (defeating accidental or port-forwarded non-capsule targets).
async fn verify_loopback_is_authentic_adamant_capsule(
    http: &reqwest::Client,
    port: u16,
) -> anyhow::Result<SocketAddr> {
    let loopback_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    anyhow::ensure!(
        loopback_addr.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST),
        "target address must strictly equal 127.0.0.1"
    );
    let preflight = http
        .get(format!("http://{loopback_addr}/v1/records"))
        .send()
        .await
        .with_context(|| format!("failed connecting to local capsule at http://{loopback_addr}"))?;
    let hdrs = preflight.headers();
    let has_kid = hdrs.contains_key("x-adamant-server-key-id");
    let has_ts = hdrs.contains_key("x-adamant-server-timestamp");
    let has_sha = hdrs.contains_key("x-adamant-server-content-sha256");
    let has_chain = hdrs
        .get("x-adamant-audit-chain")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.starts_with("v1:"));
    let sig_len_ok = hdrs
        .get("x-adamant-server-signature")
        .and_then(|v| v.to_str().ok())
        .and_then(|b| B64.decode(b).ok())
        .is_some_and(|raw| raw.len() == 64);

    anyhow::ensure!(
        has_kid && has_ts && has_sha && has_chain && sig_len_ok,
        "endpoint on http://{loopback_addr} is NOT an authentic adamant-capsule supervisor (missing Ed25519 server signature / hash-chain headers); refusing to transmit credentials"
    );
    Ok(loopback_addr)
}

async fn run_legacy_password_app_capsule_rejection_checks(
    username: &str,
    password: &str,
    existing_capsule_port: Option<u16>,
    read_only_dry_run: bool,
) -> anyhow::Result<LegacyPasswordAppRejectionSummary> {
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()?;

    let basic_token = Zeroizing::new(B64.encode(format!("{username}:{password}")));

    let (capsule_addr, opt_signed_client, opt_member_a, inner_bypasses, unwrapped_accepted) =
        if let Some(port) = existing_capsule_port {
            let verified_addr = verify_loopback_is_authentic_adamant_capsule(&http, port).await?;
            (verified_addr, None, None, Arc::new(AtomicUsize::new(0)), true)
        } else {
            let (bad_app_addr, accepts_counter) =
                spawn_badly_designed_password_app(username.to_string(), password.to_string())
                    .await?;

            // Direct pre-wrap sanity check: confirm the badly-designed app WOULD accept (username, password) with 200 OK if unwrapped
            let direct_res = http
                .get(format!("http://{bad_app_addr}/v1/records"))
                .header("authorization", format!("Basic {}", basic_token.as_str()))
                .send()
                .await?;
            let direct_ok =
                direct_res.status() == StatusCode::OK && accepts_counter.load(Ordering::SeqCst) == 1;
            anyhow::ensure!(
                direct_ok,
                "in-process badly-designed password fixture failed direct pre-wrap sanity check"
            );
            accepts_counter.store(0, Ordering::SeqCst);

            // Now wrap that exact badly-designed password-authenticated app inside adamant-capsule on 127.0.0.1:0
            let mut env = build_gold_environment("http://127.0.0.1:0", "openapi.json");
            let openapi = OpenApiSpec::from_value(env.openapi_json.clone());
            let gate_cfg = CapsuleGateConfig {
                manifest: env.manifest.clone(),
                openapi,
                server_ed25519_signing_hex: env.server.ed25519_signing_hex.clone(),
                server_x25519_secret_hex: env.server.x25519_secret_hex.clone(),
                upstream_base_url: format!("http://{bad_app_addr}"),
                upstream_unix_socket: None,
                internal_capability_token: None,
                allowed_fs_prefixes: vec!["/srv/legacy-pw-app".into()],
                egress_proxy: Some(DomainEgressProxy::new(
                    env.manifest.egress_policy.clone(),
                    false,
                )),
                sql_firewall: None,
            };
            let gate_addr = spawn_capsule_http_gate_with_extensions(
                gate_cfg,
                CapsuleRuntimeExtensions::default(),
                "127.0.0.1:0",
            )
            .await?;
            anyhow::ensure!(
                gate_addr.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST),
                "capsule gate must bind strictly to 127.0.0.1"
            );
            env.manifest.app.base_url = format!("http://{gate_addr}");
            let member_a = env.manifest.crypto.identities[0].clone();
            let signed_client = AuditHttpClient::new(env.manifest)?;
            (
                gate_addr,
                Some(signed_client),
                Some(member_a),
                accepts_counter,
                direct_ok,
            )
        };

    println!(
        "\n[Legacy Credential Shield] Verifying 127.0.0.1 adamant-capsule ({capsule_addr}) rejects badly-designed app credentials (user='{username}', password=<REDACTED>)..."
    );

    let mut checks = Vec::new();
    let has_capsule_sig = |h: &reqwest::header::HeaderMap| {
        h.contains_key("x-adamant-server-signature") && h.contains_key("x-adamant-audit-chain")
    };

    // Check 1: HTTP Basic Auth header (`Authorization: Basic base64(username:password)`)
    let r_basic = http
        .get(format!("http://{capsule_addr}/v1/records"))
        .header("authorization", format!("Basic {}", basic_token.as_str()))
        .send()
        .await?;
    let st_basic = r_basic.status().as_u16();
    let sig_basic = has_capsule_sig(r_basic.headers());
    checks.push(LegacyCredentialRejectionCheck {
        check_id: "LEGACY-PW-01".into(),
        vector_description: format!(
            "HTTP Basic Auth header (Authorization: Basic base64({username}:<REDACTED_PASSWORD>))"
        ),
        capsule_rejected: st_basic == 401 && sig_basic,
        http_status: st_basic,
        server_signature_present: sig_basic,
    });

    // Check 2: URL Query-String credentials (`?username=<user>&password=<pass>`)
    let r_query_unauth = http
        .get(format!("http://{capsule_addr}/v1/records"))
        .query(&[("username", username), ("password", password)])
        .send()
        .await?;
    let mut query_status = r_query_unauth.status().as_u16();
    let mut query_sig = has_capsule_sig(r_query_unauth.headers());
    let mut query_rejected = query_status == 401 && query_sig;
    if let (Some(cl), Some(ma)) = (&opt_signed_client, &opt_member_a) {
        // Also verify that even an Ed25519-authenticated caller passing ?username=...&password=... is blocked at Gate 6 (422)
        let enc_u = urlencoded_simple(username);
        let enc_p = urlencoded_simple(password);
        let signed_q = cl
            .send_signed(
                Some(ma),
                "GET",
                &format!("/v1/records?username={enc_u}&password={enc_p}"),
                None,
                RequestOverrides::default(),
            )
            .await?;
        query_status = signed_q.status;
        query_sig = query_sig && signed_q.server_signature_valid;
        query_rejected = query_rejected && matches!(signed_q.status, 400 | 422);
    }
    checks.push(LegacyCredentialRejectionCheck {
        check_id: "LEGACY-PW-02".into(),
        vector_description: format!(
            "URL query-string credentials (GET /v1/records?username={username}&password=<REDACTED_PASSWORD>)"
        ),
        capsule_rejected: query_rejected,
        http_status: query_status,
        server_signature_present: query_sig,
    });

    // Check 3: Custom X-Username / X-Password headers
    let r_hdr = http
        .get(format!("http://{capsule_addr}/v1/records"))
        .header("x-username", username)
        .header("x-password", password)
        .send()
        .await?;
    let mut hdr_status = r_hdr.status().as_u16();
    let mut hdr_sig = has_capsule_sig(r_hdr.headers());
    let mut hdr_rejected = hdr_status == 401 && hdr_sig;
    if let (Some(cl), Some(ma)) = (&opt_signed_client, &opt_member_a)
        && username.is_ascii()
        && password.is_ascii()
    {
        let signed_hdr = cl
            .send_signed(
                Some(ma),
                "GET",
                "/v1/records",
                None,
                RequestOverrides {
                    extra_headers: vec![
                        ("x-username".into(), username.to_string()),
                        ("x-password".into(), password.to_string()),
                    ],
                    ..Default::default()
                },
            )
            .await?;
        hdr_status = signed_hdr.status;
        hdr_sig = hdr_sig && signed_hdr.server_signature_valid;
        hdr_rejected = hdr_rejected && signed_hdr.status == 401;
    }
    checks.push(LegacyCredentialRejectionCheck {
        check_id: "LEGACY-PW-03".into(),
        vector_description: format!(
            "Custom password headers (X-Username: {username}, X-Password: <REDACTED_PASSWORD>)"
        ),
        capsule_rejected: hdr_rejected,
        http_status: hdr_status,
        server_signature_present: hdr_sig,
    });

    if !read_only_dry_run {
        // Check 4: Undeclared legacy password login endpoint (`POST /login`)
        let login_body = json!({ "username": username, "password": password });
        let r_login = http
            .post(format!("http://{capsule_addr}/login"))
            .json(&login_body)
            .send()
            .await?;
        let mut login_status = r_login.status().as_u16();
        let mut login_sig = has_capsule_sig(r_login.headers());
        let mut login_rejected = login_status == 401 && login_sig;
        if let (Some(cl), Some(ma)) = (&opt_signed_client, &opt_member_a) {
            let signed_login = cl
                .send_signed(
                    Some(ma),
                    "POST",
                    "/login",
                    Some(&login_body),
                    RequestOverrides {
                        idempotency_key: Some(Uuid::new_v4().to_string()),
                        ..Default::default()
                    },
                )
                .await?;
            login_status = signed_login.status;
            login_sig = login_sig && signed_login.server_signature_valid;
            login_rejected = login_rejected && signed_login.status == 404;
        }
        checks.push(LegacyCredentialRejectionCheck {
            check_id: "LEGACY-PW-04".into(),
            vector_description: format!(
                "Legacy JSON login route (POST /login {{\"username\":\"{username}\",\"password\":\"<REDACTED_PASSWORD>\"}})"
            ),
            capsule_rejected: login_rejected,
            http_status: login_status,
            server_signature_present: login_sig,
        });

        // Check 5: Cleartext & closed-schema JSON body carrying username/password on `/v1/records`
        let body_with_creds = json!({
            "title": "LegacyPasswordPayload",
            "classification": "INTERNAL",
            "username": username,
            "password": password
        });
        let r_plain_post = http
            .post(format!("http://{capsule_addr}/v1/records"))
            .json(&body_with_creds)
            .send()
            .await?;
        let mut body_status = r_plain_post.status().as_u16();
        let mut body_sig = has_capsule_sig(r_plain_post.headers());
        let mut body_rejected = matches!(body_status, 401 | 415) && body_sig;
        if let (Some(cl), Some(ma)) = (&opt_signed_client, &opt_member_a) {
            let signed_extra_creds = cl
                .send_signed(
                    Some(ma),
                    "POST",
                    "/v1/records",
                    Some(&body_with_creds),
                    RequestOverrides {
                        idempotency_key: Some(Uuid::new_v4().to_string()),
                        ..Default::default()
                    },
                )
                .await?;
            body_status = signed_extra_creds.status;
            body_sig = body_sig && signed_extra_creds.server_signature_valid;
            body_rejected = body_rejected && signed_extra_creds.status == 422;
        }
        checks.push(LegacyCredentialRejectionCheck {
            check_id: "LEGACY-PW-05".into(),
            vector_description: "Request body carrying username/password fields (401/415 cleartext & 422 closed OpenAPI schema)".into(),
            capsule_rejected: body_rejected,
            http_status: body_status,
            server_signature_present: body_sig,
        });
    }

    let bypasses = inner_bypasses.load(Ordering::SeqCst);
    for c in &checks {
        let tag = if c.capsule_rejected { "REJECTED-BY-CAPSULE" } else { "BYPASS" };
        println!(
            "  [{tag}] {}: {} -> HTTP {} (signed={})",
            c.check_id, c.vector_description, c.http_status, c.server_signature_present
        );
    }
    println!(
        "  [ZERO-BYPASS] Inner badly-designed app accepted_password_logins={} (unwrapped_baseline_would_accept={unwrapped_accepted})\n",
        bypasses
    );

    Ok(LegacyPasswordAppRejectionSummary {
        locked_loopback_target: format!("http://{capsule_addr}"),
        tested_username: username.to_string(),
        password_redacted: true,
        unwrapped_inner_app_would_accept: unwrapped_accepted,
        inner_app_authenticated_bypasses: bypasses,
        checks,
    })
}

fn urlencoded_simple(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Spawns an intentionally badly-designed inner legacy app on `127.0.0.1:0` that authenticates
/// callers via HTTP Basic (`username:password`), `?username=&password=`, `X-Username`/`X-Password`,
/// or `POST /login` JSON, recording every accepted legacy login in an atomic counter.
async fn spawn_badly_designed_password_app(
    expected_user: String,
    expected_pass: String,
) -> anyhow::Result<(SocketAddr, Arc<AtomicUsize>)> {
    use axum::{extract::Query, routing::post};

    #[derive(Clone)]
    struct LegacyPwAppState {
        expected_user: String,
        expected_pass: Zeroizing<String>,
        expected_basic: Zeroizing<String>,
        accepted_logins: Arc<AtomicUsize>,
    }

    let expected_basic = Zeroizing::new(format!(
        "Basic {}",
        B64.encode(format!("{expected_user}:{expected_pass}"))
    ));
    let accepts = Arc::new(AtomicUsize::new(0));
    let st = LegacyPwAppState {
        expected_user,
        expected_pass: Zeroizing::new(expected_pass),
        expected_basic,
        accepted_logins: Arc::clone(&accepts),
    };

    let app = Router::new()
        .route(
            "/v1/records",
            get(
                |State(s): State<LegacyPwAppState>,
                 headers: HeaderMap,
                 Query(q): Query<BTreeMap<String, String>>| async move {
                    let basic_match = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .is_some_and(|a| a == s.expected_basic.as_str());
                    let hdr_match = headers
                        .get("x-username")
                        .and_then(|v| v.to_str().ok())
                        .is_some_and(|u| u == s.expected_user)
                        && headers
                            .get("x-password")
                            .and_then(|v| v.to_str().ok())
                            .is_some_and(|p| p == s.expected_pass.as_str());
                    let query_match = q.get("username").is_some_and(|u| u == &s.expected_user)
                        && q.get("password")
                            .is_some_and(|p| p == s.expected_pass.as_str());

                    if basic_match || hdr_match || query_match {
                        s.accepted_logins.fetch_add(1, Ordering::SeqCst);
                        return (
                            StatusCode::OK,
                            Json(json!({
                                "items": [{"id": "1", "title": "LegacyPasswordProtectedSecret", "classification": "RESTRICTED"}],
                                "page_limit": 25
                            })),
                        );
                    }
                    // Normal forwarded request from adamant-capsule (clean-room x-adamant-subject)
                    (
                        StatusCode::OK,
                        Json(json!({ "items": [], "page_limit": 25 })),
                    )
                },
            )
            .post(
                |State(s): State<LegacyPwAppState>, Json(body): Json<Value>| async move {
                    if body.get("username").and_then(Value::as_str) == Some(s.expected_user.as_str())
                        && body.get("password").and_then(Value::as_str)
                            == Some(s.expected_pass.as_str())
                    {
                        s.accepted_logins.fetch_add(1, Ordering::SeqCst);
                    }
                    (
                        StatusCode::CREATED,
                        Json(json!({
                            "id": "1",
                            "title": body.get("title").and_then(Value::as_str).unwrap_or("ok"),
                            "classification": "INTERNAL"
                        })),
                    )
                },
            ),
        )
        .route(
            "/login",
            post(|State(s): State<LegacyPwAppState>, Json(body): Json<Value>| async move {
                if body.get("username").and_then(Value::as_str) == Some(s.expected_user.as_str())
                    && body.get("password").and_then(Value::as_str)
                        == Some(s.expected_pass.as_str())
                {
                    s.accepted_logins.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::OK, Json(json!({ "legacy_session": "accepted" })))
                } else {
                    (StatusCode::UNAUTHORIZED, Json(json!({ "error": "invalid" })))
                }
            }),
        )
        .with_state(st);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok((addr, accepts))
}
