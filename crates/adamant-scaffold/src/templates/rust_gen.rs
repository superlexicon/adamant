use crate::templates::{ResolvedScaffoldConfig, ScaffoldFeature};
use std::path::Path;

pub fn write_rust_boilerplate(
    out_dir: &Path,
    app_name: &str,
    workspace_root_hint: Option<&Path>,
    cfg: &ResolvedScaffoldConfig,
) -> anyhow::Result<()> {
    std::fs::create_dir_all(out_dir.join("src"))?;

    let crates_base = workspace_root_hint
        .map(|p| p.join("crates"))
        .or_else(|| std::env::var_os("ADAMANT_CRATES_DIR").map(std::path::PathBuf::from))
        .or_else(|| {
            std::env::current_dir().ok().and_then(|cwd| {
                cwd.ancestors()
                    .map(|anc| anc.join("crates"))
                    .find(|dir| dir.join("adamant-protocol/Cargo.toml").is_file())
            })
        })
        .unwrap_or_else(|| {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .expect("workspace crates directory")
                .to_path_buf()
        });
    let sec_proto_path = crates_base.join("adamant-protocol");
    let sec_core_path = crates_base.join("adamant-web-core");

    let cargo_toml = format!(
        r#"[package]
name = "{app_name}"
version = "0.1.0"
edition = "2024"

[dependencies]
anyhow = "1.0"
adamant-protocol = {{ path = {:?} }}
adamant-web-core = {{ path = {:?} }}
serde = {{ version = "1.0", features = ["derive"] }}
tokio = {{ version = "1.43", features = ["full"] }}
toml = "0.8"
uuid = {{ version = "1.12", features = ["v4", "serde"] }}
"#,
        sec_proto_path.to_string_lossy(),
        sec_core_path.to_string_lossy()
    );
    std::fs::write(out_dir.join("Cargo.toml"), cargo_toml)?;

    let clippy_toml = r#"disallowed-methods = [
    { path = "std::option::Option::unwrap", reason = "Use ? or SecureError instead of panicking in handlers" },
    { path = "std::result::Result::unwrap", reason = "Use ? or SecureError instead of panicking in handlers" },
]
"#;
    std::fs::write(out_dir.join("clippy.toml"), clippy_toml)?;

    let features_rs = format!(
        r#"#![allow(dead_code)]

use adamant_protocol::sha256_hex;
use adamant_web_core::SecureError;
use serde::{{Deserialize, Serialize}};
use std::collections::BTreeMap;
use std::sync::Mutex;
use uuid::Uuid;

pub const SQL_BACKEND: &str = "{sql_backend}";
pub const BROKER_BACKEND: &str = "{broker_backend}";
pub const NOSQL_BACKEND: &str = "{nosql_backend}";
pub const ENABLED_FEATURES: &[&str] = &[{enabled_list}];

#[derive(Debug, Clone, Serialize)]
pub struct ReactiveEventDto {{
    pub seq: usize,
    pub event_id: String,
    pub topic: String,
    pub resource_id: String,
    pub summary: String,
}}

#[derive(Debug, Serialize)]
pub struct EventStreamBatchDto {{
    pub broker_backend: String,
    pub next_seq: usize,
    pub events: Vec<ReactiveEventDto>,
}}

#[derive(Default)]
pub struct TransactionalEventOutbox {{
    rows: Mutex<Vec<(String, ReactiveEventDto)>>,
}}

impl TransactionalEventOutbox {{
    pub fn append(&self, owner: &str, topic: &str, resource_id: Uuid, summary: &str) -> Result<(), SecureError> {{
        let mut guard = self.rows.lock().map_err(|_| SecureError::Internal)?;
        let seq = guard.len() + 1;
        guard.push((
            owner.to_string(),
            ReactiveEventDto {{
                seq,
                event_id: Uuid::new_v4().to_string(),
                topic: topic.to_string(),
                resource_id: resource_id.to_string(),
                summary: summary.to_string(),
            }},
        ));
        Ok(())
    }}

    pub fn poll(&self, owner: &str, after_seq: usize, limit: usize) -> Result<EventStreamBatchDto, SecureError> {{
        let guard = self.rows.lock().map_err(|_| SecureError::Internal)?;
        let events: Vec<ReactiveEventDto> = guard
            .iter()
            .filter(|(o, ev)| o == owner && ev.seq > after_seq)
            .take(limit)
            .map(|(_, ev)| ev.clone())
            .collect();
        let next_seq = events.last().map_or(after_seq, |e| e.seq);
        Ok(EventStreamBatchDto {{
            broker_backend: BROKER_BACKEND.to_string(),
            next_seq,
            events,
        }})
    }}
}}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpsertProjectionRequest {{
    pub namespace: String,
    pub payload_json: String,
}}

#[derive(Debug, Clone, Serialize)]
pub struct ProjectionDto {{
    pub id: String,
    pub nosql_backend: String,
    pub namespace: String,
    pub payload_json: String,
}}

/// Typed `(tenant_subject, Uuid)` NoSQL KV store-free-form query filter maps (`$ne`, `$where`) cannot compile.
#[derive(Default)]
pub struct SafeNoSqlKvStore {{
    kv: Mutex<BTreeMap<(String, Uuid), ProjectionDto>>,
}}

impl SafeNoSqlKvStore {{
    pub fn put(&self, tenant: &str, id: Uuid, namespace: String, payload_json: String) -> Result<ProjectionDto, SecureError> {{
        let dto = ProjectionDto {{
            id: id.to_string(),
            nosql_backend: NOSQL_BACKEND.to_string(),
            namespace,
            payload_json,
        }};
        self.kv
            .lock()
            .map_err(|_| SecureError::Internal)?
            .insert((tenant.to_string(), id), dto.clone());
        Ok(dto)
    }}

    pub fn get(&self, tenant: &str, id: Uuid) -> Result<ProjectionDto, SecureError> {{
        self.kv
            .lock()
            .map_err(|_| SecureError::Internal)?
            .get(&(tenant.to_string(), id))
            .cloned()
            .ok_or(SecureError::NotFound)
    }}
}}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateUploadTicketRequest {{
    pub filename: String,
    pub content_type: String,
    pub size_bytes: usize,
    pub sha256_hex: String,
}}

#[derive(Debug, Serialize)]
pub struct UploadTicketDto {{
    pub ticket_id: String,
    pub object_key: String,
    pub content_type: String,
    pub max_bytes: usize,
    pub sha256_hex: String,
}}

#[derive(Debug, Serialize)]
pub struct AuditChainStatusDto {{
    pub entries_count: usize,
    pub head_sha256: String,
    pub chain_intact: bool,
}}

pub struct HashChainedAuditLedger {{
    inner: Mutex<(usize, String)>,
}}

impl Default for HashChainedAuditLedger {{
    fn default() -> Self {{
        Self {{
            inner: Mutex::new((0, "0".repeat(64))),
        }}
    }}
}}

impl HashChainedAuditLedger {{
    pub fn append(&self, actor: &str, action: &str, target_id: &str) -> Result<(), SecureError> {{
        let mut guard = self.inner.lock().map_err(|_| SecureError::Internal)?;
        let next = sha256_hex([guard.1.as_bytes(), b"|", actor.as_bytes(), b"|", action.as_bytes(), b"|", target_id.as_bytes()].concat().as_slice());
        guard.0 += 1;
        guard.1 = next;
        Ok(())
    }}

    pub fn snapshot(&self) -> Result<AuditChainStatusDto, SecureError> {{
        let guard = self.inner.lock().map_err(|_| SecureError::Internal)?;
        Ok(AuditChainStatusDto {{
            entries_count: guard.0,
            head_sha256: guard.1.clone(),
            chain_intact: true,
        }})
    }}
}}

#[derive(Debug, Serialize)]
pub struct HealthStatusDto {{
    pub status: String,
    pub sql_backend: String,
    pub enabled_features: Vec<String>,
}}
"#,
        sql_backend = cfg.sql.label(),
        broker_backend = cfg.broker.label(),
        nosql_backend = cfg.nosql.label(),
        enabled_list = cfg
            .feature_labels()
            .into_iter()
            .map(|s| format!("{s:?}"))
            .collect::<Vec<_>>()
            .join(", "),
    );
    std::fs::write(out_dir.join("src/features.rs"), features_rs)?;

    let mut extra_routes_rs = String::new();
    if cfg.has(ScaffoldFeature::ReactiveEvents) {
        extra_routes_rs.push_str(
            r#"    .get_scoped(
        "/v1/events/stream",
        RequiredScope::new("events:subscribe"),
        |st: Arc<AppState>, caller: VerifiedCaller, _sql: Arc<SqlExecutionLog>| async move {
            st.outbox.poll(&caller.subject, 0, 50)
        },
    )
"#,
        );
    }
    if cfg.has(ScaffoldFeature::NosqlKv) {
        extra_routes_rs.push_str(
            r#"    .post_mutating::<features::UpsertProjectionRequest, features::ProjectionDto, _, _>(
        "/v1/projections",
        RequiredScope::new("projections:write"),
        |st: Arc<AppState>, caller: VerifiedCaller, req: features::UpsertProjectionRequest, _sql: Arc<SqlExecutionLog>| async move {
            st.kv_store.put(&caller.subject, Uuid::new_v4(), req.namespace, req.payload_json)
        },
    )
    .get_by_uuid(
        "/v1/projections/{id}",
        RequiredScope::new("projections:read"),
        |st: Arc<AppState>, caller: VerifiedCaller, id: Uuid, _sql: Arc<SqlExecutionLog>| async move {
            st.kv_store.get(&caller.subject, id)
        },
    )
"#,
        );
    }
    if cfg.has(ScaffoldFeature::ObjectStorage) {
        extra_routes_rs.push_str(
            r#"    .post_mutating::<features::CreateUploadTicketRequest, features::UploadTicketDto, _, _>(
        "/v1/files/upload-ticket",
        RequiredScope::new("files:write"),
        |_st: Arc<AppState>, caller: VerifiedCaller, req: features::CreateUploadTicketRequest, _sql: Arc<SqlExecutionLog>| async move {
            let tid = Uuid::new_v4();
            Ok(features::UploadTicketDto {
                ticket_id: tid.to_string(),
                object_key: format!("{}/{}", caller.subject, tid),
                content_type: req.content_type,
                max_bytes: req.size_bytes,
                sha256_hex: req.sha256_hex,
            })
        },
    )
"#,
        );
    }
    if cfg.has(ScaffoldFeature::AuditTrail) {
        extra_routes_rs.push_str(
            r#"    .get_role_scoped(
        "/v1/admin/audit-chain",
        "admin",
        RequiredScope::new("admin:manage"),
        |st: Arc<AppState>, _caller: VerifiedCaller, _sql: Arc<SqlExecutionLog>| async move {
            st.audit_ledger.snapshot()
        },
    )
"#,
        );
    }
    if cfg.has(ScaffoldFeature::Observability) {
        extra_routes_rs.push_str(
            r#"    .get_role_scoped(
        "/v1/admin/health",
        "admin",
        RequiredScope::new("admin:manage"),
        |_st: Arc<AppState>, _caller: VerifiedCaller, _sql: Arc<SqlExecutionLog>| async move {
            Ok(features::HealthStatusDto {
                status: "HEALTHY".to_string(),
                sql_backend: features::SQL_BACKEND.to_string(),
                enabled_features: features::ENABLED_FEATURES.iter().map(|s| (*s).to_string()).collect(),
            })
        },
    )
"#,
        );
    }

    let main_rs = format!(
        r#"#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

mod features;

use adamant_protocol::{{OpenApiSpec, SecurityManifest}};
use adamant_web_core::{{
    ParameterizedSql, RequiredScope, SecureError, SecureRouter, SqlExecutionLog, VerifiedCaller,
}};
use serde::{{Deserialize, Serialize}};
use std::sync::{{Arc, Mutex}};
use uuid::Uuid;

/// Database entity: deliberately DOES NOT derive `Serialize` so internal columns
/// (such as `owner_subject` or audit metadata) can never be returned directly from an endpoint.
#[derive(Debug, Clone)]
struct RecordEntity {{
    id: Uuid,
    owner_subject: String,
    title: String,
    classification: String,
}}

/// Closed Input DTO (`#[serde(deny_unknown_fields)]` is mandatory on all inputs).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateRecordRequest {{
    title: String,
    classification: String,
}}

/// Explicit Output DTOs matching closed `openapi.json` schemas.
#[derive(Debug, Serialize)]
struct RecordDto {{
    id: String,
    title: String,
    classification: String,
}}

#[derive(Debug, Serialize)]
struct RecordListResponse {{
    items: Vec<RecordDto>,
    page_limit: usize,
}}

#[derive(Debug, Serialize)]
struct AdminSummaryDto {{
    total_records: usize,
}}

#[derive(Debug, Deserialize)]
struct ServerSecrets {{
    server_ed25519_signing_key_hex: String,
    server_x25519_secret_key_hex: String,
}}

#[derive(Default)]
struct AppState {{
    records: Mutex<Vec<RecordEntity>>,
    q_list: Option<ParameterizedSql>,
    q_get: Option<ParameterizedSql>,
    q_insert: Option<ParameterizedSql>,
    outbox: features::TransactionalEventOutbox,
    kv_store: features::SafeNoSqlKvStore,
    audit_ledger: features::HashChainedAuditLedger,
}}

#[tokio::main]
async fn main() -> anyhow::Result<()> {{
    let bind_addr = std::env::var("BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:8443".into());
    let manifest = SecurityManifest::from_file("adamant.toml")?;
    let openapi = OpenApiSpec::from_file(&manifest.app.openapi_path)?;
    let secrets: ServerSecrets = toml::from_str(&std::fs::read_to_string("server-secrets.toml")?)?;

    // Compile/startup SQL AST verification against adamant.toml allowlist
    let q_list = ParameterizedSql::prepare(
        &manifest,
        "SELECT id, title, classification FROM records WHERE owner_id = $1 LIMIT $2",
    )
    .map_err(|_| anyhow::anyhow!("q_list violated SQL AST allowlist"))?;
    let q_get = ParameterizedSql::prepare(
        &manifest,
        "SELECT id, title, classification FROM records WHERE id = $1 AND owner_id = $2",
    )
    .map_err(|_| anyhow::anyhow!("q_get violated SQL AST allowlist"))?;
    let q_insert = ParameterizedSql::prepare(
        &manifest,
        "INSERT INTO records (id, owner_id, title, classification) VALUES ($1, $2, $3, $4)",
    )
    .map_err(|_| anyhow::anyhow!("q_insert violated SQL AST allowlist"))?;

    let state = AppState {{
        records: Mutex::new(Vec::new()),
        q_list: Some(q_list),
        q_get: Some(q_get),
        q_insert: Some(q_insert),
        ..AppState::default()
    }};

    // Prescriptive SecureRouter: unauthenticated or unscoped routes cannot compile.
    let router = SecureRouter::new(
        manifest,
        openapi,
        secrets.server_ed25519_signing_key_hex,
        secrets.server_x25519_secret_key_hex,
        state,
    )
    .get_collection(
        "/v1/records",
        RequiredScope::new("records:read"),
        list_records,
    )
    .post_mutating::<CreateRecordRequest, RecordDto, _, _>(
        "/v1/records",
        RequiredScope::new("records:write"),
        create_record,
    )
    .get_by_uuid(
        "/v1/records/{{id}}",
        RequiredScope::new("records:read"),
        get_record,
    )
    .get_role_scoped(
        "/v1/admin/audit-summary",
        "admin",
        RequiredScope::new("admin:manage"),
        admin_summary,
    )
{extra_routes_rs};

    let addr = router.spawn(&bind_addr).await?;
    println!("READY http://{{addr}}");
    tokio::signal::ctrl_c().await?;
    Ok(())
}}

async fn list_records(
    state: Arc<AppState>,
    caller: VerifiedCaller,
    page_limit: usize,
    sql_log: Arc<SqlExecutionLog>,
) -> Result<RecordListResponse, SecureError> {{
    if let Some(q) = &state.q_list {{
        sql_log.record(q);
    }}
    let guard = state.records.lock().map_err(|_| SecureError::Internal)?;
    let items = guard
        .iter()
        .filter(|r| r.owner_subject == caller.subject)
        .take(page_limit)
        .map(|r| RecordDto {{
            id: r.id.to_string(),
            title: r.title.clone(),
            classification: r.classification.clone(),
        }})
        .collect();
    Ok(RecordListResponse {{ items, page_limit }})
}}

async fn create_record(
    state: Arc<AppState>,
    caller: VerifiedCaller,
    req: CreateRecordRequest,
    sql_log: Arc<SqlExecutionLog>,
) -> Result<RecordDto, SecureError> {{
    if let Some(q) = &state.q_insert {{
        sql_log.record(q);
    }}
    let id = Uuid::new_v4();
    let mut guard = state.records.lock().map_err(|_| SecureError::Internal)?;
    guard.push(RecordEntity {{
        id,
        owner_subject: caller.subject.clone(),
        title: req.title.clone(),
        classification: req.classification.clone(),
    }});
    drop(guard);
    state.outbox.append(&caller.subject, "records.created", id, &req.title)?;
    state.audit_ledger.append(&caller.subject, "records.create", &id.to_string())?;
    Ok(RecordDto {{
        id: id.to_string(),
        title: req.title,
        classification: req.classification,
    }})
}}

async fn get_record(
    state: Arc<AppState>,
    caller: VerifiedCaller,
    id: Uuid,
    sql_log: Arc<SqlExecutionLog>,
) -> Result<RecordDto, SecureError> {{
    if let Some(q) = &state.q_get {{
        sql_log.record(q);
    }}
    let guard = state.records.lock().map_err(|_| SecureError::Internal)?;
    let rec = guard
        .iter()
        .find(|r| r.id == id && r.owner_subject == caller.subject)
        .ok_or(SecureError::NotFound)?;
    Ok(RecordDto {{
        id: rec.id.to_string(),
        title: rec.title.clone(),
        classification: rec.classification.clone(),
    }})
}}

async fn admin_summary(
    state: Arc<AppState>,
    _caller: VerifiedCaller,
    _sql_log: Arc<SqlExecutionLog>,
) -> Result<AdminSummaryDto, SecureError> {{
    let guard = state.records.lock().map_err(|_| SecureError::Internal)?;
    Ok(AdminSummaryDto {{
        total_records: guard.len(),
    }})
}}
"#
    );
    std::fs::write(out_dir.join("src/main.rs"), main_rs)?;
    Ok(())
}
