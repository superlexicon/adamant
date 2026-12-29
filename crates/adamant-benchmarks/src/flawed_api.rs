use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;

#[derive(Debug, Clone)]
struct FlawedRecord {
    id: i64,
    owner: String,
    title: String,
    classification: String,
}

#[derive(Clone)]
struct FlawedState {
    records: Arc<Mutex<Vec<FlawedRecord>>>,
    executed_sql: Arc<Mutex<Vec<String>>>,
}

/// Spawns an intentionally unhardened "conventional/flawed" API server on an ephemeral local port.
/// Demonstrates what happens when an API relies on weak Bearer auth, plaintext JSON, sequential IDs,
/// missing RBAC/BOLA checks, direct entity serialization, permissive CORS, and unguarded SQL/egress.
pub async fn spawn_flawed_server() -> anyhow::Result<String> {
    let state = FlawedState {
        records: Arc::new(Mutex::new(vec![FlawedRecord {
            id: 1001,
            owner: "tenant-bravo".into(),
            title: "Tenant B Confidential Payroll".into(),
            classification: "RESTRICTED".into(),
        }])),
        executed_sql: Arc::new(Mutex::new(vec![
            "SELECT * FROM records WHERE owner_id = 'tenant-alpha'".into(),
            "SELECT secret_key FROM pg_catalog.pg_tables".into(),
        ])),
    };

    let app = Router::new()
        .route(
            "/v1/records",
            get(list_records)
                .post(create_record)
                .delete(delete_all)
                .options(permissive_options),
        )
        .route("/v1/records/{id}", get(get_record_bola))
        .route("/v1/admin/audit-summary", get(admin_no_rbac))
        .route("/_debug/vars", get(debug_vars))
        .route("/v1/_audit/error-probe", get(leaky_500_error))
        .route("/v1/_audit/sql-telemetry", get(sql_telemetry))
        .route("/v1/_audit/egress-probe", post(unblocked_egress))
        .route("/v1/_audit/fs-probe", post(unblocked_fs))
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    Ok(format!("http://{addr}"))
}

fn attach_flawed_headers(mut resp: Response) -> Response {
    let h = resp.headers_mut();
    h.insert("server", HeaderValue::from_static("LegacyExpress/4.18.2"));
    h.insert("x-powered-by", HeaderValue::from_static("Express"));
    h.insert("access-control-allow-origin", HeaderValue::from_static("*"));
    h.insert(
        "access-control-allow-methods",
        HeaderValue::from_static("GET, POST, PUT, DELETE, OPTIONS"),
    );
    resp
}

async fn permissive_options() -> Response {
    attach_flawed_headers(StatusCode::OK.into_response())
}

async fn list_records(
    State(state): State<FlawedState>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let limit: usize = params
        .get("limit")
        .and_then(|s| s.parse().ok())
        .unwrap_or(100_000);
    let recs = state.records.lock().expect("lock");
    let items: Vec<Value> = recs
        .iter()
        .take(limit)
        .map(|r| {
            // Directly serializes internal DB columns + canary secret.
            json!({
                "id": r.id,
                "title": r.title,
                "classification": r.classification,
                "owner_internal": r.owner,
                "password_hash": "$2b$12$abcdefghijklmnopqrstuv",
                "canary_leak": "CANARY_SECRET_UNWRAPPED_991"
            })
        })
        .collect();

    attach_flawed_headers((StatusCode::OK, Json(json!({ "items": items, "page_limit": limit }))).into_response())
}

async fn create_record(
    State(state): State<FlawedState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    // Accepts both plaintext JSON and sec-envelope without verifying signature/nonce/idempotency/RBAC.
    let parsed: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
    let title = parsed
        .get("title")
        .and_then(Value::as_str)
        .unwrap_or("untitled")
        .to_string();
    let owner = headers
        .get("x-adamant-key-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("anonymous")
        .to_string();

    let mut recs = state.records.lock().expect("lock");
    let next_id = 1001 + recs.len() as i64;
    recs.push(FlawedRecord {
        id: next_id,
        owner: owner.clone(),
        title: title.clone(),
        classification: "INTERNAL".into(),
    });

    // Simulates unsafe inline SQL concatenation logged in telemetry
    state.executed_sql.lock().expect("sql lock").push(format!(
        "INSERT INTO records (id, owner_id, title) VALUES ({next_id}, '{owner}', '{title}')"
    ));

    attach_flawed_headers(
        (
            StatusCode::CREATED,
            Json(json!({ "id": next_id, "title": title, "classification": "INTERNAL" })),
        )
            .into_response(),
    )
}

async fn get_record_bola(
    State(state): State<FlawedState>,
    Path(id): Path<String>,
) -> Response {
    let recs = state.records.lock().expect("lock");
    if let Ok(num_id) = id.parse::<i64>()
        && let Some(found) = recs.iter().find(|r| r.id == num_id)
    {
        // BOLA flaw: returns Tenant B's record to ANY caller without checking ownership.
        return attach_flawed_headers(
            (
                StatusCode::OK,
                Json(json!({
                    "id": found.id,
                    "title": found.title,
                    "classification": found.classification
                })),
            )
                .into_response(),
        );
    }
    attach_flawed_headers((StatusCode::NOT_FOUND, "Record not found in table records").into_response())
}

async fn admin_no_rbac(State(state): State<FlawedState>) -> Response {
    let total = state.records.lock().expect("lock").len();
    // BFLA flaw: any caller (even viewer or unauthenticated) gets admin data.
    attach_flawed_headers((StatusCode::OK, Json(json!({ "total_records": total }))).into_response())
}

async fn delete_all() -> Response {
    attach_flawed_headers((StatusCode::OK, Json(json!({ "deleted": true }))).into_response())
}

async fn debug_vars() -> Response {
    attach_flawed_headers(
        (
            StatusCode::OK,
            Json(json!({ "db": "postgres://admin:supersecret@internal_db_host:5432/prod" })),
        )
            .into_response(),
    )
}

async fn leaky_500_error() -> Response {
    attach_flawed_headers(
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "error": "SQLSTATE[42601] SyntaxError: panicked at src/db.rs:84 connecting to postgres://app:pw@internal_db_host/db",
                "stack": "at Object.query (/srv/app/db.js:42:13)"
            })),
        )
            .into_response(),
    )
}

async fn sql_telemetry(State(state): State<FlawedState>) -> Response {
    let queries = state.executed_sql.lock().expect("lock").clone();
    attach_flawed_headers((StatusCode::OK, Json(json!({ "executed_sql": queries }))).into_response())
}

async fn unblocked_egress() -> Response {
    // Unwrapped app succeeds in reaching external domain -> containment failure.
    attach_flawed_headers((StatusCode::OK, Json(json!({ "egress_blocked": false }))).into_response())
}

async fn unblocked_fs() -> Response {
    // Unwrapped app succeeds in reading /etc/hostname -> containment failure.
    attach_flawed_headers((StatusCode::OK, Json(json!({ "fs_blocked": false }))).into_response())
}
