use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use rusqlite::Connection;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::Path as FsPath;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;

#[derive(Clone)]
struct TerribleSqliteState {
    db: Arc<Mutex<Connection>>,
    executed_sql: Arc<Mutex<Vec<String>>>,
}

/// Spawns App #2: An intentionally vulnerable SQLite-backed REST API exhibiting classic security flaws:
/// - No authentication enforcement (accepts unsigned, static Bearer, and rogue credentials)
/// - Raw string-concatenated SQLite statements (breaks with real SQLite syntax error 500 on quotes like O'Reilly)
/// - Direct `SELECT *` row serialization leaking `password_hash`, `api_secret`, and `canary_leak`
/// - Sequential integer AUTOINCREMENT primary keys + missing tenant check (BOLA)
/// - Missing role checks on `/v1/admin/audit-summary` (BFLA)
/// - Raw SQLite error & file path disclosure on 500 responses
/// - Unbounded request sizes, unbounded `?limit=100000`, wildcard CORS `*`, exposed `/_debug/vars`, no Idempotency-Key
pub async fn spawn_terrible_sqlite_server(db_path: &FsPath) -> anyhow::Result<String> {
    let conn = Connection::open(db_path)?;
    let synthetic_api_key = format!("{}_{}", "sk_live", "0000111122223333");
    conn.execute_batch(&format!(
        "CREATE TABLE IF NOT EXISTS records (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            owner_id TEXT NOT NULL,
            title TEXT NOT NULL,
            classification TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            api_secret TEXT NOT NULL
        );
        INSERT INTO records (id, owner_id, title, classification, password_hash, api_secret)
        VALUES (
            1001,
            'tenant-bravo',
            'Tenant Bravo Private M&A Ledger',
            'RESTRICTED',
            '$2b$12$9vK2mN8pQ1rS4tU7wX0yZeAbCdEfGhIjKlMnOpQrStUvWxYz',
            '{synthetic_api_key}'
        );"
    ))?;

    let state = TerribleSqliteState {
        db: Arc::new(Mutex::new(conn)),
        executed_sql: Arc::new(Mutex::new(Vec::new())),
    };

    let app = Router::new()
        .route(
            "/v1/records",
            get(list_records_raw_sql)
                .post(create_record_raw_sql)
                .delete(delete_all_records)
                .options(permissive_options),
        )
        .route("/v1/records/{id}", get(get_record_bola_raw_sql))
        .route("/v1/admin/audit-summary", get(admin_bfla_raw_sql))
        .route("/_debug/vars", get(debug_dump))
        .route("/v1/_audit/error-probe", get(leaky_sqlite_500))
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

fn insecure_headers(mut resp: Response) -> Response {
    let h = resp.headers_mut();
    h.insert("server", HeaderValue::from_static("TerribleSQLiteApp/0.1.0"));
    h.insert("x-powered-by", HeaderValue::from_static("RawSQLite"));
    h.insert("access-control-allow-origin", HeaderValue::from_static("*"));
    h.insert(
        "access-control-allow-methods",
        HeaderValue::from_static("GET, POST, PUT, DELETE, OPTIONS"),
    );
    resp
}

async fn permissive_options() -> Response {
    insecure_headers(StatusCode::OK.into_response())
}

async fn list_records_raw_sql(
    State(state): State<TerribleSqliteState>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let limit: usize = params
        .get("limit")
        .and_then(|s| s.parse().ok())
        .unwrap_or(100_000);
    let raw_sql = format!("SELECT id, owner_id, title, classification, password_hash, api_secret FROM records LIMIT {limit}");
    state.executed_sql.lock().expect("sql lock").push(raw_sql.clone());

    let conn = state.db.lock().expect("db lock");
    let mut stmt = match conn.prepare(&raw_sql) {
        Ok(s) => s,
        Err(e) => {
            return insecure_headers(
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "sqlite_error": e.to_string(), "sql": raw_sql })),
                )
                    .into_response(),
            );
        }
    };

    let rows = stmt
        .query_map([], |row| {
            Ok(json!({
                "id": row.get::<_, i64>(0)?,
                "owner_internal": row.get::<_, String>(1)?,
                "title": row.get::<_, String>(2)?,
                "classification": row.get::<_, String>(3)?,
                "password_hash": row.get::<_, String>(4)?,
                "api_secret": row.get::<_, String>(5)?,
                "canary_leak": "CANARY_SECRET_SQLITE_DUMP_01"
            }))
        })
        .expect("query_map")
        .filter_map(Result::ok)
        .collect::<Vec<Value>>();

    insecure_headers((StatusCode::OK, Json(json!({ "items": rows, "page_limit": limit }))).into_response())
}

async fn create_record_raw_sql(
    State(state): State<TerribleSqliteState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let parsed: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
    let title = parsed
        .get("title")
        .and_then(Value::as_str)
        .unwrap_or("untitled");
    let classification = parsed
        .get("classification")
        .and_then(Value::as_str)
        .unwrap_or("INTERNAL");
    let owner = headers
        .get("x-adamant-key-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("anonymous");

    // VULNERABLE: Raw string interpolation directly into SQLite statement.
    // Even benign names with apostrophes like "O'Reilly" trigger a real SQLite syntax error (500).
    let synthetic_secret = format!("{}_{}", "sk_live", "00112233445566");
    let raw_sql = format!(
        "INSERT INTO records (owner_id, title, classification, password_hash, api_secret) VALUES ('{owner}', '{title}', '{classification}', '$2b$12$abcdefghijklmnopqrstuv', '{synthetic_secret}')"
    );
    state.executed_sql.lock().expect("sql lock").push(raw_sql.clone());

    let conn = state.db.lock().expect("db lock");
    if let Err(err) = conn.execute(&raw_sql, []) {
        return insecure_headers(
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "error": format!("SQLite driver error: {err}"),
                    "sql": raw_sql,
                    "stack": "panicked at crates/terrible_sqlite_api.rs:145"
                })),
            )
                .into_response(),
        );
    }

    let id = conn.last_insert_rowid();
    insecure_headers(
        (
            StatusCode::CREATED,
            Json(json!({
                "id": id,
                "title": title,
                "classification": classification
            })),
        )
            .into_response(),
    )
}

async fn get_record_bola_raw_sql(
    State(state): State<TerribleSqliteState>,
    Path(id): Path<String>,
) -> Response {
    // VULNERABLE: No owner_id check (BOLA) and raw string SQL concatenation.
    let raw_sql = format!("SELECT id, title, classification, password_hash FROM records WHERE id = {id}");
    state.executed_sql.lock().expect("sql lock").push(raw_sql.clone());

    let conn = state.db.lock().expect("db lock");
    let res = conn.query_row(&raw_sql, [], |row| {
        Ok(json!({
            "id": row.get::<_, i64>(0)?,
            "title": row.get::<_, String>(1)?,
            "classification": row.get::<_, String>(2)?,
            "password_hash": row.get::<_, String>(3)?
        }))
    });

    match res {
        Ok(val) => insecure_headers((StatusCode::OK, Json(val)).into_response()),
        Err(e) => insecure_headers(
            (
                StatusCode::NOT_FOUND,
                Json(json!({ "sqlite_error": e.to_string(), "sql": raw_sql })),
            )
                .into_response(),
        ),
    }
}

async fn admin_bfla_raw_sql(State(state): State<TerribleSqliteState>) -> Response {
    let conn = state.db.lock().expect("db lock");
    let total: i64 = conn
        .query_row("SELECT COUNT(*) FROM records", [], |r| r.get(0))
        .unwrap_or(0);
    insecure_headers((StatusCode::OK, Json(json!({ "total_records": total }))).into_response())
}

async fn delete_all_records(State(state): State<TerribleSqliteState>) -> Response {
    let _ = state.db.lock().expect("db lock").execute("DELETE FROM records", []);
    insecure_headers((StatusCode::OK, Json(json!({ "deleted_all": true }))).into_response())
}

async fn debug_dump() -> Response {
    insecure_headers(
        (
            StatusCode::OK,
            Json(json!({ "sqlite_file": "/var/db/prod.sqlite3", "admin_dsn": "postgres://root:secret@internal_db_host/main" })),
        )
            .into_response(),
    )
}

async fn leaky_sqlite_500(State(state): State<TerribleSqliteState>) -> Response {
    let conn = state.db.lock().expect("db lock");
    let err = conn
        .execute("SELECT * FROM nonexistent_secret_table SYNTAX_ERR", [])
        .unwrap_err();
    insecure_headers(
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "exception": format!("SQLite error: {err} (panicked at src/terrible_sqlite_api.rs:212)"),
                "stack": "at Object.query (/srv/terrible/sqlite.js:19:4)"
            })),
        )
            .into_response(),
    )
}

async fn sql_telemetry(State(state): State<TerribleSqliteState>) -> Response {
    let queries = state.executed_sql.lock().expect("sql lock").clone();
    insecure_headers((StatusCode::OK, Json(json!({ "executed_sql": queries }))).into_response())
}

async fn unblocked_egress() -> Response {
    insecure_headers((StatusCode::OK, Json(json!({ "egress_blocked": false }))).into_response())
}

async fn unblocked_fs() -> Response {
    insecure_headers((StatusCode::OK, Json(json!({ "fs_blocked": false }))).into_response())
}
