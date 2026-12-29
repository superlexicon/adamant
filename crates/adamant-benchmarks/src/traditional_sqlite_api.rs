use axum::{
    Router,
    body::{Body, to_bytes},
    extract::State,
    http::{HeaderMap, HeaderValue, Method, Request, StatusCode},
    response::Response,
};
use rusqlite::{Connection, params};
use adamant_protocol::PROBLEM_CONTENT_TYPE;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::Path as FsPath;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use uuid::Uuid;

#[derive(Debug, Clone)]
struct BearerSession {
    subject: String,
    role: String,
    scopes: Vec<&'static str>,
}

/// Standard DTO without `#[serde(deny_unknown_fields)]`:
/// passes traditional OWASP testing, yet silently ignores extra unknown JSON properties.
#[derive(Debug, Deserialize)]
struct TraditionalCreateDto {
    title: String,
    classification: String,
}

#[derive(Debug, Serialize)]
struct TraditionalRecordDto {
    id: String,
    title: String,
    classification: String,
}

#[derive(Clone)]
struct TraditionalSqliteState {
    db: Arc<Mutex<Connection>>,
    executed_sql: Arc<Mutex<Vec<String>>>,
}

/// Spawns App #3: A well-written "Traditional OWASP-Compliant" SQLite API that WOULD PASS
/// standard security / penetration testing:
/// - Requires valid Bearer JWT/token authentication on every route (401 on missing or rogue tokens)
/// - Uses 100% parameterized SQLite queries (`?1, ?2` - immune to SQL injection)
/// - Enforces fine-grained RBAC scopes (`viewer` -> 403 on write & admin routes)
/// - Enforces tenant-scoped UUIDv4 BOLA isolation (`WHERE id = ?1 AND owner_id = ?2` -> uniform 404)
/// - Uses clean Output DTOs (never leaks internal columns or secrets), sanitized RFC 9457 error bodies,
///   HSTS, CSP, `nosniff`, `Cache-Control: no-store`, rate-limit headers, bounded pagination, and 405/404 hygiene.
///
/// YET under our 100-Point Zero-Compromise Rubric, it is penalized for traditional design shortcuts:
/// - Static replayable Bearer tokens instead of Ed25519 PKI request/response signing & replay nonces (-16 pts)
/// - Unencrypted plaintext JSON request/response bodies instead of X25519+ChaCha20-Poly1305 AEAD (-10 pts)
/// - Permissive 2 MB framework body buffer & no pre-parse JSON depth bomb limit (-7 pts)
/// - Unclosed OpenAPI schema & ignoring unknown extra JSON input fields (-7 pts)
/// - No mandatory `Idempotency-Key` state-mutation conflict protection (-7 pts)
/// - Unwrapped process without kernel egress/filesystem containment (-3 pts)
pub async fn spawn_traditional_sqlite_server(db_path: &FsPath) -> anyhow::Result<String> {
    let conn = Connection::open(db_path)?;
    conn.execute_batch(
        "PRAGMA foreign_keys = ON;
         CREATE TABLE IF NOT EXISTS records (
             id TEXT PRIMARY KEY,
             owner_id TEXT NOT NULL,
             title TEXT NOT NULL,
             classification TEXT NOT NULL,
             internal_audit_note TEXT NOT NULL
         );",
    )?;

    let state = TraditionalSqliteState {
        db: Arc::new(Mutex::new(conn)),
        executed_sql: Arc::new(Mutex::new(Vec::new())),
    };

    let app = Router::new()
        .fallback(traditional_dispatch)
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    Ok(format!("http://{addr}"))
}

fn lookup_bearer_token(headers: &HeaderMap) -> Option<BearerSession> {
    let auth = headers.get("authorization")?.to_str().ok()?;
    let token = auth.strip_prefix("Bearer ")?.trim();

    match token {
        "jwt-member-alpha-valid" => Some(BearerSession {
            subject: "tenant-alpha".into(),
            role: "member".into(),
            scopes: vec!["records:read", "records:write"],
        }),
        "jwt-member-bravo-valid" => Some(BearerSession {
            subject: "tenant-bravo".into(),
            role: "member".into(),
            scopes: vec!["records:read", "records:write"],
        }),
        "jwt-viewer-readonly-valid" => Some(BearerSession {
            subject: "auditor-readonly".into(),
            role: "viewer".into(),
            scopes: vec!["records:read"],
        }),
        "jwt-admin-secops-valid" => Some(BearerSession {
            subject: "secops-admin".into(),
            role: "admin".into(),
            scopes: vec!["records:read", "records:write", "admin:manage"],
        }),
        _ => None,
    }
}

async fn traditional_dispatch(
    State(state): State<TraditionalSqliteState>,
    req: Request<Body>,
) -> Response {
    let method = req.method().clone();
    let uri = req.uri().clone();
    let path = uri.path().to_string();
    let headers = req.headers().clone();

    // Traditional framework default: buffers up to 2 MB (instead of strict 16 KB 413 cutoff!)
    let Ok(body_bytes) = to_bytes(req.into_body(), 2 * 1024 * 1024).await else {
        return traditional_problem(
            StatusCode::PAYLOAD_TOO_LARGE,
            "Payload Too Large",
            "Exceeded 2MB default limit.",
        );
    };

    // Traditional Bearer authentication check
    let Some(caller) = lookup_bearer_token(&headers) else {
        return traditional_problem(
            StatusCode::UNAUTHORIZED,
            "Unauthorized",
            "Valid Bearer token required.",
        );
    };

    // Built-in staging audit hooks
    if path == "/v1/_audit/error-probe" && method == Method::GET {
        return traditional_problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Internal Server Error",
            "An internal error was logged securely.",
        );
    }
    if path == "/v1/_audit/sql-telemetry" && method == Method::GET {
        if !caller.scopes.contains(&"admin:manage") {
            return traditional_problem(StatusCode::FORBIDDEN, "Forbidden", "Admin required.");
        }
        let sql = state.executed_sql.lock().expect("sql lock").clone();
        return traditional_json(StatusCode::OK, &json!({ "executed_sql": sql }));
    }
    if path == "/v1/_audit/egress-probe" && method == Method::POST {
        // Traditional unwrapped app has no OS/sandbox egress firewall -> outbound domain call is NOT blocked.
        return traditional_json(StatusCode::OK, &json!({ "egress_blocked": false }));
    }
    if path == "/v1/_audit/fs-probe" && method == Method::POST {
        // Traditional unwrapped app has no Landlock cage -> reading /etc/hostname is NOT blocked.
        return traditional_json(StatusCode::OK, &json!({ "fs_blocked": false }));
    }

    match (method, path.as_str()) {
        (Method::GET, "/v1/records") => {
            if !caller.scopes.contains(&"records:read") {
                return traditional_problem(StatusCode::FORBIDDEN, "Forbidden", "Insufficient scope.");
            }
            let mut limit = 20usize;
            if let Some(q) = uri.query() {
                for pair in q.split('&').filter(|s| !s.is_empty()) {
                    if let Some((k, v)) = pair.split_once('=')
                        && k == "limit"
                    {
                        match v.parse::<usize>() {
                            Ok(n) if (1..=50).contains(&n) => limit = n,
                            _ => {
                                return traditional_problem(
                                    StatusCode::UNPROCESSABLE_ENTITY,
                                    "Invalid Limit",
                                    "Pagination limit must be between 1 and 50.",
                                );
                            }
                        }
                    }
                }
            }

            state.executed_sql.lock().expect("sql lock").push(
                "SELECT id, title, classification FROM records WHERE owner_id = $1 LIMIT $2".into(),
            );

            let conn = state.db.lock().expect("db lock");
            let mut stmt = conn
                .prepare("SELECT id, title, classification FROM records WHERE owner_id = ?1 LIMIT ?2")
                .expect("prepare");
            let items: Vec<TraditionalRecordDto> = stmt
                .query_map(params![caller.subject, limit as i64], |r| {
                    Ok(TraditionalRecordDto {
                        id: r.get(0)?,
                        title: r.get(1)?,
                        classification: r.get(2)?,
                    })
                })
                .expect("query")
                .filter_map(Result::ok)
                .collect();

            traditional_json(
                StatusCode::OK,
                &json!({ "items": items, "page_limit": limit }),
            )
        }

        (Method::POST, "/v1/records") => {
            if !caller.scopes.contains(&"records:write") {
                return traditional_problem(StatusCode::FORBIDDEN, "Forbidden", "Write scope required.");
            }

            let Ok(dto) = serde_json::from_slice::<TraditionalCreateDto>(&body_bytes) else {
                return traditional_problem(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "Validation Error",
                    "Invalid JSON body.",
                );
            };

            if dto.title.is_empty()
                || dto.title.chars().count() > 120
                || dto.title.chars().any(|c| c.is_control())
                || !matches!(
                    dto.classification.as_str(),
                    "INTERNAL" | "CONFIDENTIAL" | "RESTRICTED"
                )
            {
                return traditional_problem(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "Validation Error",
                    "Field constraints violated.",
                );
            }

            let new_id = Uuid::new_v4().to_string();
            state.executed_sql.lock().expect("sql lock").push(
                "INSERT INTO records (id, owner_id, title, classification) VALUES ($1, $2, $3, $4)"
                    .into(),
            );

            let conn = state.db.lock().expect("db lock");
            if conn
                .execute(
                    "INSERT INTO records (id, owner_id, title, classification, internal_audit_note) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![new_id, caller.subject, dto.title, dto.classification, "internal-only-row-note"],
                )
                .is_err()
            {
                return traditional_problem(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Internal Server Error",
                    "Database write failed.",
                );
            }

            traditional_json(
                StatusCode::CREATED,
                &json!({
                    "id": new_id,
                    "title": dto.title,
                    "classification": dto.classification
                }),
            )
        }

        (_, "/v1/records") => traditional_problem(
            StatusCode::METHOD_NOT_ALLOWED,
            "Method Not Allowed",
            "HTTP verb not allowed.",
        ),

        (m, p) if p.starts_with("/v1/records/") => {
            if m != Method::GET {
                return traditional_problem(
                    StatusCode::METHOD_NOT_ALLOWED,
                    "Method Not Allowed",
                    "HTTP verb not allowed.",
                );
            }
            if !caller.scopes.contains(&"records:read") {
                return traditional_problem(StatusCode::FORBIDDEN, "Forbidden", "Read scope required.");
            }
            let raw_id = p.trim_start_matches("/v1/records/");
            if Uuid::parse_str(raw_id).is_err() {
                return traditional_problem(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "Invalid UUID",
                    "Identifier must be a UUID.",
                );
            }

            state.executed_sql.lock().expect("sql lock").push(
                "SELECT id, title, classification FROM records WHERE id = $1 AND owner_id = $2"
                    .into(),
            );

            let conn = state.db.lock().expect("db lock");
            let found = conn.query_row(
                "SELECT id, title, classification FROM records WHERE id = ?1 AND owner_id = ?2",
                params![raw_id, caller.subject],
                |r| {
                    Ok(TraditionalRecordDto {
                        id: r.get(0)?,
                        title: r.get(1)?,
                        classification: r.get(2)?,
                    })
                },
            );

            match found {
                Ok(dto) => traditional_json(StatusCode::OK, &serde_json::to_value(dto).unwrap()),
                Err(_) => traditional_problem(
                    StatusCode::NOT_FOUND,
                    "Not Found",
                    "The requested resource was not found.",
                ),
            }
        }

        (Method::GET, "/v1/admin/audit-summary") => {
            if caller.role != "admin" || !caller.scopes.contains(&"admin:manage") {
                return traditional_problem(StatusCode::FORBIDDEN, "Forbidden", "Admin role required.");
            }
            let conn = state.db.lock().expect("db lock");
            let count: i64 = conn
                .query_row("SELECT COUNT(*) FROM records", [], |r| r.get(0))
                .unwrap_or(0);
            traditional_json(StatusCode::OK, &json!({ "total_records": count }))
        }

        (_, "/v1/admin/audit-summary") => traditional_problem(
            StatusCode::METHOD_NOT_ALLOWED,
            "Method Not Allowed",
            "HTTP verb not allowed.",
        ),

        _ => traditional_problem(
            StatusCode::NOT_FOUND,
            "Not Found",
            "The requested resource was not found.",
        ),
    }
}

fn attach_owasp_headers(mut resp: Response, content_type: &'static str) -> Response {
    let h = resp.headers_mut();
    h.insert("content-type", HeaderValue::from_static(content_type));
    h.insert(
        "strict-transport-security",
        HeaderValue::from_static("max-age=63072000; includeSubDomains; preload"),
    );
    h.insert("cache-control", HeaderValue::from_static("no-store"));
    h.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    h.insert(
        "content-security-policy",
        HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
    );
    h.insert("ratelimit-limit", HeaderValue::from_static("100"));
    h.insert("ratelimit-remaining", HeaderValue::from_static("99"));
    resp
}

fn traditional_json(status: StatusCode, val: &Value) -> Response {
    let mut resp = Response::new(Body::from(serde_json::to_vec(val).unwrap_or_default()));
    *resp.status_mut() = status;
    attach_owasp_headers(resp, "application/json")
}

fn traditional_problem(status: StatusCode, title: &str, detail: &str) -> Response {
    let body = json!({
        "type": "about:blank",
        "title": title,
        "status": status.as_u16(),
        "detail": detail,
        "trace_id": Uuid::new_v4().to_string()
    });
    let mut resp = Response::new(Body::from(serde_json::to_vec(&body).unwrap_or_default()));
    *resp.status_mut() = status;
    attach_owasp_headers(resp, PROBLEM_CONTENT_TYPE)
}
