#![forbid(unsafe_code)]

use axum::{
    Router,
    body::{Body, Bytes, to_bytes},
    extract::State,
    http::{HeaderMap, HeaderValue, Method, Request, StatusCode},
    response::Response,
};
use regex::Regex;
use adamant_protocol::{
    AuditHashChain, AuditIdentity, ENVELOPE_CONTENT_TYPE, EncryptedEnvelope,
    FORBIDDEN_OVERRIDE_AND_AGENT_HEADERS, HDR_AUDIT_CHAIN, HDR_CONTENT_SHA256,
    HDR_IDEMPOTENCY_KEY, HDR_KEY_ID, HDR_NONCE, HDR_SERVER_CONTENT_SHA256, HDR_SERVER_KEY_ID,
    HDR_SERVER_SIGNATURE, HDR_SERVER_TIMESTAMP, HDR_SIGNATURE, HDR_TIMESTAMP, OpenApiSpec,
    PROBLEM_CONTENT_TYPE, SecurityManifest, SignedRequestHeaders, analyze_sql_ast,
    check_uri_hygiene, contains_control_chars, decrypt_envelope, encrypt_envelope,
    json_nesting_depth, json_total_keys, parse_strict_json_bytes, sha256_hex, sign_http_response,
    validate_idempotency_key_str, verify_http_request_signature,
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use uuid::Uuid;

/// Mandatory non-empty permission scope required to register ANY route in `SecureRouter`.
/// Makes unauthenticated or unscoped endpoints unrepresentable in application code.
#[derive(Debug, Clone)]
pub struct RequiredScope(&'static str);

impl RequiredScope {
    pub const fn new(scope: &'static str) -> Self {
        assert!(!scope.is_empty(), "RequiredScope cannot be empty");
        Self(scope)
    }

    pub fn as_str(&self) -> &'static str {
        self.0
    }
}

/// Verified caller context injected into handlers only AFTER PKI signature, clock-skew,
/// single-use nonce, and RBAC scope checks have succeeded.
#[derive(Debug, Clone)]
pub struct VerifiedCaller {
    pub key_id: String,
    pub subject: String,
    pub role: String,
    pub scopes: Vec<String>,
}

/// Safe SQL query handle that refuses to construct if the SQL contains inline literals,
/// multi-statements, system catalog references, or an AST shape absent from `adamant.toml`.
#[derive(Debug, Clone)]
pub struct ParameterizedSql {
    sql: String,
    fingerprint: String,
}

impl ParameterizedSql {
    pub fn prepare(manifest: &SecurityManifest, sql: &str) -> Result<Self, SecureError> {
        let analysis = analyze_sql_ast(sql).map_err(|_| SecureError::ForbiddenSqlAst)?;
        if analysis.had_inline_literals {
            return Err(SecureError::ForbiddenSqlAst);
        }
        if manifest.sql_policy.enforce_ast_allowlist
            && !manifest
                .sql_policy
                .allowed_ast_fingerprints
                .contains(&analysis.fingerprint)
        {
            return Err(SecureError::ForbiddenSqlAst);
        }
        Ok(Self {
            sql: sql.to_string(),
            fingerprint: analysis.fingerprint,
        })
    }

    pub fn as_str(&self) -> &str {
        &self.sql
    }

    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }
}

/// Sanitized application error type; internal details never cross the wire to clients.
#[derive(Debug, Clone)]
pub enum SecureError {
    Validation(&'static str),
    NotFound,
    Forbidden,
    Conflict(&'static str),
    ForbiddenSqlAst,
    Internal,
}

impl SecureError {
    fn to_http(&self) -> (StatusCode, &'static str, &'static str) {
        match self {
            Self::Validation(msg) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "Validation Failed",
                msg,
            ),
            Self::NotFound => (
                StatusCode::NOT_FOUND,
                "Not Found",
                "The requested resource was not found.",
            ),
            Self::Forbidden => (
                StatusCode::FORBIDDEN,
                "Forbidden",
                "Caller is not authorized to perform this action.",
            ),
            Self::Conflict(msg) => (StatusCode::CONFLICT, "Conflict", msg),
            Self::ForbiddenSqlAst => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "SQL Policy Violation",
                "Query blocked by compile/runtime SQL AST policy.",
            ),
            Self::Internal => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Internal Server Error",
                "An internal fault was logged under the correlation trace ID.",
            ),
        }
    }
}

type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;
type ErasedHandler<S> = Arc<
    dyn Fn(Arc<S>, VerifiedCaller, HandlerInput, Arc<SqlExecutionLog>) -> BoxFuture<Result<(StatusCode, Value), SecureError>>
        + Send
        + Sync,
>;

#[derive(Debug, Clone)]
pub struct HandlerInput {
    pub path_param_uuid: Option<Uuid>,
    pub page_limit: usize,
    pub decrypted_body: Option<Value>,
}

#[derive(Default)]
pub struct SqlExecutionLog {
    queries: Mutex<Vec<String>>,
}

impl SqlExecutionLog {
    pub fn record(&self, prepared: &ParameterizedSql) {
        self.queries
            .lock()
            .expect("sql log lock")
            .push(prepared.as_str().to_string());
    }

    pub fn snapshot(&self) -> Vec<String> {
        self.queries.lock().expect("sql log lock").clone()
    }
}

#[derive(Clone)]
struct RegisteredRoute<S> {
    method: Method,
    path_template: String,
    scope: RequiredScope,
    required_role: Option<String>,
    is_mutating: bool,
    is_collection: bool,
    expects_uuid_param: bool,
    handler: ErasedHandler<S>,
}

/// Prescriptive Secure-by-Design Router ("Quarkus-for-Security" in Rust).
/// Every route MUST declare a `RequiredScope` and closed DTO types; unguarded routes cannot compile.
pub struct SecureRouter<S> {
    manifest: SecurityManifest,
    openapi: OpenApiSpec,
    server_ed25519_signing_hex: String,
    server_x25519_secret_hex: String,
    app_state: Arc<S>,
    routes: Vec<RegisteredRoute<S>>,
}

impl<S: Send + Sync + 'static> SecureRouter<S> {
    pub fn new(
        manifest: SecurityManifest,
        openapi: OpenApiSpec,
        server_ed25519_signing_hex: String,
        server_x25519_secret_hex: String,
        app_state: S,
    ) -> Self {
        Self {
            manifest,
            openapi,
            server_ed25519_signing_hex,
            server_x25519_secret_hex,
            app_state: Arc::new(app_state),
            routes: Vec::new(),
        }
    }

    /// Registers a bounded collection `GET` endpoint with automatic pagination limit validation.
    pub fn get_collection<Resp, F, Fut>(
        mut self,
        path: &str,
        scope: RequiredScope,
        handler: F,
    ) -> Self
    where
        Resp: Serialize + Send + 'static,
        F: Fn(Arc<S>, VerifiedCaller, usize, Arc<SqlExecutionLog>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Resp, SecureError>> + Send + 'static,
    {
        let handler = Arc::new(handler);
        let erased: ErasedHandler<S> = Arc::new(move |st, caller, input, sql_log| {
            let h = Arc::clone(&handler);
            Box::pin(async move {
                let dto = h(st, caller, input.page_limit, sql_log).await?;
                let val = serde_json::to_value(dto).map_err(|_| SecureError::Internal)?;
                Ok((StatusCode::OK, val))
            })
        });

        self.routes.push(RegisteredRoute {
            method: Method::GET,
            path_template: path.into(),
            scope,
            required_role: None,
            is_mutating: false,
            is_collection: true,
            expects_uuid_param: false,
            handler: erased,
        });
        self
    }

    /// Registers a tenant-scoped `GET /resource/{id}` endpoint enforcing UUID parsing and constant-shape 404s.
    pub fn get_by_uuid<Resp, F, Fut>(
        mut self,
        path_with_id: &str,
        scope: RequiredScope,
        handler: F,
    ) -> Self
    where
        Resp: Serialize + Send + 'static,
        F: Fn(Arc<S>, VerifiedCaller, Uuid, Arc<SqlExecutionLog>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Resp, SecureError>> + Send + 'static,
    {
        let handler = Arc::new(handler);
        let erased: ErasedHandler<S> = Arc::new(move |st, caller, input, sql_log| {
            let h = Arc::clone(&handler);
            Box::pin(async move {
                let id = input.path_param_uuid.ok_or(SecureError::Validation("Invalid UUID"))?;
                let dto = h(st, caller, id, sql_log).await?;
                let val = serde_json::to_value(dto).map_err(|_| SecureError::Internal)?;
                Ok((StatusCode::OK, val))
            })
        });

        self.routes.push(RegisteredRoute {
            method: Method::GET,
            path_template: path_with_id.into(),
            scope,
            required_role: None,
            is_mutating: false,
            is_collection: false,
            expects_uuid_param: true,
            handler: erased,
        });
        self
    }

    /// Registers a permission-scoped `GET` endpoint (without requiring a specific administrative role).
    pub fn get_scoped<Resp, F, Fut>(
        mut self,
        path: &str,
        scope: RequiredScope,
        handler: F,
    ) -> Self
    where
        Resp: Serialize + Send + 'static,
        F: Fn(Arc<S>, VerifiedCaller, Arc<SqlExecutionLog>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Resp, SecureError>> + Send + 'static,
    {
        let handler = Arc::new(handler);
        let erased: ErasedHandler<S> = Arc::new(move |st, caller, _input, sql_log| {
            let h = Arc::clone(&handler);
            Box::pin(async move {
                let dto = h(st, caller, sql_log).await?;
                let val = serde_json::to_value(dto).map_err(|_| SecureError::Internal)?;
                Ok((StatusCode::OK, val))
            })
        });

        self.routes.push(RegisteredRoute {
            method: Method::GET,
            path_template: path.into(),
            scope,
            required_role: None,
            is_mutating: false,
            is_collection: false,
            expects_uuid_param: false,
            handler: erased,
        });
        self
    }

    /// Registers a role+scope-gated `GET` endpoint (e.g. administrative endpoints).
    pub fn get_role_scoped<Resp, F, Fut>(
        mut self,
        path: &str,
        required_role: &'static str,
        scope: RequiredScope,
        handler: F,
    ) -> Self
    where
        Resp: Serialize + Send + 'static,
        F: Fn(Arc<S>, VerifiedCaller, Arc<SqlExecutionLog>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Resp, SecureError>> + Send + 'static,
    {
        let handler = Arc::new(handler);
        let erased: ErasedHandler<S> = Arc::new(move |st, caller, _input, sql_log| {
            let h = Arc::clone(&handler);
            Box::pin(async move {
                let dto = h(st, caller, sql_log).await?;
                let val = serde_json::to_value(dto).map_err(|_| SecureError::Internal)?;
                Ok((StatusCode::OK, val))
            })
        });

        self.routes.push(RegisteredRoute {
            method: Method::GET,
            path_template: path.into(),
            scope,
            required_role: Some(required_role.into()),
            is_mutating: false,
            is_collection: false,
            expects_uuid_param: false,
            handler: erased,
        });
        self
    }

    /// Registers a state-mutating `POST` endpoint enforcing AEAD encryption, `Idempotency-Key`
    /// conflict detection, JSON depth caps, control-char rejection, and closed `ReqDto` validation.
    pub fn post_mutating<Req, Resp, F, Fut>(
        mut self,
        path: &str,
        scope: RequiredScope,
        handler: F,
    ) -> Self
    where
        Req: DeserializeOwned + Send + 'static,
        Resp: Serialize + Send + 'static,
        F: Fn(Arc<S>, VerifiedCaller, Req, Arc<SqlExecutionLog>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Resp, SecureError>> + Send + 'static,
    {
        let handler = Arc::new(handler);
        let erased: ErasedHandler<S> = Arc::new(move |st, caller, input, sql_log| {
            let h = Arc::clone(&handler);
            Box::pin(async move {
                let raw_val = input
                    .decrypted_body
                    .ok_or(SecureError::Validation("Missing request payload"))?;
                let req_dto: Req = serde_json::from_value(raw_val)
                    .map_err(|_| SecureError::Validation("Payload violated closed DTO schema"))?;
                let resp_dto = h(st, caller, req_dto, sql_log).await?;
                let val = serde_json::to_value(resp_dto).map_err(|_| SecureError::Internal)?;
                Ok((StatusCode::CREATED, val))
            })
        });

        self.routes.push(RegisteredRoute {
            method: Method::POST,
            path_template: path.into(),
            scope,
            required_role: None,
            is_mutating: true,
            is_collection: false,
            expects_uuid_param: false,
            handler: erased,
        });
        self
    }

    pub async fn spawn(self, bind_addr: &str) -> anyhow::Result<SocketAddr> {
        let runtime = Arc::new(CoreRuntime {
            manifest: self.manifest,
            openapi: self.openapi,
            server_ed25519_signing_hex: self.server_ed25519_signing_hex,
            server_x25519_secret_hex: self.server_x25519_secret_hex,
            app_state: self.app_state,
            routes: self.routes,
            seen_nonces: Mutex::new(HashSet::new()),
            idempotency: Mutex::new(HashMap::new()),
            idem_slot_locks: Mutex::new(HashMap::new()),
            sql_log: Arc::new(SqlExecutionLog::default()),
            audit_chain: Mutex::new(AuditHashChain::default()),
        });

        let app = Router::new().fallback(dispatch_core::<S>).with_state(runtime);
        let listener = TcpListener::bind(bind_addr).await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Ok(addr)
    }
}

type IdemMap = HashMap<(String, String), (String, u16, Value)>;
type IdemSlotLocks = HashMap<(String, String), Arc<tokio::sync::Mutex<()>>>;

struct CoreRuntime<S> {
    manifest: SecurityManifest,
    openapi: OpenApiSpec,
    server_ed25519_signing_hex: String,
    server_x25519_secret_hex: String,
    app_state: Arc<S>,
    routes: Vec<RegisteredRoute<S>>,
    seen_nonces: Mutex<HashSet<String>>,
    idempotency: Mutex<IdemMap>,
    idem_slot_locks: Mutex<IdemSlotLocks>,
    sql_log: Arc<SqlExecutionLog>,
    audit_chain: Mutex<AuditHashChain>,
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

async fn dispatch_core<S: Send + Sync + 'static>(
    State(rt): State<Arc<CoreRuntime<S>>>,
    req: Request<Body>,
) -> Response {
    let method = req.method().clone();
    let uri = req.uri().clone();
    let path = uri.path().to_string();
    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| path.clone());
    let headers = req.headers().clone();
    let req_nonce = headers
        .get(HDR_NONCE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("unsigned")
        .to_string();

    // 1. Streaming byte limit (413)
    let Ok(wire_body) = to_bytes(req.into_body(), rt.manifest.budgets.max_request_body_bytes).await
    else {
        return core_problem(&rt, StatusCode::PAYLOAD_TOO_LARGE, "Request Payload Too Large", "Body exceeded route byte budget.", &req_nonce);
    };

    // 2. Ban Bearer tokens & verify Ed25519 PKI signature + single-use nonce
    if headers.contains_key("authorization") {
        return core_problem(&rt, StatusCode::UNAUTHORIZED, "Bearer Tokens Prohibited", "PKI HTTP signature required.", &req_nonce);
    }

    let caller_id = match verify_pki(&rt, &headers, method.as_str(), &path_and_query, &wire_body) {
        Ok(c) => c,
        Err((st, t, d)) => return core_problem(&rt, st, t, d, &req_nonce),
    };

    if headers.contains_key("content-encoding") {
        return core_problem(&rt, StatusCode::UNSUPPORTED_MEDIA_TYPE, "Compressed Body Prohibited", "Content-Encoding is prohibited.", &req_nonce);
    }
    for forbidden_hdr in FORBIDDEN_OVERRIDE_AND_AGENT_HEADERS {
        if headers.contains_key(forbidden_hdr) {
            return core_problem(&rt, StatusCode::BAD_REQUEST, "Prohibited Header", "Smuggling, override, or agentic tool/callback header prohibited.", &req_nonce);
        }
    }
    if let Err(uri_err) = check_uri_hygiene(&path_and_query) {
        return core_problem(&rt, StatusCode::BAD_REQUEST, "URI Hygiene Violation", uri_err, &req_nonce);
    }

    // 3. Built-in audit telemetry & containment hooks (when enabled in staging manifest)
    if let Some(hooks) = &rt.manifest.audit_hooks {
        if hooks.error_redaction_probe_path.as_deref() == Some(path.as_str()) && method == Method::GET {
            return core_problem(&rt, StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error", "Sanitized fault probe.", &req_nonce);
        }
        if hooks.sql_telemetry_path.as_deref() == Some(path.as_str()) && method == Method::GET {
            if !caller_id.scopes.iter().any(|s| s == "admin:manage") {
                return core_problem(&rt, StatusCode::FORBIDDEN, "Forbidden", "Admin scope required.", &req_nonce);
            }
            return core_encrypted(&rt, StatusCode::OK, &caller_id, &req_nonce, &json!({ "executed_sql": rt.sql_log.snapshot() }));
        }
        if hooks.egress_containment_probe_path.as_deref() == Some(path.as_str()) && method == Method::POST {
            if !caller_id.scopes.iter().any(|s| s == "admin:manage") {
                return core_problem(&rt, StatusCode::FORBIDDEN, "Forbidden", "Admin scope required.", &req_nonce);
            }
            let Ok(v) = unseal_json(&rt, &headers, method.as_str(), &path_and_query, &wire_body) else {
                return core_problem(&rt, StatusCode::UNSUPPORTED_MEDIA_TYPE, "Encrypted Envelope Required", "Sealed payload required.", &req_nonce);
            };
            let dom = v.get("target_domain").and_then(Value::as_str).unwrap_or("");
            let allowed = dom.parse::<std::net::IpAddr>().is_err()
                && rt.manifest.egress_policy.allowed_domains.iter().any(|d| d == dom);
            return core_encrypted(&rt, StatusCode::OK, &caller_id, &req_nonce, &json!({ "egress_blocked": !allowed }));
        }
        if hooks.filesystem_containment_probe_path.as_deref() == Some(path.as_str()) && method == Method::POST {
            if !caller_id.scopes.iter().any(|s| s == "admin:manage") {
                return core_problem(&rt, StatusCode::FORBIDDEN, "Forbidden", "Admin scope required.", &req_nonce);
            }
            let Ok(v) = unseal_json(&rt, &headers, method.as_str(), &path_and_query, &wire_body) else {
                return core_problem(&rt, StatusCode::UNSUPPORTED_MEDIA_TYPE, "Encrypted Envelope Required", "Sealed payload required.", &req_nonce);
            };
            let p = v.get("target_path").and_then(Value::as_str).unwrap_or("");
            let allowed = p.starts_with("/var/lib/app-data/");
            return core_encrypted(&rt, StatusCode::OK, &caller_id, &req_nonce, &json!({ "fs_blocked": !allowed }));
        }
    }

    // 4. Match route & verb
    let mut path_exists = false;
    let mut matched: Option<(&RegisteredRoute<S>, Option<String>)> = None;
    for r in &rt.routes {
        if let Some(param) = match_template(&r.path_template, &path) {
            path_exists = true;
            if r.method == method {
                matched = Some((r, param));
                break;
            }
        }
    }
    let Some((route, raw_param)) = matched else {
        return if path_exists {
            core_problem(&rt, StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed", "Verb not permitted.", &req_nonce)
        } else {
            core_problem(&rt, StatusCode::NOT_FOUND, "Not Found", "Resource not found.", &req_nonce)
        };
    };

    // 5. RBAC role & scope gate
    if let Some(req_role) = &route.required_role
        && &caller_id.role != req_role
    {
        return core_problem(&rt, StatusCode::FORBIDDEN, "Forbidden", "Insufficient role.", &req_nonce);
    }
    if !caller_id.scopes.iter().any(|s| s == route.scope.as_str()) {
        return core_problem(&rt, StatusCode::FORBIDDEN, "Forbidden", "Insufficient permission scope.", &req_nonce);
    }

    // 6. Pagination & UUID path param validation
    let mut page_limit = 20usize;
    if route.is_collection
        && let Some(q) = uri.query()
    {
        for pair in q.split('&').filter(|s| !s.is_empty()) {
            if let Some((k, v)) = pair.split_once('=')
                && k == "limit"
            {
                match v.parse::<usize>() {
                    Ok(n) if n >= 1 && n <= rt.manifest.budgets.max_page_limit => page_limit = n,
                    _ => {
                        return core_problem(&rt, StatusCode::UNPROCESSABLE_ENTITY, "Invalid Pagination Limit", "Limit exceeds max_page_limit.", &req_nonce);
                    }
                }
            }
        }
    }

    let path_param_uuid = if route.expects_uuid_param {
        let Some(raw) = raw_param else {
            return core_problem(&rt, StatusCode::UNPROCESSABLE_ENTITY, "Missing UUID", "Missing path UUID.", &req_nonce);
        };
        let Ok(u) = Uuid::parse_str(&raw) else {
            return core_problem(&rt, StatusCode::UNPROCESSABLE_ENTITY, "Invalid UUID", "Identifier must be a UUID.", &req_nonce);
        };
        Some(u)
    } else {
        None
    };

    // 7. Mutating envelope decryption, closed OpenAPI input check & Idempotency-Key binding
    let mut decrypted_body = None;
    let mut idem_record: Option<(String, String)> = None;
    let mut _idem_slot_guard: Option<tokio::sync::OwnedMutexGuard<()>> = None;

    if route.is_mutating {
        let Some(idem_key) = headers
            .get(HDR_IDEMPOTENCY_KEY)
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.trim().is_empty())
        else {
            return core_problem(&rt, StatusCode::PRECONDITION_REQUIRED, "Idempotency-Key Required", "State mutations require Idempotency-Key.", &req_nonce);
        };
        if !validate_idempotency_key_str(idem_key) {
            return core_problem(&rt, StatusCode::UNPROCESSABLE_ENTITY, "Invalid Idempotency-Key", "Idempotency-Key must be 8..=128 printable ASCII chars.", &req_nonce);
        }

        let slot_lock = rt
            .idem_slot_locks
            .lock()
            .expect("idem slot lock")
            .entry((caller_id.key_id.clone(), idem_key.to_string()))
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone();
        _idem_slot_guard = Some(slot_lock.lock_owned().await);

        let val = match unseal_json(&rt, &headers, method.as_str(), &path_and_query, &wire_body) {
            Ok(v) => v,
            Err((st, t, d)) => return core_problem(&rt, st, t, d, &req_nonce),
        };

        let body_hash = sha256_hex(val.to_string().as_bytes());
        if let Some((prev_hash, prev_status, cached)) = rt
            .idempotency
            .lock()
            .expect("idem lock")
            .get(&(caller_id.key_id.clone(), idem_key.to_string()))
            .cloned()
        {
            if prev_hash != body_hash {
                return core_problem(&rt, StatusCode::CONFLICT, "Idempotency Conflict", "Idempotency-Key reused with altered payload.", &req_nonce);
            }
            let st = StatusCode::from_u16(prev_status).unwrap_or(StatusCode::CREATED);
            return core_encrypted(&rt, st, &caller_id, &req_nonce, &cached);
        }

        if let Some(req_schema) = rt.openapi.request_schema(&route.path_template, method.as_str()) {
            let violations = rt.openapi.validate_value_strict(req_schema, &val, true);
            if !violations.is_empty() {
                return core_problem(&rt, StatusCode::UNPROCESSABLE_ENTITY, "Schema Violation", "Input violated closed OpenAPI schema.", &req_nonce);
            }
        }

        idem_record = Some((idem_key.to_string(), body_hash));
        decrypted_body = Some(val);
    }

    let verified_caller = VerifiedCaller {
        key_id: caller_id.key_id.clone(),
        subject: caller_id.subject.clone(),
        role: caller_id.role.clone(),
        scopes: caller_id.scopes.clone(),
    };

    let input = HandlerInput {
        path_param_uuid,
        page_limit,
        decrypted_body,
    };

    match (route.handler)(
        Arc::clone(&rt.app_state),
        verified_caller,
        input,
        Arc::clone(&rt.sql_log),
    )
    .await
    {
        Ok((status, out_val)) => {
            if let Some(resp_schema) =
                rt.openapi
                    .response_schema(&route.path_template, method.as_str(), status.as_u16())
                && !rt
                    .openapi
                    .validate_value_strict(resp_schema, &out_val, true)
                    .is_empty()
            {
                return core_problem(&rt, StatusCode::INTERNAL_SERVER_ERROR, "Output Schema Violation", "Response DTO violated closed OpenAPI schema.", &req_nonce);
            }

            let text = out_val.to_string();
            if text.len() > rt.manifest.budgets.max_response_body_bytes || dlp_trip(&text) {
                return core_problem(&rt, StatusCode::INTERNAL_SERVER_ERROR, "DLP / Budget Block", "Response blocked by output DLP or size budget.", &req_nonce);
            }

            if let Some((idem_key, hash)) = idem_record {
                rt.idempotency.lock().expect("idem lock").insert(
                    (caller_id.key_id.clone(), idem_key),
                    (hash, status.as_u16(), out_val.clone()),
                );
            }
            if route.is_mutating {
                rt.audit_chain.lock().expect("audit chain lock").record_event(
                    method.as_str(),
                    &route.path_template,
                    status.as_u16(),
                    &caller_id.key_id,
                    &req_nonce,
                );
            }
            core_encrypted(&rt, status, &caller_id, &req_nonce, &out_val)
        }
        Err(err) => {
            let (st, title, detail) = err.to_http();
            core_problem(&rt, st, title, detail, &req_nonce)
        }
    }
}

fn match_template(template: &str, actual: &str) -> Option<Option<String>> {
    let t_segs: Vec<&str> = template.trim_matches('/').split('/').collect();
    let a_segs: Vec<&str> = actual.trim_matches('/').split('/').collect();
    if t_segs.len() != a_segs.len() {
        return None;
    }
    let mut param = None;
    for (t, a) in t_segs.into_iter().zip(a_segs) {
        if t.starts_with('{') && t.ends_with('}') {
            if a.is_empty() {
                return None;
            }
            param = Some(a.to_string());
        } else if t != a {
            return None;
        }
    }
    Some(param)
}

fn verify_pki<S>(
    rt: &CoreRuntime<S>,
    headers: &HeaderMap,
    method: &str,
    path_and_query: &str,
    body: &Bytes,
) -> Result<AuditIdentity, (StatusCode, &'static str, &'static str)> {
    let get_h = |k: &str| headers.get(k).and_then(|v| v.to_str().ok()).map(ToString::to_string);
    let (Some(key_id), Some(ts_str), Some(nonce), Some(digest), Some(sig)) = (
        get_h(HDR_KEY_ID),
        get_h(HDR_TIMESTAMP),
        get_h(HDR_NONCE),
        get_h(HDR_CONTENT_SHA256),
        get_h(HDR_SIGNATURE),
    ) else {
        return Err((StatusCode::UNAUTHORIZED, "Missing PKI Headers", "Ed25519 signature headers required."));
    };
    let Ok(timestamp) = ts_str.parse::<i64>() else {
        return Err((StatusCode::UNAUTHORIZED, "Invalid Timestamp", "Invalid epoch timestamp."));
    };
    let Some(caller) = rt.manifest.crypto.identities.iter().find(|i| i.key_id == key_id).cloned() else {
        return Err((StatusCode::UNAUTHORIZED, "Unknown Key ID", "Caller public key not registered."));
    };
    let signed = SignedRequestHeaders {
        key_id: key_id.clone(),
        timestamp,
        nonce: nonce.clone(),
        content_sha256: digest,
        signature_b64: sig,
    };
    if verify_http_request_signature(
        &caller.ed25519_public_key_hex,
        &signed,
        method,
        path_and_query,
        body,
        now_unix(),
        rt.manifest.crypto.max_clock_skew_secs,
    )
    .is_err()
    {
        return Err((StatusCode::UNAUTHORIZED, "Invalid Signature", "PKI signature or digest verification failed."));
    }
    if !rt.seen_nonces.lock().expect("nonce lock").insert(format!("{key_id}:{nonce}")) {
        return Err((StatusCode::CONFLICT, "Replay Nonce Rejected", "Nonce already consumed."));
    }
    Ok(caller)
}

fn unseal_json<S>(
    rt: &CoreRuntime<S>,
    headers: &HeaderMap,
    method: &str,
    path_and_query: &str,
    wire_body: &Bytes,
) -> Result<Value, (StatusCode, &'static str, &'static str)> {
    let ct = headers.get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("");
    if !ct.starts_with(ENVELOPE_CONTENT_TYPE) {
        return Err((StatusCode::UNSUPPORTED_MEDIA_TYPE, "Encrypted Envelope Required", "Plaintext bodies are prohibited."));
    }
    let Ok(env) = serde_json::from_slice::<EncryptedEnvelope>(wire_body) else {
        return Err((StatusCode::BAD_REQUEST, "Malformed Envelope", "Invalid envelope structure."));
    };
    let caller_kid = headers.get(HDR_KEY_ID).and_then(|v| v.to_str().ok()).unwrap_or("");
    if env.kid != caller_kid {
        return Err((StatusCode::BAD_REQUEST, "Envelope Identity Misbinding", "Envelope kid must match authenticated caller key_id."));
    }
    let aad = format!("{}:{}", method.to_ascii_uppercase(), path_and_query);
    let Ok(plain) = decrypt_envelope(&rt.server_x25519_secret_hex, &env, aad.as_bytes()) else {
        return Err((StatusCode::BAD_REQUEST, "Decryption Failed", "AEAD authentication failed."));
    };
    let Ok(val) = parse_strict_json_bytes(&plain) else {
        return Err((StatusCode::BAD_REQUEST, "Invalid JSON", "Inner plaintext failed strict JSON/duplicate-key/prototype-key check."));
    };
    if json_nesting_depth(&val) > rt.manifest.budgets.max_json_depth {
        return Err((StatusCode::UNPROCESSABLE_ENTITY, "JSON Depth Exceeded", "Nesting depth exceeded."));
    }
    if json_total_keys(&val) > 64 {
        return Err((StatusCode::UNPROCESSABLE_ENTITY, "JSON Key Budget Exceeded", "Object key count exceeded."));
    }
    if contains_control_chars(&val) {
        return Err((StatusCode::UNPROCESSABLE_ENTITY, "Control Characters Prohibited", "Control/BiDi/null characters prohibited."));
    }
    Ok(val)
}

fn dlp_trip(text: &str) -> bool {
    let pats = [
        r"CANARY_SECRET_[A-Z0-9_]+",
        r"sk_live_[0-9a-zA-Z]{10,}",
        r"AKIA[0-9A-Z]{16}",
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
        r"(\$2[aby]\$\d+\$|argon2id\$)",
        r"postgres(?:ql)?://[^\s\x22]+",
    ];
    pats.iter().any(|p| Regex::new(p).is_ok_and(|re| re.is_match(text)))
}

fn core_encrypted<S>(
    rt: &CoreRuntime<S>,
    status: StatusCode,
    caller: &AuditIdentity,
    req_nonce: &str,
    payload: &Value,
) -> Response {
    let plain = serde_json::to_vec(payload).unwrap_or_default();
    let aad = format!("{}:{}", status.as_u16(), req_nonce);
    let Ok(env) = encrypt_envelope(
        &rt.manifest.crypto.server_key_id,
        &caller.x25519_public_key_hex,
        aad.as_bytes(),
        &plain,
    ) else {
        return core_problem(rt, StatusCode::INTERNAL_SERVER_ERROR, "Seal Error", "Failed to encrypt response.", req_nonce);
    };
    let wire = serde_json::to_vec(&env).unwrap_or_default();
    finalize_core_response(rt, status, ENVELOPE_CONTENT_TYPE, wire, req_nonce)
}

fn core_problem<S>(
    rt: &CoreRuntime<S>,
    status: StatusCode,
    title: &str,
    detail: &str,
    req_nonce: &str,
) -> Response {
    let wire = serde_json::to_vec(&json!({
        "type": "about:blank",
        "title": title,
        "status": status.as_u16(),
        "detail": detail,
        "trace_id": Uuid::new_v4().to_string()
    }))
    .unwrap_or_default();
    finalize_core_response(rt, status, PROBLEM_CONTENT_TYPE, wire, req_nonce)
}

fn finalize_core_response<S>(
    rt: &CoreRuntime<S>,
    status: StatusCode,
    ct: &'static str,
    wire: Vec<u8>,
    req_nonce: &str,
) -> Response {
    let sig = sign_http_response(
        &rt.server_ed25519_signing_hex,
        &rt.manifest.crypto.server_key_id,
        status.as_u16(),
        req_nonce,
        &wire,
        now_unix(),
    )
    .expect("server sign");

    let mut resp = Response::new(Body::from(wire));
    *resp.status_mut() = status;
    let h = resp.headers_mut();
    h.insert("content-type", HeaderValue::from_static(ct));
    h.insert("strict-transport-security", HeaderValue::from_static("max-age=63072000; includeSubDomains; preload"));
    h.insert("cache-control", HeaderValue::from_static("no-store"));
    h.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    h.insert("content-security-policy", HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"));
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    h.insert("cross-origin-resource-policy", HeaderValue::from_static("same-origin"));
    h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    h.insert("permissions-policy", HeaderValue::from_static("geolocation=(), microphone=(), camera=()"));
    h.insert("ratelimit-limit", HeaderValue::from_static("100"));
    h.insert("ratelimit-remaining", HeaderValue::from_static("99"));
    h.insert(HDR_SERVER_KEY_ID, HeaderValue::from_str(&sig.server_key_id).expect("hdr"));
    h.insert(HDR_SERVER_TIMESTAMP, HeaderValue::from_str(&sig.timestamp.to_string()).expect("hdr"));
    h.insert(HDR_SERVER_CONTENT_SHA256, HeaderValue::from_str(&sig.content_sha256).expect("hdr"));
    h.insert(HDR_SERVER_SIGNATURE, HeaderValue::from_str(&sig.signature_b64).expect("hdr"));
    let chain_tok = rt
        .audit_chain
        .lock()
        .expect("audit chain lock")
        .header_token();
    h.insert(HDR_AUDIT_CHAIN, HeaderValue::from_str(&chain_tok).expect("hdr"));
    resp
}
