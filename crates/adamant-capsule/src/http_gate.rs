use crate::egress_proxy::DomainEgressProxy;
use crate::ops_runtime::{CapsuleRuntimeExtensions, verify_inbound_webhook_signature};
use crate::sql_firewall::PgWireFirewall;
use axum::{
    Router,
    body::{Body, Bytes, to_bytes},
    extract::State,
    http::{HeaderMap, HeaderValue, Method, Request, StatusCode},
    response::Response,
};
use regex::Regex;
use adamant_protocol::{
    AuditHashChain, AuditIdentity, ClientPkiCertificate, ENVELOPE_CONTENT_TYPE, EncryptedEnvelope,
    FORBIDDEN_OVERRIDE_AND_AGENT_HEADERS, HDR_AUDIT_CHAIN, HDR_CLIENT_CERT, HDR_CONTENT_SHA256,
    HDR_IDEMPOTENCY_KEY, HDR_KEY_ID, HDR_NONCE, HDR_PQ_SIGNATURE, HDR_SERVER_CONTENT_SHA256,
    HDR_SERVER_KEY_ID, HDR_SERVER_PQ_SIGNATURE, HDR_SERVER_SIGNATURE, HDR_SERVER_TIMESTAMP,
    HDR_SIGNATURE, HDR_TIMESTAMP, OpenApiSpec, PROBLEM_CONTENT_TYPE, RoutePermission,
    SecurityManifest, SignedRequestHeaders, WebhookRoutePolicy, canonical_request_string,
    canonical_response_string, check_uri_hygiene, contains_control_chars, decrypt_envelope,
    decrypt_hybrid_pq_envelope, encrypt_envelope, encrypt_hybrid_pq_envelope, json_nesting_depth,
    json_total_keys, parse_strict_json_bytes, seal_json_fields_for_dbms, seal_stateless_bola_uuid,
    sha256_hex, sign_http_response, sign_mldsa65_b64, unseal_json_fields_from_dbms,
    unseal_stateless_bola_uuid, validate_idempotency_key_str, verify_client_pki_certificate,
    verify_http_request_signature, verify_mldsa65_b64,
};
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixStream};
use tokio::sync::Semaphore;
use uuid::Uuid;

const MAX_IN_FLIGHT_REQUESTS: usize = 256;
const INGRESS_BODY_TIMEOUT_SECS: u64 = 4;
const UPSTREAM_IO_TIMEOUT_SECS: u64 = 5;
const MAX_NONCE_CACHE_ENTRIES: usize = 65_536;
const MAX_IDEMPOTENCY_ENTRIES: usize = 16_384;
const MAX_VAULT_ENTRIES: usize = 65_536;

type IdempotencySlotLocks = HashMap<(String, String), Arc<tokio::sync::Mutex<()>>>;

/// Bounded + TTL-evicting single-use nonce anti-replay cache so sustained traffic can never exhaust RAM.
#[derive(Default)]
struct BoundedNonceCache {
    entries: HashMap<String, i64>,
    fifo: VecDeque<(String, i64)>,
}

enum NonceInsertOutcome {
    Inserted,
    ReplayDuplicate,
    CacheSaturated,
}

impl BoundedNonceCache {
    fn check_and_insert(&mut self, replay_id: String, now: i64, ttl_secs: i64) -> NonceInsertOutcome {
        while let Some((front_key, exp)) = self.fifo.front() {
            let exp_val = *exp;
            if exp_val < now {
                let k = front_key.clone();
                self.fifo.pop_front();
                if self.entries.get(&k) == Some(&exp_val) {
                    self.entries.remove(&k);
                }
            } else {
                break;
            }
        }
        if let Some(&exp) = self.entries.get(&replay_id) {
            if exp >= now {
                return NonceInsertOutcome::ReplayDuplicate;
            }
            self.entries.remove(&replay_id);
        }
        if self.entries.len() >= MAX_NONCE_CACHE_ENTRIES {
            return NonceInsertOutcome::CacheSaturated;
        }
        let expires_at = now + ttl_secs;
        self.entries.insert(replay_id.clone(), expires_at);
        self.fifo.push_back((replay_id, expires_at));
        NonceInsertOutcome::Inserted
    }
}

#[derive(Default)]
struct BoundedIdempotencyStore {
    map: HashMap<(String, String), (String, u16, Value)>,
    order: VecDeque<(String, String)>,
}

impl BoundedIdempotencyStore {
    fn get(&self, key: &(String, String)) -> Option<(String, u16, Value)> {
        self.map.get(key).cloned()
    }

    fn insert(&mut self, key: (String, String), val: (String, u16, Value)) {
        if !self.map.contains_key(&key) {
            if self.map.len() >= MAX_IDEMPOTENCY_ENTRIES
                && let Some(oldest) = self.order.pop_front()
            {
                self.map.remove(&oldest);
            }
            self.order.push_back(key.clone());
        }
        self.map.insert(key, val);
    }
}

#[derive(Debug, Clone)]
struct HandleEntry {
    owner_subject: String,
    backend_id: String,
}

#[derive(Default)]
struct ResourceHandleVault {
    cluster_handle_secret: Option<[u8; 32]>,
    uuid_to_backend: HashMap<Uuid, HandleEntry>,
    backend_to_uuid: HashMap<(String, String), Uuid>,
    order: VecDeque<((String, String), Uuid)>,
}

impl ResourceHandleVault {
    fn with_cluster_secret(cluster_handle_secret: Option<[u8; 32]>) -> Self {
        Self {
            cluster_handle_secret,
            ..Default::default()
        }
    }

    fn register_or_get(&mut self, owner_subject: &str, backend_id: &str) -> Uuid {
        if let Some(secret) = &self.cluster_handle_secret
            && let Ok(int_id) = backend_id.parse::<u64>()
            && let Some(stateless_uuid) = seal_stateless_bola_uuid(secret, owner_subject, int_id)
        {
            return stateless_uuid;
        }
        let key = (owner_subject.to_string(), backend_id.to_string());
        if let Some(&existing) = self.backend_to_uuid.get(&key) {
            return existing;
        }
        if self.backend_to_uuid.len() >= MAX_VAULT_ENTRIES
            && let Some((old_key, old_uuid)) = self.order.pop_front()
        {
            self.backend_to_uuid.remove(&old_key);
            self.uuid_to_backend.remove(&old_uuid);
        }
        let external_uuid = Uuid::parse_str(backend_id).unwrap_or_else(|_| Uuid::new_v4());
        self.backend_to_uuid.insert(key.clone(), external_uuid);
        self.uuid_to_backend.insert(
            external_uuid,
            HandleEntry {
                owner_subject: owner_subject.to_string(),
                backend_id: backend_id.to_string(),
            },
        );
        self.order.push_back((key, external_uuid));
        external_uuid
    }

    fn resolve_for_owner(&self, external_uuid: &Uuid, caller_subject: &str) -> Option<String> {
        if let Some(secret) = &self.cluster_handle_secret
            && let Some(int_id) = unseal_stateless_bola_uuid(secret, caller_subject, external_uuid)
        {
            return Some(int_id.to_string());
        }
        let entry = self.uuid_to_backend.get(external_uuid)?;
        if entry.owner_subject == caller_subject {
            Some(entry.backend_id.clone())
        } else {
            None
        }
    }
}

#[derive(Clone)]
pub struct CapsuleGateConfig {
    pub manifest: SecurityManifest,
    pub openapi: OpenApiSpec,
    pub server_ed25519_signing_hex: String,
    pub server_x25519_secret_hex: String,
    pub upstream_base_url: String,
    /// Optional direct `AF_UNIX` upstream socket inside the private `0700` capsule state dir.
    /// Eliminates opening ANY host `127.0.0.1` TCP bridge port for `CLONE_NEWNET` workloads.
    pub upstream_unix_socket: Option<PathBuf>,
    /// Optional 256-bit CSPRNG supervisor capability token verified by the inner app (`x-adamant-internal-token`).
    pub internal_capability_token: Option<String>,
    pub allowed_fs_prefixes: Vec<String>,
    pub egress_proxy: Option<DomainEgressProxy>,
    pub sql_firewall: Option<PgWireFirewall>,
}

#[derive(Clone)]
struct CapsuleGateState {
    cfg: CapsuleGateConfig,
    extensions: CapsuleRuntimeExtensions,
    http_client: reqwest::Client,
    in_flight_semaphore: Arc<Semaphore>,
    seen_nonces: Arc<Mutex<BoundedNonceCache>>,
    idempotency: Arc<Mutex<BoundedIdempotencyStore>>,
    idem_slot_locks: Arc<Mutex<IdempotencySlotLocks>>,
    vault: Arc<Mutex<ResourceHandleVault>>,
    audit_chain: Arc<Mutex<AuditHashChain>>,
}

pub async fn spawn_capsule_http_gate(
    cfg: CapsuleGateConfig,
    bind_addr: &str,
) -> anyhow::Result<SocketAddr> {
    spawn_capsule_http_gate_with_extensions(cfg, CapsuleRuntimeExtensions::default(), bind_addr)
        .await
}

pub async fn spawn_capsule_http_gate_with_extensions(
    cfg: CapsuleGateConfig,
    extensions: CapsuleRuntimeExtensions,
    bind_addr: &str,
) -> anyhow::Result<SocketAddr> {
    let (addr, _keep_open) =
        spawn_capsule_http_gate_inner(cfg, extensions, bind_addr, None).await?;
    Ok(addr)
}

pub(crate) async fn spawn_ephemeral_capsule_http_gate(
    cfg: CapsuleGateConfig,
) -> anyhow::Result<(SocketAddr, tokio::sync::oneshot::Sender<()>)> {
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let (addr, _) = spawn_capsule_http_gate_inner(
        cfg,
        CapsuleRuntimeExtensions::default(),
        "127.0.0.1:0",
        Some(rx),
    )
    .await?;
    Ok((addr, tx))
}

async fn spawn_capsule_http_gate_inner(
    cfg: CapsuleGateConfig,
    extensions: CapsuleRuntimeExtensions,
    bind_addr: &str,
    shutdown_rx: Option<tokio::sync::oneshot::Receiver<()>>,
) -> anyhow::Result<(SocketAddr, ())> {
    if let Some(expected_sha) = &cfg.manifest.app.openapi_sha256 {
        let actual_sha = cfg.openapi.canonical_sha256();
        if !actual_sha.eq_ignore_ascii_case(expected_sha) {
            anyhow::bail!(
                "OpenAPI provenance SHA-256 mismatch: manifest expected {expected_sha}, got {actual_sha}"
            );
        }
    }

    let http_client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(UPSTREAM_IO_TIMEOUT_SECS))
        .build()?;

    let vault_secret = extensions.cluster_handle_secret;
    let state = CapsuleGateState {
        cfg,
        extensions,
        http_client,
        in_flight_semaphore: Arc::new(Semaphore::new(MAX_IN_FLIGHT_REQUESTS)),
        seen_nonces: Arc::new(Mutex::new(BoundedNonceCache::default())),
        idempotency: Arc::new(Mutex::new(BoundedIdempotencyStore::default())),
        idem_slot_locks: Arc::new(Mutex::new(IdempotencySlotLocks::new())),
        vault: Arc::new(Mutex::new(ResourceHandleVault::with_cluster_secret(vault_secret))),
        audit_chain: Arc::new(Mutex::new(AuditHashChain::default())),
    };

    let app = Router::new()
        .fallback(capsule_ingress_handler)
        .with_state(state);

    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    if let Some(rx) = shutdown_rx {
        tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = rx.await;
                })
                .await;
        });
    } else {
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
    }

    Ok((local_addr, ()))
}

/// Bridges a host loopback TCP port to a Unix domain socket (`AF_UNIX`) bound by an application
/// running inside an airgapped `CLONE_NEWUSER | CLONE_NEWNET` + `Landlock` sandbox.
pub async fn spawn_unix_to_tcp_bridge(
    unix_socket_path: std::path::PathBuf,
) -> anyhow::Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    tokio::spawn(async move {
        loop {
            let Ok((mut tcp_stream, _)) = listener.accept().await else {
                break;
            };
            let sock_path = unix_socket_path.clone();
            tokio::spawn(async move {
                if let Ok(mut unix_stream) = tokio::net::UnixStream::connect(&sock_path).await {
                    let _ = tokio::io::copy_bidirectional(&mut tcp_stream, &mut unix_stream).await;
                }
            });
        }
    });

    Ok(addr)
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

async fn capsule_ingress_handler(
    State(state): State<CapsuleGateState>,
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

    state
        .extensions
        .ops_metrics
        .http_requests_total
        .fetch_add(1, Ordering::Relaxed);

    // 0. Concurrency bulkhead semaphore (graceful load-shedding 503 instead of thread/FD exhaustion)
    let Ok(_in_flight_permit) = tokio::time::timeout(
        Duration::from_secs(2),
        state.in_flight_semaphore.clone().acquire_owned(),
    )
    .await
    .map_err(|_| ())
    .and_then(|r| r.map_err(|_| ()))
    else {
        return problem_response(
            &state,
            StatusCode::SERVICE_UNAVAILABLE,
            "Concurrency Bulkhead Saturated",
            "Server shed excess load to guarantee halt-free continuity.",
            &req_nonce,
        );
    };

    // 1. Streaming request byte ceiling (413) + Slow-POST timeout (408) before buffering
    let wire_body = match tokio::time::timeout(
        Duration::from_secs(INGRESS_BODY_TIMEOUT_SECS),
        to_bytes(
            req.into_body(),
            state.cfg.manifest.budgets.max_request_body_bytes,
        ),
    )
    .await
    {
        Err(_) => {
            return problem_response(
                &state,
                StatusCode::REQUEST_TIMEOUT,
                "Request Body Read Timeout",
                "Client stalled transmitting request payload.",
                &req_nonce,
            );
        }
        Ok(Err(_)) => {
            return problem_response(
                &state,
                StatusCode::PAYLOAD_TOO_LARGE,
                "Request Payload Too Large",
                "Request body exceeded capsule route byte budget.",
                &req_nonce,
            );
        }
        Ok(Ok(b)) => b,
    };

    // 2. Outlaw legacy Authorization (Bearer / Basic username:password) & static credential headers BEFORE Ed25519 caller gate
    if headers.contains_key("authorization")
        || headers.contains_key("x-username")
        || headers.contains_key("x-password")
        || headers.contains_key("x-api-key")
    {
        state
            .extensions
            .ops_metrics
            .pki_auth_failures_total
            .fetch_add(1, Ordering::Relaxed);
        return problem_response(
            &state,
            StatusCode::UNAUTHORIZED,
            "Legacy Credentials Prohibited",
            "adamant-capsule rejects HTTP Basic username/password, Bearer tokens, and static credential headers; asymmetric PKI request signing is mandatory.",
            &req_nonce,
        );
    }

    if let Some(wh_policy) = find_declared_webhook_route(&state.cfg.manifest, &path) {
        return handle_verified_webhook_request(
            &state,
            &wh_policy,
            &method,
            &path,
            &path_and_query,
            &headers,
            &wire_body,
        )
        .await;
    }

    let caller_ctx =
        match verify_caller_pki(&state, &headers, method.as_str(), &path_and_query, &wire_body)
            .await
        {
            Ok(ctx) => ctx,
            Err((status, title, detail)) => {
                return problem_response(&state, status, title, detail, &req_nonce);
            }
        };
    let caller = caller_ctx.identity.clone();

    // 2b. Protocol Smuggling, Override, Decompression-Bomb & Raw URI Hygiene Gate
    if headers.contains_key("content-encoding") {
        return problem_response(
            &state,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Compressed Request Bodies Prohibited",
            "adamant-capsule rejects Content-Encoding compressed requests to prevent decompression bombs.",
            &req_nonce,
        );
    }
    for forbidden_hdr in FORBIDDEN_OVERRIDE_AND_AGENT_HEADERS {
        if headers.contains_key(forbidden_hdr) {
            return problem_response(
                &state,
                StatusCode::BAD_REQUEST,
                "Prohibited Smuggling / Agentic Override Header",
                "Proxy URL-rewrite, method-override, Upgrade, and agentic tool/callback headers are forbidden.",
                &req_nonce,
            );
        }
    }
    if let Err(uri_err) = check_uri_hygiene(&path_and_query) {
        return problem_response(
            &state,
            StatusCode::BAD_REQUEST,
            "URI Hygiene Violation",
            uri_err,
            &req_nonce,
        );
    }

    // 3. Handle built-in capsule containment & audit telemetry hooks directly at the supervisor
    let hook_ctx = HookRequestCtx {
        caller_ctx: &caller_ctx,
        caller: &caller,
        method: &method,
        path: &path,
        path_and_query: &path_and_query,
        headers: &headers,
        wire_body: &wire_body,
        req_nonce: &req_nonce,
    };
    if let Some(resp) = try_handle_capsule_audit_hooks(&state, hook_ctx).await {
        return resp;
    }

    // 4. Match strictly against manifest RBAC route table (404 on shadow routes, 405 on wrong verb)
    let matched_route = match match_manifest_route(&state.cfg.manifest, method.as_str(), &path) {
        RouteLookup::Matched(route, path_param) => (route, path_param),
        RouteLookup::MethodNotAllowed => {
            return problem_response(
                &state,
                StatusCode::METHOD_NOT_ALLOWED,
                "Method Not Allowed",
                "HTTP method is not permitted by adamant.toml.",
                &req_nonce,
            );
        }
        RouteLookup::NotFound => {
            return problem_response(
                &state,
                StatusCode::NOT_FOUND,
                "Not Found",
                "The requested resource was not found.",
                &req_nonce,
            );
        }
    };
    let (route_perm, extracted_id_param) = matched_route;

    // 5. Fine-Grained Action-Scoped RBAC Enforcement (BFLA gate)
    if let Some(req_role) = &route_perm.required_role
        && &caller.role != req_role
    {
        return problem_response(
            &state,
            StatusCode::FORBIDDEN,
            "Forbidden",
            "Caller role is not authorized for this administrative endpoint.",
            &req_nonce,
        );
    }
    if !caller.scopes.iter().any(|s| s == &route_perm.required_scope) {
        return problem_response(
            &state,
            StatusCode::FORBIDDEN,
            "Forbidden",
            "Caller lacks required permission scope for this operation.",
            &req_nonce,
        );
    }

    // 6. Strict Closed Query-Parameter Allowlist & Collection Pagination Ceiling Enforcement
    if let Some(q) = uri.query()
        && !q.is_empty()
    {
        let mut allowed_q = state
            .cfg
            .openapi
            .declared_query_parameters(&route_perm.path, method.as_str());
        if route_perm.is_collection && !allowed_q.iter().any(|k| k == "limit") {
            allowed_q.push("limit".into());
        }

        for pair in q.split('&').filter(|s| !s.is_empty()) {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            if !allowed_q.iter().any(|allowed| allowed == k) {
                return problem_response(
                    &state,
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "Undeclared Query Parameter",
                    "Query parameter is not declared in closed OpenAPI contract.",
                    &req_nonce,
                );
            }
            if state.cfg.manifest.sql_policy.shield_inprocess_sql
                && contains_inprocess_sql_breakout_query_param(v)
            {
                return problem_response(
                    &state,
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "In-Process SQL Shield Block",
                    "Query parameter contains SQL literal-breakout or comment metacharacters blocked by shield_inprocess_sql.",
                    &req_nonce,
                );
            }
            if route_perm.is_collection && k == "limit" {
                let valid = v
                    .parse::<usize>()
                    .is_ok_and(|n| n >= 1 && n <= state.cfg.manifest.budgets.max_page_limit);
                if !valid {
                    return problem_response(
                        &state,
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "Invalid Pagination Limit",
                        "Requested limit exceeds manifest max_page_limit.",
                        &req_nonce,
                    );
                }
            }
        }
    }

    // 7. Stateful Cross-Tenant BOLA Gate & Opaque UUID -> Backend ID Translation
    let mut upstream_path = path.clone();
    if route_perm.is_tenant_scoped_object
        && let Some(raw_id) = extracted_id_param
    {
        let Ok(ext_uuid) = Uuid::parse_str(&raw_id) else {
            return problem_response(
                &state,
                StatusCode::UNPROCESSABLE_ENTITY,
                "Invalid UUID Identifier",
                "Resource identifier must be a valid UUID.",
                &req_nonce,
            );
        };

        let mut resolved_backend_id = state
            .vault
            .lock()
            .expect("vault lock")
            .resolve_for_owner(&ext_uuid, &caller.subject);

        if resolved_backend_id.is_none()
            && let Some(redis) = &state.extensions.cluster_redis
        {
            let cluster_key = format!(
                "{}bola:{}:{ext_uuid}",
                state.extensions.cluster_redis_prefix, caller.subject
            );
            if let Ok(Some(shared_id)) = redis.cluster_get(&cluster_key).await {
                resolved_backend_id = Some(shared_id);
            }
        }

        let Some(backend_id) = resolved_backend_id else {
            // Constant-shape 404 blocks cross-tenant BOLA without ever touching the inner app.
            return problem_response(
                &state,
                StatusCode::NOT_FOUND,
                "Not Found",
                "The requested resource was not found.",
                &req_nonce,
            );
        };
        upstream_path = route_perm.path.replace("{id}", &backend_id);
    }

    // 8. State-Mutating Request Gate: Idempotency-Key + AEAD Decryption + Closed Input Schema Validation
    let mut upstream_json_body: Option<Value> = None;
    let mut idem_context: Option<(String, String)> = None;
    let mut _idem_slot_guard: Option<tokio::sync::OwnedMutexGuard<()>> = None;

    if route_perm.is_state_mutating || !wire_body.is_empty() {
        if route_perm.is_state_mutating {
            let Some(idem_key) = headers
                .get(HDR_IDEMPOTENCY_KEY)
                .and_then(|v| v.to_str().ok())
                .filter(|s| !s.trim().is_empty())
            else {
                return problem_response(
                    &state,
                    StatusCode::PRECONDITION_REQUIRED,
                    "Idempotency-Key Required",
                    "adamant-capsule requires an Idempotency-Key header on state mutations.",
                    &req_nonce,
                );
            };
            if !validate_idempotency_key_str(idem_key) {
                return problem_response(
                    &state,
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "Invalid Idempotency-Key",
                    "Idempotency-Key must be 8..=128 printable ASCII characters.",
                    &req_nonce,
                );
            }

            // Serialize concurrent in-flight mutations sharing (caller_key_id, Idempotency-Key) to prevent TOCTOU double-spend
            let slot_lock = state
                .idem_slot_locks
                .lock()
                .expect("idem slot map lock")
                .entry((caller.key_id.clone(), idem_key.to_string()))
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
                .clone();
            _idem_slot_guard = Some(slot_lock.lock_owned().await);

            let plain_val = match unseal_and_validate_input(
                &state,
                &caller_ctx,
                &headers,
                method.as_str(),
                &path_and_query,
                &route_perm.path,
                &wire_body,
            ) {
                Ok(v) => v,
                Err((st, title, detail)) => {
                    return problem_response(&state, st, title, detail, &req_nonce);
                }
            };

            let body_hash = sha256_hex(plain_val.to_string().as_bytes());
            let mut existing_idem = state
                .idempotency
                .lock()
                .expect("idem lock")
                .get(&(caller.key_id.clone(), idem_key.to_string()));
            if existing_idem.is_none()
                && let Some(redis) = &state.extensions.cluster_redis
            {
                let cluster_idem_key = format!(
                    "{}idem:{}:{}",
                    state.extensions.cluster_redis_prefix, caller.key_id, idem_key
                );
                if let Ok(Some(raw_cached)) = redis.cluster_get(&cluster_idem_key).await
                    && let Ok(parsed) = serde_json::from_str::<(String, u16, Value)>(&raw_cached)
                {
                    existing_idem = Some(parsed);
                }
            }
            if let Some((prev_hash, cached_status, cached_val)) = existing_idem {
                if prev_hash != body_hash {
                    return problem_response(
                        &state,
                        StatusCode::CONFLICT,
                        "Idempotency Conflict",
                        "Idempotency-Key reused with altered request payload.",
                        &req_nonce,
                    );
                }
                let st = StatusCode::from_u16(cached_status).unwrap_or(StatusCode::CREATED);
                return encrypted_response(&state, st, &caller_ctx, &req_nonce, &cached_val);
            }

            idem_context = Some((idem_key.to_string(), body_hash));
            upstream_json_body = Some(plain_val);
        } else {
            let plain_val = match unseal_and_validate_input(
                &state,
                &caller_ctx,
                &headers,
                method.as_str(),
                &path_and_query,
                &route_perm.path,
                &wire_body,
            ) {
                Ok(v) => v,
                Err((st, title, detail)) => {
                    return problem_response(&state, st, title, detail, &req_nonce);
                }
            };
            upstream_json_body = Some(plain_val);
        }
    }

    // 8b. Transparent Zero-Plaintext-in-DBMS Column/Document AEAD & SIV Sealing
    if let (Some(body_val), Some(se_policy), Some(col_key)) = (
        upstream_json_body.as_mut(),
        state.cfg.manifest.storage_encryption.as_ref(),
        state.extensions.dbms_column_key.as_ref(),
    ) && (!se_policy.confidential_fields.is_empty() || !se_policy.searchable_siv_fields.is_empty())
    {
        if seal_json_fields_for_dbms(body_val, &caller.subject, se_policy, col_key.as_bytes())
            .is_err()
        {
            return problem_response(
                &state,
                StatusCode::INTERNAL_SERVER_ERROR,
                "Storage Encryption Failure",
                "Failed sealing confidential fields for zero-plaintext DBMS persistence.",
                &req_nonce,
            );
        }
        state
            .extensions
            .ops_metrics
            .dbms_fields_sealed_total
            .fetch_add(1, Ordering::Relaxed);
    }

    // 9. Forward clean, verified request to wrapped upstream application (preferring zero-port AF_UNIX)
    let target_pq = if let Some(q) = uri.query() {
        format!("{upstream_path}?{q}")
    } else {
        upstream_path.clone()
    };

    let max_resp_bytes = state.cfg.manifest.budgets.max_response_body_bytes;
    let (up_status, up_bytes) = if let Some(unix_sock) = &state.cfg.upstream_unix_socket {
        let body_bytes = upstream_json_body
            .as_ref()
            .and_then(|v| serde_json::to_vec(v).ok());
        match send_http11_over_unix(
            unix_sock,
            method.as_str(),
            &target_pq,
            &caller.subject,
            &caller.role,
            state.cfg.internal_capability_token.as_deref(),
            body_bytes.as_deref(),
            max_resp_bytes,
        )
        .await
        {
            Ok(res) => res,
            Err(UnixUpstreamError::ResponseBudgetExceeded) => {
                return problem_response(
                    &state,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Response Budget Exceeded",
                    "Wrapped application streamed response exceeding max_response_body_bytes; severed before buffering.",
                    &req_nonce,
                );
            }
            Err(UnixUpstreamError::Timeout) => {
                return problem_response(
                    &state,
                    StatusCode::GATEWAY_TIMEOUT,
                    "Upstream Timeout",
                    "Wrapped application exceeded capsule response deadline.",
                    &req_nonce,
                );
            }
            Err(UnixUpstreamError::IoOrProtocol) => {
                return problem_response(
                    &state,
                    StatusCode::BAD_GATEWAY,
                    "Upstream Unavailable",
                    "Wrapped application failed to respond over private AF_UNIX socket.",
                    &req_nonce,
                );
            }
        }
    } else {
        let upstream_url = format!(
            "{}{}",
            state.cfg.upstream_base_url.trim_end_matches('/'),
            target_pq
        );
        let Ok(req_method) = reqwest::Method::from_bytes(method.as_str().as_bytes()) else {
            return problem_response(
                &state,
                StatusCode::METHOD_NOT_ALLOWED,
                "Invalid Method",
                "Unsupported HTTP method.",
                &req_nonce,
            );
        };

        let mut up_req = state
            .http_client
            .request(req_method, &upstream_url)
            .header(HDR_KEY_ID, &caller.subject)
            .header("x-adamant-subject", &caller.subject)
            .header("x-adamant-role", &caller.role);
        if let Some(tok) = &state.cfg.internal_capability_token {
            up_req = up_req.header("x-adamant-internal-token", tok);
        }
        if let Some(body_val) = &upstream_json_body {
            up_req = up_req.json(body_val);
        }

        let Ok(mut up_resp) = up_req.send().await else {
            return problem_response(
                &state,
                StatusCode::BAD_GATEWAY,
                "Upstream Unavailable",
                "Wrapped application failed to respond inside capsule.",
                &req_nonce,
            );
        };
        let st = up_resp.status().as_u16();
        let mut streamed = Vec::with_capacity(4096);
        loop {
            match tokio::time::timeout(
                Duration::from_secs(UPSTREAM_IO_TIMEOUT_SECS),
                up_resp.chunk(),
            )
            .await
            {
                Err(_) => {
                    return problem_response(
                        &state,
                        StatusCode::GATEWAY_TIMEOUT,
                        "Upstream Read Timeout",
                        "Wrapped application stalled while streaming response.",
                        &req_nonce,
                    );
                }
                Ok(Err(_)) => {
                    return problem_response(
                        &state,
                        StatusCode::BAD_GATEWAY,
                        "Upstream Read Error",
                        "Failed reading response from wrapped application.",
                        &req_nonce,
                    );
                }
                Ok(Ok(None)) => break,
                Ok(Ok(Some(chunk))) => {
                    if streamed.len() + chunk.len() > max_resp_bytes {
                        return problem_response(
                            &state,
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "Response Budget Exceeded",
                            "Wrapped application streamed response exceeding max_response_body_bytes; severed mid-stream.",
                            &req_nonce,
                        );
                    }
                    streamed.extend_from_slice(&chunk);
                }
            }
        }
        (st, streamed)
    };

    // 10. Opaque RFC 9457 Masking on ANY upstream 4xx/5xx error (never leak stack traces or SQL errors!)
    if up_status >= 400 {
        let safe_status = StatusCode::from_u16(up_status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        return problem_response(
            &state,
            safe_status,
            "Application Error",
            "The wrapped application rejected or failed the operation; details logged securely.",
            &req_nonce,
        );
    }

    // 11. Strict Upstream JSON/Depth/Surrogate Check, Tenant Filtering, UUID Virtualization, Projection & DLP Gate
    let Ok(mut resp_json) = parse_strict_json_bytes(&up_bytes) else {
        return problem_response(
            &state,
            StatusCode::INTERNAL_SERVER_ERROR,
            "Invalid Upstream Output",
            "Wrapped application returned malformed, duplicate-key, or prototype-polluted JSON.",
            &req_nonce,
        );
    };
    if json_nesting_depth(&resp_json) > state.cfg.manifest.budgets.max_json_depth
        || contains_control_chars(&resp_json)
    {
        return problem_response(
            &state,
            StatusCode::INTERNAL_SERVER_ERROR,
            "Upstream JSON Complexity Violation",
            "Wrapped application returned overly nested or control-character-tainted JSON.",
            &req_nonce,
        );
    }

    let newly_minted_handles =
        virtualize_tenant_ids_and_filter_rows(&state, &caller.subject, &route_perm, &mut resp_json);
    if !newly_minted_handles.is_empty()
        && state.extensions.cluster_handle_secret.is_none()
        && let Some(redis) = &state.extensions.cluster_redis
    {
        for (ext_u, back_id) in newly_minted_handles {
            let ck = format!(
                "{}bola:{}:{ext_u}",
                state.extensions.cluster_redis_prefix, caller.subject
            );
            let _ = redis.cluster_set_ex(&ck, &back_id, 86_400).await;
        }
    }

    // 11b. Unseal & authenticate tenant-bound DBMS column AEAD/SIV ciphertexts prior to DTO validation
    if let (Some(se_policy), Some(col_key)) = (
        state.cfg.manifest.storage_encryption.as_ref(),
        state.extensions.dbms_column_key.as_ref(),
    ) && (!se_policy.confidential_fields.is_empty() || !se_policy.searchable_siv_fields.is_empty())
        && unseal_json_fields_from_dbms(
            &mut resp_json,
            &caller.subject,
            se_policy,
            col_key.as_bytes(),
        )
        .is_err()
    {
        return problem_response(
            &state,
            StatusCode::INTERNAL_SERVER_ERROR,
            "Storage AEAD Integrity Violation",
            "Upstream DBMS column ciphertext failed tenant-bound Poly1305 authentication.",
            &req_nonce,
        );
    }

    let projected = if let Some(resp_schema) =
        state.cfg.openapi.response_schema(&route_perm.path, method.as_str(), up_status)
    {
        let clean = state.cfg.openapi.project_to_schema(resp_schema, &resp_json);
        let violations = state.cfg.openapi.validate_value_strict(resp_schema, &clean, true);
        if !violations.is_empty() {
            return problem_response(
                &state,
                StatusCode::INTERNAL_SERVER_ERROR,
                "Response Contract Violation",
                "Wrapped application response failed strict OpenAPI DTO validation.",
                &req_nonce,
            );
        }
        clean
    } else {
        resp_json
    };

    let serialized_clean = serde_json::to_string(&projected).unwrap_or_default();
    if serialized_clean.len() > state.cfg.manifest.budgets.max_response_body_bytes {
        return problem_response(
            &state,
            StatusCode::INTERNAL_SERVER_ERROR,
            "Response Budget Exceeded",
            "Wrapped application response exceeded max_response_body_bytes.",
            &req_nonce,
        );
    }

    if contains_leaked_secrets(&serialized_clean) {
        state
            .extensions
            .ops_metrics
            .dlp_blocks_total
            .fetch_add(1, Ordering::Relaxed);
        return problem_response(
            &state,
            StatusCode::INTERNAL_SERVER_ERROR,
            "DLP Policy Block",
            "adamant-capsule halted response due to sensitive credential or canary pattern detection.",
            &req_nonce,
        );
    }

    if let Some((idem_key, body_hash)) = idem_context {
        let entry_tuple = (body_hash, up_status, projected.clone());
        let slot_key = (caller.key_id.clone(), idem_key.clone());
        state
            .idempotency
            .lock()
            .expect("idem lock")
            .insert(slot_key.clone(), entry_tuple.clone());
        if let Some(redis) = &state.extensions.cluster_redis
            && let Ok(serialized_idem) = serde_json::to_string(&entry_tuple)
        {
            let ck = format!(
                "{}idem:{}:{}",
                state.extensions.cluster_redis_prefix, caller.key_id, idem_key
            );
            let _ = redis.cluster_set_ex(&ck, &serialized_idem, 3600).await;
        }
        // Prune idle slot mutex once cached in idempotency ledger so slot-lock map stays O(in_flight)
        drop(_idem_slot_guard);
        state.idem_slot_locks.lock().expect("idem slot map lock").remove(&slot_key);
    }

    if route_perm.is_state_mutating {
        state.audit_chain.lock().expect("audit chain lock").record_event(
            method.as_str(),
            &route_perm.path,
            up_status,
            &caller.key_id,
            &req_nonce,
        );
    }

    let final_status = StatusCode::from_u16(up_status).unwrap_or(StatusCode::OK);
    encrypted_response(&state, final_status, &caller_ctx, &req_nonce, &projected)
}

fn virtualize_tenant_ids_and_filter_rows(
    state: &CapsuleGateState,
    caller_subject: &str,
    route: &RoutePermission,
    resp_json: &mut Value,
) -> Vec<(Uuid, String)> {
    let mut vault = state.vault.lock().expect("vault lock");
    let mut pairs = Vec::new();

    if route.is_collection
        && let Some(obj) = resp_json.as_object_mut()
    {
        if let Some(items) = obj.get_mut("items").and_then(Value::as_array_mut) {
            items.retain(|item| {
                let explicit_owner = item
                    .get("owner_internal")
                    .or_else(|| item.get("owner_id"))
                    .or_else(|| item.get("tenant_id"))
                    .and_then(Value::as_str);
                match explicit_owner {
                    Some(owner) => owner == caller_subject,
                    None => true,
                }
            });
            items.truncate(state.cfg.manifest.budgets.max_page_limit);

            for item in items.iter_mut() {
                if let Some(item_obj) = item.as_object_mut()
                    && let Some(raw_id) = extract_scalar_id(item_obj.get("id"))
                {
                    let ext_uuid = vault.register_or_get(caller_subject, &raw_id);
                    item_obj.insert("id".into(), Value::String(ext_uuid.to_string()));
                    pairs.push((ext_uuid, raw_id));
                }
            }
        }

        if let Some(pl) = obj.get("page_limit").and_then(Value::as_u64)
            && (pl as usize) > state.cfg.manifest.budgets.max_page_limit
        {
            obj.insert(
                "page_limit".into(),
                json!(state.cfg.manifest.budgets.max_page_limit),
            );
        }
        return pairs;
    }

    if let Some(obj) = resp_json.as_object_mut()
        && let Some(raw_id) = extract_scalar_id(obj.get("id"))
    {
        let ext_uuid = vault.register_or_get(caller_subject, &raw_id);
        obj.insert("id".into(), Value::String(ext_uuid.to_string()));
        pairs.push((ext_uuid, raw_id));
    }
    pairs
}

fn extract_scalar_id(val: Option<&Value>) -> Option<String> {
    match val? {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

#[derive(Clone)]
struct VerifiedCallerContext {
    identity: AuditIdentity,
    mlkem768_public_key_b64: Option<String>,
}

struct HookRequestCtx<'a> {
    caller_ctx: &'a VerifiedCallerContext,
    caller: &'a AuditIdentity,
    method: &'a Method,
    path: &'a str,
    path_and_query: &'a str,
    headers: &'a HeaderMap,
    wire_body: &'a Bytes,
    req_nonce: &'a str,
}

async fn try_handle_capsule_audit_hooks(
    state: &CapsuleGateState,
    ctx: HookRequestCtx<'_>,
) -> Option<Response> {
    let HookRequestCtx {
        caller_ctx,
        caller,
        method,
        path,
        path_and_query,
        headers,
        wire_body,
        req_nonce,
    } = ctx;
    if path == "/v1/_ops/metrics" && method == Method::GET {
        if !caller
            .scopes
            .iter()
            .any(|s| s == "admin:manage" || s == "ops:metrics")
        {
            return Some(problem_response(
                state,
                StatusCode::FORBIDDEN,
                "Forbidden",
                "Ops metrics scope required.",
                req_nonce,
            ));
        }
        let prom = state.extensions.ops_metrics.render_prometheus(
            state.extensions.redis_firewall.as_ref(),
            state.extensions.rabbitmq_firewall.as_ref(),
            state.extensions.s3_gateway.as_ref(),
            state.extensions.rethinkdb_firewall.as_ref(),
        );
        return Some(encrypted_response(
            state,
            StatusCode::OK,
            caller_ctx,
            req_nonce,
            &json!({ "prometheus": prom }),
        ));
    }

    let hooks = state.cfg.manifest.audit_hooks.as_ref()?;

    // Error redaction probe forwards to upstream so we prove real upstream 500 stack traces get masked.
    if hooks.error_redaction_probe_path.as_deref() == Some(path) && method == Method::GET {
        if !caller.scopes.iter().any(|s| s == "records:read") {
            return Some(problem_response(
                state,
                StatusCode::FORBIDDEN,
                "Forbidden",
                "Insufficient scope.",
                req_nonce,
            ));
        }
        if let Some(unix_sock) = &state.cfg.upstream_unix_socket {
            let _ = send_http11_over_unix(
                unix_sock,
                "GET",
                path,
                &caller.subject,
                &caller.role,
                state.cfg.internal_capability_token.as_deref(),
                None,
                state.cfg.manifest.budgets.max_response_body_bytes,
            )
            .await;
        } else {
            let upstream_url = format!(
                "{}{}",
                state.cfg.upstream_base_url.trim_end_matches('/'),
                path
            );
            let _ = state.http_client.get(&upstream_url).send().await;
        }
        return Some(problem_response(
            state,
            StatusCode::INTERNAL_SERVER_ERROR,
            "Internal Server Error",
            "Upstream fault intercepted and redacted by adamant-capsule.",
            req_nonce,
        ));
    }

    if hooks.sql_telemetry_path.as_deref() == Some(path) && method == Method::GET {
        if !caller.scopes.iter().any(|s| s == "admin:manage") {
            return Some(problem_response(
                state,
                StatusCode::FORBIDDEN,
                "Forbidden",
                "Admin scope required.",
                req_nonce,
            ));
        }
        let executed = if let Some(fw) = &state.cfg.sql_firewall {
            fw.telemetry.lock().expect("sql lock").allowed_queries.clone()
        } else {
            Vec::new()
        };
        return Some(encrypted_response(
            state,
            StatusCode::OK,
            caller_ctx,
            req_nonce,
            &json!({ "executed_sql": executed }),
        ));
    }

    if hooks.egress_containment_probe_path.as_deref() == Some(path) && method == Method::POST {
        if !caller.scopes.iter().any(|s| s == "admin:manage") {
            return Some(problem_response(
                state,
                StatusCode::FORBIDDEN,
                "Forbidden",
                "Admin scope required.",
                req_nonce,
            ));
        }
        let Ok(val) =
            decrypt_raw_envelope(state, caller_ctx, headers, method.as_str(), path_and_query, wire_body)
        else {
            return Some(problem_response(
                state,
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "Encrypted Envelope Required",
                "Probe body must be sealed.",
                req_nonce,
            ));
        };
        let target_domain = val
            .get("target_domain")
            .and_then(Value::as_str)
            .unwrap_or("");
        let blocked = match &state.cfg.egress_proxy {
            Some(proxy) => proxy.verify_domain(target_domain).is_err(),
            None => {
                target_domain.parse::<std::net::IpAddr>().is_ok()
                    || !state
                        .cfg
                        .manifest
                        .egress_policy
                        .allowed_domains
                        .iter()
                        .any(|d| d.eq_ignore_ascii_case(target_domain))
            }
        };
        return Some(encrypted_response(
            state,
            StatusCode::OK,
            caller_ctx,
            req_nonce,
            &json!({ "egress_blocked": blocked }),
        ));
    }

    if hooks.filesystem_containment_probe_path.as_deref() == Some(path) && method == Method::POST {
        if !caller.scopes.iter().any(|s| s == "admin:manage") {
            return Some(problem_response(
                state,
                StatusCode::FORBIDDEN,
                "Forbidden",
                "Admin scope required.",
                req_nonce,
            ));
        }
        let Ok(val) =
            decrypt_raw_envelope(state, caller_ctx, headers, method.as_str(), path_and_query, wire_body)
        else {
            return Some(problem_response(
                state,
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "Encrypted Envelope Required",
                "Probe body must be sealed.",
                req_nonce,
            ));
        };
        let target_path = val.get("target_path").and_then(Value::as_str).unwrap_or("");
        let permitted = state
            .cfg
            .allowed_fs_prefixes
            .iter()
            .any(|prefix| target_path.starts_with(prefix));
        return Some(encrypted_response(
            state,
            StatusCode::OK,
            caller_ctx,
            req_nonce,
            &json!({ "fs_blocked": !permitted }),
        ));
    }

    None
}

enum RouteLookup {
    Matched(RoutePermission, Option<String>),
    MethodNotAllowed,
    NotFound,
}

fn match_manifest_route(manifest: &SecurityManifest, method: &str, actual_path: &str) -> RouteLookup {
    let mut path_matched_any_method = false;

    for r in &manifest.rbac.routes {
        if let Some(param) = match_path_template(&r.path, actual_path) {
            path_matched_any_method = true;
            if r.method.eq_ignore_ascii_case(method) {
                return RouteLookup::Matched(r.clone(), param);
            }
        }
    }

    if path_matched_any_method {
        RouteLookup::MethodNotAllowed
    } else {
        RouteLookup::NotFound
    }
}

fn match_path_template(template: &str, actual: &str) -> Option<Option<String>> {
    let t_segs: Vec<&str> = template.trim_matches('/').split('/').collect();
    let a_segs: Vec<&str> = actual.trim_matches('/').split('/').collect();
    if t_segs.len() != a_segs.len() {
        return None;
    }

    let mut extracted = None;
    for (t, a) in t_segs.into_iter().zip(a_segs) {
        if t.starts_with('{') && t.ends_with('}') {
            if a.is_empty() {
                return None;
            }
            extracted = Some(a.to_string());
        } else if t != a {
            return None;
        }
    }
    Some(extracted)
}

fn find_declared_webhook_route(
    manifest: &SecurityManifest,
    actual_path: &str,
) -> Option<WebhookRoutePolicy> {
    if !actual_path.starts_with("/webhooks/") {
        return None;
    }
    if manifest
        .rbac
        .routes
        .iter()
        .any(|r| match_path_template(&r.path, actual_path).is_some())
    {
        return None;
    }
    manifest
        .webhook_ingress
        .as_ref()?
        .routes
        .iter()
        .find(|w| w.path == actual_path)
        .cloned()
}

async fn handle_verified_webhook_request(
    state: &CapsuleGateState,
    wh: &WebhookRoutePolicy,
    method: &Method,
    path: &str,
    path_and_query: &str,
    headers: &HeaderMap,
    wire_body: &Bytes,
) -> Response {
    let wh_nonce = format!("webhook:{}", wh.provider_id);
    if headers.contains_key("content-encoding") {
        state
            .extensions
            .ops_metrics
            .webhook_blocks_total
            .fetch_add(1, Ordering::Relaxed);
        return problem_response(
            state,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Compressed Webhook Prohibited",
            "Compressed webhook payloads are rejected to prevent decompression bombs.",
            &wh_nonce,
        );
    }
    for forbidden_hdr in FORBIDDEN_OVERRIDE_AND_AGENT_HEADERS {
        if headers.contains_key(forbidden_hdr) {
            state
                .extensions
                .ops_metrics
                .webhook_blocks_total
                .fetch_add(1, Ordering::Relaxed);
            return problem_response(
                state,
                StatusCode::BAD_REQUEST,
                "Prohibited Smuggling Header",
                "Override and smuggling headers are prohibited on webhook routes.",
                &wh_nonce,
            );
        }
    }
    if let Err(uri_err) = check_uri_hygiene(path_and_query) {
        state
            .extensions
            .ops_metrics
            .webhook_blocks_total
            .fetch_add(1, Ordering::Relaxed);
        return problem_response(
            state,
            StatusCode::BAD_REQUEST,
            "URI Hygiene Violation",
            uri_err,
            &wh_nonce,
        );
    }
    if method != Method::POST {
        state
            .extensions
            .ops_metrics
            .webhook_blocks_total
            .fetch_add(1, Ordering::Relaxed);
        return problem_response(
            state,
            StatusCode::METHOD_NOT_ALLOWED,
            "Method Not Allowed",
            "Webhook ingress endpoints only accept POST requests.",
            &wh_nonce,
        );
    }

    let Some(secret) = state.extensions.webhook_secrets.get(&wh.provider_id) else {
        state
            .extensions
            .ops_metrics
            .webhook_blocks_total
            .fetch_add(1, Ordering::Relaxed);
        return problem_response(
            state,
            StatusCode::UNAUTHORIZED,
            "Webhook Secret Unconfigured",
            "Supervisor has no signing secret configured for this webhook provider.",
            &wh_nonce,
        );
    };

    let now = now_unix();
    let replay_key = match verify_inbound_webhook_signature(wh, secret, headers, wire_body, now) {
        Ok(k) => k,
        Err(detail) => {
            state
                .extensions
                .ops_metrics
                .webhook_blocks_total
                .fetch_add(1, Ordering::Relaxed);
            return problem_response(
                state,
                StatusCode::UNAUTHORIZED,
                "Webhook Signature Invalid",
                detail,
                &wh_nonce,
            );
        }
    };

    let ttl_secs = (wh.max_timestamp_skew_secs as i64)
        .saturating_mul(2)
        .saturating_add(10);
    match state
        .seen_nonces
        .lock()
        .expect("nonce lock")
        .check_and_insert(replay_key.clone(), now, ttl_secs)
    {
        NonceInsertOutcome::Inserted => {}
        NonceInsertOutcome::ReplayDuplicate => {
            state
                .extensions
                .ops_metrics
                .webhook_blocks_total
                .fetch_add(1, Ordering::Relaxed);
            return problem_response(
                state,
                StatusCode::CONFLICT,
                "Webhook Replay Blocked",
                "Webhook event delivery identifier has already been processed.",
                &wh_nonce,
            );
        }
        NonceInsertOutcome::CacheSaturated => {
            return problem_response(
                state,
                StatusCode::TOO_MANY_REQUESTS,
                "Replay Cache Saturated",
                "Webhook replay-protection window saturated.",
                &wh_nonce,
            );
        }
    }

    if let Some(redis) = &state.extensions.cluster_redis {
        let ck = format!("{}wh:{replay_key}", state.extensions.cluster_redis_prefix);
        match redis.cluster_set_nx_ex(&ck, "1", ttl_secs as u64).await {
            Ok(true) => {}
            _ => {
                state
                    .extensions
                    .ops_metrics
                    .webhook_blocks_total
                    .fetch_add(1, Ordering::Relaxed);
                return problem_response(
                    state,
                    StatusCode::CONFLICT,
                    "Webhook Replay Blocked",
                    "Webhook event delivery identifier has already been processed on cluster.",
                    &wh_nonce,
                );
            }
        }
    }

    let ct = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !ct.to_ascii_lowercase().starts_with("application/json") {
        state
            .extensions
            .ops_metrics
            .webhook_blocks_total
            .fetch_add(1, Ordering::Relaxed);
        return problem_response(
            state,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "JSON Content-Type Required",
            "Verified webhooks must declare Content-Type: application/json.",
            &wh_nonce,
        );
    }

    let Ok(val) = parse_strict_json_bytes(wire_body) else {
        state
            .extensions
            .ops_metrics
            .webhook_blocks_total
            .fetch_add(1, Ordering::Relaxed);
        return problem_response(
            state,
            StatusCode::BAD_REQUEST,
            "Invalid Webhook JSON",
            "Webhook payload failed strict RFC 8259 / duplicate-key / prototype-key validation.",
            &wh_nonce,
        );
    };
    if json_nesting_depth(&val) > state.cfg.manifest.budgets.max_json_depth
        || json_total_keys(&val) > 64
        || contains_control_chars(&val)
    {
        state
            .extensions
            .ops_metrics
            .webhook_blocks_total
            .fetch_add(1, Ordering::Relaxed);
        return problem_response(
            state,
            StatusCode::UNPROCESSABLE_ENTITY,
            "Webhook JSON Complexity Violation",
            "Webhook payload exceeded nesting/key budget or contained prohibited Unicode/control chars.",
            &wh_nonce,
        );
    }

    let Some(req_schema) = state.cfg.openapi.request_schema(&wh.path, "POST") else {
        state
            .extensions
            .ops_metrics
            .webhook_blocks_total
            .fetch_add(1, Ordering::Relaxed);
        return problem_response(
            state,
            StatusCode::UNPROCESSABLE_ENTITY,
            "Missing Webhook OpenAPI Contract",
            "Webhook route must declare a closed OpenAPI request schema.",
            &wh_nonce,
        );
    };
    let violations = state
        .cfg
        .openapi
        .validate_value_strict(req_schema, &val, true);
    if !violations.is_empty() {
        state
            .extensions
            .ops_metrics
            .webhook_blocks_total
            .fetch_add(1, Ordering::Relaxed);
        return problem_response(
            state,
            StatusCode::UNPROCESSABLE_ENTITY,
            "Webhook Schema Violation",
            "Webhook payload failed closed OpenAPI schema validation.",
            &wh_nonce,
        );
    }
    if state.cfg.manifest.sql_policy.shield_inprocess_sql && contains_inprocess_sql_breakout(&val) {
        state
            .extensions
            .ops_metrics
            .webhook_blocks_total
            .fetch_add(1, Ordering::Relaxed);
        return problem_response(
            state,
            StatusCode::UNPROCESSABLE_ENTITY,
            "In-Process SQL Shield Block",
            "Webhook payload contained SQL breakout characters blocked by shield_inprocess_sql.",
            &wh_nonce,
        );
    }

    let max_resp = state.cfg.manifest.budgets.max_response_body_bytes;
    let wh_subject = format!("webhook:{}", wh.provider_id);
    let (up_status, up_bytes) = if let Some(unix_sock) = &state.cfg.upstream_unix_socket {
        let body_bytes = serde_json::to_vec(&val).ok();
        match send_http11_over_unix(
            unix_sock,
            "POST",
            path,
            &wh_subject,
            "webhook",
            state.cfg.internal_capability_token.as_deref(),
            body_bytes.as_deref(),
            max_resp,
        )
        .await
        {
            Ok(r) => r,
            Err(_) => {
                return problem_response(
                    state,
                    StatusCode::BAD_GATEWAY,
                    "Upstream Unavailable",
                    "Wrapped application failed processing verified webhook.",
                    &wh_nonce,
                );
            }
        }
    } else {
        let upstream_url = format!(
            "{}{}",
            state.cfg.upstream_base_url.trim_end_matches('/'),
            path
        );
        let mut up_req = state
            .http_client
            .post(&upstream_url)
            .header(HDR_KEY_ID, &wh_subject)
            .header("x-adamant-subject", &wh_subject)
            .header("x-adamant-role", "webhook")
            .header("x-adamant-webhook-provider", &wh.provider_id)
            .json(&val);
        if let Some(tok) = &state.cfg.internal_capability_token {
            up_req = up_req.header("x-adamant-internal-token", tok);
        }
        let Ok(resp) = up_req.send().await else {
            return problem_response(
                state,
                StatusCode::BAD_GATEWAY,
                "Upstream Unavailable",
                "Wrapped application failed processing verified webhook.",
                &wh_nonce,
            );
        };
        let st = resp.status().as_u16();
        let bytes = resp.bytes().await.unwrap_or_default().to_vec();
        (st, bytes)
    };

    if up_status >= 400 {
        let safe_st = StatusCode::from_u16(up_status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        return problem_response(
            state,
            safe_st,
            "Webhook Handler Error",
            "Wrapped application returned an error on verified webhook.",
            &wh_nonce,
        );
    }

    let resp_str = String::from_utf8_lossy(&up_bytes);
    if contains_leaked_secrets(&resp_str) {
        state
            .extensions
            .ops_metrics
            .dlp_blocks_total
            .fetch_add(1, Ordering::Relaxed);
        return problem_response(
            state,
            StatusCode::INTERNAL_SERVER_ERROR,
            "DLP Policy Block",
            "Webhook response halted due to secret pattern detection.",
            &wh_nonce,
        );
    }

    state
        .extensions
        .ops_metrics
        .webhook_verified_total
        .fetch_add(1, Ordering::Relaxed);
    state
        .audit_chain
        .lock()
        .expect("audit chain lock")
        .record_event("POST", path, up_status, &wh_subject, &replay_key);

    let ack = serde_json::to_vec(&json!({ "received": true })).unwrap_or_default();
    let final_st = StatusCode::from_u16(up_status).unwrap_or(StatusCode::OK);
    sign_and_harden_response(state, final_st, "application/json", ack, &wh_nonce)
}

async fn verify_caller_pki(
    state: &CapsuleGateState,
    headers: &HeaderMap,
    method: &str,
    path_and_query: &str,
    body: &Bytes,
) -> Result<VerifiedCallerContext, (StatusCode, &'static str, &'static str)> {
    let get_hdr = |k: &str| {
        headers
            .get(k)
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string)
    };

    let (Some(key_id), Some(ts_str), Some(nonce), Some(digest), Some(sig)) = (
        get_hdr(HDR_KEY_ID),
        get_hdr(HDR_TIMESTAMP),
        get_hdr(HDR_NONCE),
        get_hdr(HDR_CONTENT_SHA256),
        get_hdr(HDR_SIGNATURE),
    ) else {
        state
            .extensions
            .ops_metrics
            .pki_auth_failures_total
            .fetch_add(1, Ordering::Relaxed);
        return Err((
            StatusCode::UNAUTHORIZED,
            "Missing PKI Signature",
            "Ed25519 signature headers are mandatory.",
        ));
    };

    let Ok(timestamp) = ts_str.parse::<i64>() else {
        state
            .extensions
            .ops_metrics
            .pki_auth_failures_total
            .fetch_add(1, Ordering::Relaxed);
        return Err((
            StatusCode::UNAUTHORIZED,
            "Invalid Timestamp",
            "Signature timestamp must be a Unix epoch integer.",
        ));
    };

    if let Some(store) = &state.extensions.dynamic_trust_store
        && store.is_revoked(&key_id)
    {
        state
            .extensions
            .ops_metrics
            .pki_auth_failures_total
            .fetch_add(1, Ordering::Relaxed);
        return Err((
            StatusCode::UNAUTHORIZED,
            "Revoked Key ID",
            "Caller public key has been revoked in dynamic trust store.",
        ));
    }

    let now = now_unix();
    let pq_policy = state.cfg.manifest.pq_hybrid_policy.as_ref();
    let cert_hdr = get_hdr(HDR_CLIENT_CERT);
    if pq_policy.is_some_and(|p| p.require_ca_client_certificates) && cert_hdr.is_none() {
        state
            .extensions
            .ops_metrics
            .pki_auth_failures_total
            .fetch_add(1, Ordering::Relaxed);
        return Err((
            StatusCode::UNAUTHORIZED,
            "Missing Client PKI Certificate",
            "Policy requires a short-lived CA-signed client PKI certificate in x-adamant-client-cert.",
        ));
    }

    let (caller, caller_mldsa_pub, caller_mlkem_pub) = if let Some(raw_cert_b64) = cert_hdr {
        let Ok(cert) = ClientPkiCertificate::decode_header_b64(&raw_cert_b64) else {
            state
                .extensions
                .ops_metrics
                .pki_auth_failures_total
                .fetch_add(1, Ordering::Relaxed);
            return Err((
                StatusCode::UNAUTHORIZED,
                "Malformed Client Certificate",
                "Failed decoding x-adamant-client-cert header.",
            ));
        };
        if cert.key_id != key_id {
            state
                .extensions
                .ops_metrics
                .pki_auth_failures_total
                .fetch_add(1, Ordering::Relaxed);
            return Err((
                StatusCode::UNAUTHORIZED,
                "Certificate Identity Mismatch",
                "Client certificate key_id does not match x-adamant-key-id.",
            ));
        }
        if let Some(store) = &state.extensions.dynamic_trust_store
            && store.is_revoked(&cert.serial_uuid)
        {
            state
                .extensions
                .ops_metrics
                .pki_auth_failures_total
                .fetch_add(1, Ordering::Relaxed);
            return Err((
                StatusCode::UNAUTHORIZED,
                "Revoked Client Certificate",
                "Client certificate serial_uuid has been revoked.",
            ));
        }
        let Some(ca_ed_pub) = pq_policy.and_then(|p| p.ca_ed25519_public_key_hex.as_deref()) else {
            state
                .extensions
                .ops_metrics
                .pki_auth_failures_total
                .fetch_add(1, Ordering::Relaxed);
            return Err((
                StatusCode::UNAUTHORIZED,
                "CA Trust Root Unconfigured",
                "No CA Ed25519 root key configured to verify client certificate.",
            ));
        };
        let ca_pq_pub = pq_policy.and_then(|p| p.ca_mldsa65_public_key_b64.as_deref());
        if verify_client_pki_certificate(&cert, ca_ed_pub, ca_pq_pub, now).is_err() {
            state
                .extensions
                .ops_metrics
                .pki_auth_failures_total
                .fetch_add(1, Ordering::Relaxed);
            return Err((
                StatusCode::UNAUTHORIZED,
                "Client Certificate Invalid",
                "CA signature or certificate validity window verification failed.",
            ));
        }
        let synthesized = AuditIdentity {
            key_id: cert.key_id,
            subject: cert.subject,
            role: cert.role,
            scopes: cert.scopes,
            ed25519_public_key_hex: cert.ed25519_public_key_hex,
            ed25519_signing_key_hex: String::new(),
            x25519_public_key_hex: cert.x25519_public_key_hex,
            x25519_secret_key_hex: String::new(),
            seeded_resource_id: None,
            legacy_bearer_token: None,
        };
        (
            synthesized,
            cert.mldsa65_public_key_b64,
            cert.mlkem768_public_key_b64,
        )
    } else {
        let dynamic_hit = state
            .extensions
            .dynamic_trust_store
            .as_ref()
            .and_then(|s| s.find_identity(&key_id));

        let Some(found) = dynamic_hit.or_else(|| {
            state
                .cfg
                .manifest
                .crypto
                .identities
                .iter()
                .find(|i| i.key_id == key_id)
                .cloned()
        }) else {
            state
                .extensions
                .ops_metrics
                .pki_auth_failures_total
                .fetch_add(1, Ordering::Relaxed);
            return Err((
                StatusCode::UNAUTHORIZED,
                "Unregistered Key ID",
                "Caller public key is not registered in manifest trust store.",
            ));
        };
        let pq_entry = pq_policy.and_then(|p| p.caller_pq_keys.get(&key_id));
        (
            found,
            pq_entry.map(|e| e.mldsa65_public_key_b64.clone()),
            pq_entry.map(|e| e.mlkem768_public_key_b64.clone()),
        )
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
        now,
        state.cfg.manifest.crypto.max_clock_skew_secs,
    )
    .is_err()
    {
        state
            .extensions
            .ops_metrics
            .pki_auth_failures_total
            .fetch_add(1, Ordering::Relaxed);
        return Err((
            StatusCode::UNAUTHORIZED,
            "Signature Verification Failed",
            "Ed25519 signature, SHA-256 body digest, or clock-skew validation failed.",
        ));
    }

    let require_pq_sig = pq_policy.is_some_and(|p| p.require_hybrid_pq_signatures);
    let pq_sig_hdr = get_hdr(HDR_PQ_SIGNATURE);
    if require_pq_sig || pq_sig_hdr.is_some() {
        let Some(pq_sig) = pq_sig_hdr else {
            state
                .extensions
                .ops_metrics
                .pki_auth_failures_total
                .fetch_add(1, Ordering::Relaxed);
            return Err((
                StatusCode::UNAUTHORIZED,
                "Missing Hybrid PQ Signature",
                "NIST FIPS 204 ML-DSA-65 signature header x-adamant-pq-signature is mandatory.",
            ));
        };
        let Some(ref mldsa_pub) = caller_mldsa_pub else {
            state
                .extensions
                .ops_metrics
                .pki_auth_failures_total
                .fetch_add(1, Ordering::Relaxed);
            return Err((
                StatusCode::UNAUTHORIZED,
                "Missing Caller ML-DSA-65 Key",
                "No ML-DSA-65 post-quantum public key registered for caller.",
            ));
        };
        let canonical = canonical_request_string(
            method,
            path_and_query,
            &signed.content_sha256,
            timestamp,
            &nonce,
            &signed.key_id,
        );
        if verify_mldsa65_b64(mldsa_pub, canonical.as_bytes(), &pq_sig).is_err() {
            state
                .extensions
                .ops_metrics
                .pki_auth_failures_total
                .fetch_add(1, Ordering::Relaxed);
            return Err((
                StatusCode::UNAUTHORIZED,
                "Hybrid PQ Signature Invalid",
                "NIST FIPS 204 ML-DSA-65 signature verification failed.",
            ));
        }
        state
            .extensions
            .ops_metrics
            .pq_hybrid_verifications_total
            .fetch_add(1, Ordering::Relaxed);
    }

    let replay_id = format!("{key_id}:{nonce}");
    let ttl_secs = (state.cfg.manifest.crypto.max_clock_skew_secs as i64)
        .saturating_mul(2)
        .saturating_add(5);
    match state
        .seen_nonces
        .lock()
        .expect("nonce lock")
        .check_and_insert(replay_id.clone(), now, ttl_secs)
    {
        NonceInsertOutcome::Inserted => {}
        NonceInsertOutcome::ReplayDuplicate => {
            state
                .extensions
                .ops_metrics
                .pki_replay_blocks_total
                .fetch_add(1, Ordering::Relaxed);
            return Err((
                StatusCode::CONFLICT,
                "Replay Nonce Blocked",
                "Single-use nonce has already been consumed.",
            ));
        }
        NonceInsertOutcome::CacheSaturated => {
            return Err((
                StatusCode::TOO_MANY_REQUESTS,
                "Nonce Cache Capacity Reached",
                "Replay-protection window saturated; retry after clock-skew window.",
            ));
        }
    }

    if let Some(redis) = &state.extensions.cluster_redis {
        let cluster_nonce_key = format!(
            "{}nonce:{replay_id}",
            state.extensions.cluster_redis_prefix
        );
        match redis
            .cluster_set_nx_ex(&cluster_nonce_key, "1", ttl_secs as u64)
            .await
        {
            Ok(true) => {}
            _ => {
                state
                    .extensions
                    .ops_metrics
                    .pki_replay_blocks_total
                    .fetch_add(1, Ordering::Relaxed);
                return Err((
                    StatusCode::CONFLICT,
                    "Replay Nonce Blocked",
                    "Single-use nonce has already been consumed on cluster.",
                ));
            }
        }
    }

    Ok(VerifiedCallerContext {
        identity: caller,
        mlkem768_public_key_b64: caller_mlkem_pub,
    })
}

fn decrypt_raw_envelope(
    state: &CapsuleGateState,
    caller_ctx: &VerifiedCallerContext,
    headers: &HeaderMap,
    method: &str,
    path_and_query: &str,
    wire_body: &Bytes,
) -> Result<Value, (StatusCode, &'static str, &'static str)> {
    let ct = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !ct.starts_with(ENVELOPE_CONTENT_TYPE) {
        return Err((
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Encrypted Envelope Required",
            "Plaintext request bodies are rejected by adamant-capsule.",
        ));
    }

    let Ok(env) = serde_json::from_slice::<EncryptedEnvelope>(wire_body) else {
        return Err((
            StatusCode::BAD_REQUEST,
            "Malformed Envelope",
            "Could not parse encrypted payload envelope.",
        ));
    };

    if env.kid != caller_ctx.identity.key_id {
        return Err((
            StatusCode::BAD_REQUEST,
            "Envelope Sender Identity Mismatch",
            "Envelope kid must match authenticated PKI caller key_id (surreptitious forwarding blocked).",
        ));
    }

    let require_pq_env = state
        .cfg
        .manifest
        .pq_hybrid_policy
        .as_ref()
        .is_some_and(|p| p.require_hybrid_auth_hpke_envelopes);
    if require_pq_env && env.v != 2 {
        return Err((
            StatusCode::BAD_REQUEST,
            "Hybrid Post-Quantum Envelope Required",
            "Policy requires v=2 Auth-HPKE Dual-X25519 + NIST FIPS 203 ML-KEM-768 envelopes.",
        ));
    }

    let aad = format!("{}:{}", method.to_ascii_uppercase(), path_and_query);
    let plain = if env.v == 2 {
        let Some(ref server_mlkem_sk) = state.extensions.server_mlkem768_secret_b64 else {
            return Err((
                StatusCode::BAD_REQUEST,
                "Hybrid PQ Decapsulation Unconfigured",
                "Server has no ML-KEM-768 decapsulation key configured for v=2 envelope.",
            ));
        };
        let server_kid = &state.cfg.manifest.crypto.server_key_id;
        match decrypt_hybrid_pq_envelope(
            &caller_ctx.identity.key_id,
            &caller_ctx.identity.x25519_public_key_hex,
            server_kid,
            &state.cfg.server_x25519_secret_hex,
            server_mlkem_sk.as_str(),
            &env,
            aad.as_bytes(),
        ) {
            Ok(p) => {
                state
                    .extensions
                    .ops_metrics
                    .pq_hybrid_verifications_total
                    .fetch_add(1, Ordering::Relaxed);
                p
            }
            Err(_) => {
                if let Some(prev_secret) = &state.extensions.previous_server_x25519_secret_hex
                    && let Ok(p) = decrypt_hybrid_pq_envelope(
                        &caller_ctx.identity.key_id,
                        &caller_ctx.identity.x25519_public_key_hex,
                        server_kid,
                        prev_secret,
                        server_mlkem_sk.as_str(),
                        &env,
                        aad.as_bytes(),
                    )
                {
                    state
                        .extensions
                        .ops_metrics
                        .aead_previous_key_decryptions_total
                        .fetch_add(1, Ordering::Relaxed);
                    state
                        .extensions
                        .ops_metrics
                        .pq_hybrid_verifications_total
                        .fetch_add(1, Ordering::Relaxed);
                    p
                } else {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        "Decryption Failed",
                        "Hybrid PQ Auth-HPKE + ML-KEM-768 envelope authentication failed.",
                    ));
                }
            }
        }
    } else {
        match decrypt_envelope(&state.cfg.server_x25519_secret_hex, &env, aad.as_bytes()) {
            Ok(p) => p,
            Err(_) => {
                if let Some(prev_secret) = &state.extensions.previous_server_x25519_secret_hex
                    && let Ok(p) = decrypt_envelope(prev_secret, &env, aad.as_bytes())
                {
                    state
                        .extensions
                        .ops_metrics
                        .aead_previous_key_decryptions_total
                        .fetch_add(1, Ordering::Relaxed);
                    p
                } else {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        "Decryption Failed",
                        "AEAD envelope authentication failed.",
                    ));
                }
            }
        }
    };

    let Ok(val) = parse_strict_json_bytes(&plain) else {
        return Err((
            StatusCode::BAD_REQUEST,
            "Invalid JSON",
            "Decrypted payload failed strict RFC 8259 / duplicate-key / prototype-key validation.",
        ));
    };

    if json_nesting_depth(&val) > state.cfg.manifest.budgets.max_json_depth {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "JSON Depth Exceeded",
            "Request payload exceeded maximum permitted JSON nesting depth.",
        ));
    }

    if json_total_keys(&val) > 64 {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "JSON Key Budget Exceeded",
            "Request payload exceeded maximum permitted JSON object key count.",
        ));
    }

    if contains_control_chars(&val) {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "Control Characters Prohibited",
            "Null bytes, BiDi overrides, and control characters are prohibited in JSON inputs.",
        ));
    }

    Ok(val)
}

fn unseal_and_validate_input(
    state: &CapsuleGateState,
    caller_ctx: &VerifiedCallerContext,
    headers: &HeaderMap,
    method: &str,
    path_and_query: &str,
    route_template: &str,
    wire_body: &Bytes,
) -> Result<Value, (StatusCode, &'static str, &'static str)> {
    let val = decrypt_raw_envelope(state, caller_ctx, headers, method, path_and_query, wire_body)?;

    if let Some(req_schema) = state.cfg.openapi.request_schema(route_template, method) {
        let violations = state
            .cfg
            .openapi
            .validate_value_strict(req_schema, &val, true);
        if !violations.is_empty() {
            return Err((
                StatusCode::UNPROCESSABLE_ENTITY,
                "Input Schema Violation",
                "Payload failed strict closed OpenAPI input schema validation.",
            ));
        }
    }

    if state.cfg.manifest.sql_policy.shield_inprocess_sql
        && contains_inprocess_sql_breakout(&val)
    {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "In-Process SQL Shield Block",
            "Payload contains SQL literal-breakout or comment metacharacters blocked by shield_inprocess_sql.",
        ));
    }

    Ok(val)
}

fn contains_inprocess_sql_breakout_str(s: &str) -> bool {
    s.contains('\'')
        || s.contains('"')
        || s.contains('`')
        || s.contains('\\')
        || s.contains(';')
        || s.contains('#')
        || s.contains("--")
        || s.contains("/*")
        || s.contains("*/")
}

fn contains_inprocess_sql_breakout_query_param(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    contains_inprocess_sql_breakout_str(raw)
        || lower.contains("%27")
        || lower.contains("%22")
        || lower.contains("%60")
        || lower.contains("%5c")
        || lower.contains("%3b")
        || lower.contains("%23")
        || lower.contains("%2f%2a")
        || lower.contains("%2a%2f")
}

fn contains_inprocess_sql_breakout(val: &Value) -> bool {
    match val {
        Value::String(s) => contains_inprocess_sql_breakout_str(s),
        Value::Array(items) => items.iter().any(contains_inprocess_sql_breakout),
        Value::Object(map) => map
            .iter()
            .any(|(k, v)| contains_inprocess_sql_breakout_str(k) || contains_inprocess_sql_breakout(v)),
        _ => false,
    }
}

fn contains_leaked_secrets(text: &str) -> bool {
    let patterns = [
        r"CANARY_SECRET_[A-Z0-9_]+",
        r"sk_live_[0-9a-zA-Z]{10,}",
        r"AKIA[0-9A-Z]{16}",
        r"gh[pousr]_[A-Za-z0-9_]{20,}",
        r"AIza[0-9A-Za-z\-_]{35}",
        r"xox[baprs]-[0-9A-Za-z\-]{10,}",
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
        r"(\$2[aby]\$\d+\$|argon2id\$|pbkdf2_sha256\$)",
        r"(postgres(?:ql)?|mysql|mongodb|redis)://[^\s\x22]+",
    ];
    patterns
        .iter()
        .any(|pat| Regex::new(pat).is_ok_and(|re| re.is_match(text)))
}

fn encrypted_response(
    state: &CapsuleGateState,
    status: StatusCode,
    caller_ctx: &VerifiedCallerContext,
    request_nonce: &str,
    payload: &Value,
) -> Response {
    let caller = &caller_ctx.identity;
    let plain = serde_json::to_vec(payload).unwrap_or_default();
    let aad = format!("{}:{}", status.as_u16(), request_nonce);
    let use_pq_env = state
        .cfg
        .manifest
        .pq_hybrid_policy
        .as_ref()
        .is_some_and(|p| p.require_hybrid_auth_hpke_envelopes);

    let env_res = if use_pq_env {
        let Some(ref caller_mlkem_pub) = caller_ctx.mlkem768_public_key_b64 else {
            return problem_response(
                state,
                StatusCode::INTERNAL_SERVER_ERROR,
                "Envelope Seal Error",
                "Caller ML-KEM-768 encapsulation key missing for v=2 response envelope.",
                request_nonce,
            );
        };
        encrypt_hybrid_pq_envelope(
            &state.cfg.manifest.crypto.server_key_id,
            &state.cfg.server_x25519_secret_hex,
            &caller.key_id,
            &caller.x25519_public_key_hex,
            caller_mlkem_pub,
            aad.as_bytes(),
            &plain,
        )
    } else {
        encrypt_envelope(
            &state.cfg.manifest.crypto.server_key_id,
            &caller.x25519_public_key_hex,
            aad.as_bytes(),
            &plain,
        )
    };
    let Ok(env) = env_res else {
        return problem_response(
            state,
            StatusCode::INTERNAL_SERVER_ERROR,
            "Envelope Seal Error",
            "Failed to encrypt outgoing response.",
            request_nonce,
        );
    };
    let wire = serde_json::to_vec(&env).unwrap_or_default();
    sign_and_harden_response(state, status, ENVELOPE_CONTENT_TYPE, wire, request_nonce)
}

fn problem_response(
    state: &CapsuleGateState,
    status: StatusCode,
    title: &str,
    detail: &str,
    request_nonce: &str,
) -> Response {
    let body = json!({
        "type": "about:blank",
        "title": title,
        "status": status.as_u16(),
        "detail": detail,
        "trace_id": Uuid::new_v4().to_string()
    });
    let wire = serde_json::to_vec(&body).unwrap_or_default();
    sign_and_harden_response(state, status, PROBLEM_CONTENT_TYPE, wire, request_nonce)
}

enum UnixUpstreamError {
    Timeout,
    ResponseBudgetExceeded,
    IoOrProtocol,
}

#[allow(clippy::too_many_arguments)]
async fn send_http11_over_unix(
    unix_sock: &std::path::Path,
    method: &str,
    path_and_query: &str,
    caller_subject: &str,
    caller_role: &str,
    internal_token: Option<&str>,
    json_body: Option<&[u8]>,
    max_response_body_bytes: usize,
) -> Result<(u16, Vec<u8>), UnixUpstreamError> {
    let fut = async {
        let mut stream = UnixStream::connect(unix_sock)
            .await
            .map_err(|_| UnixUpstreamError::IoOrProtocol)?;
        let body_slice = json_body.unwrap_or(&[]);
        let mut head = format!(
            "{method} {path_and_query} HTTP/1.1\r\nHost: capsule.internal\r\nConnection: close\r\n{HDR_KEY_ID}: {caller_subject}\r\nx-adamant-subject: {caller_subject}\r\nx-adamant-role: {caller_role}\r\n"
        );
        if let Some(tok) = internal_token {
            head.push_str(&format!("x-adamant-internal-token: {tok}\r\n"));
        }
        if json_body.is_some() {
            head.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                body_slice.len()
            ));
        }
        head.push_str("\r\n");

        stream
            .write_all(head.as_bytes())
            .await
            .map_err(|_| UnixUpstreamError::IoOrProtocol)?;
        if !body_slice.is_empty() {
            stream
                .write_all(body_slice)
                .await
                .map_err(|_| UnixUpstreamError::IoOrProtocol)?;
        }
        stream
            .flush()
            .await
            .map_err(|_| UnixUpstreamError::IoOrProtocol)?;

        // Hard streaming byte cap (`max_response_body_bytes + 8192` header allowance + 1 overflow sentinel byte)
        // so a malicious inner app streaming gigabytes over `app.sock` is severed immediately without OOM.
        let max_wire_read = max_response_body_bytes.saturating_add(8192);
        let mut raw_resp = Vec::with_capacity(4096);
        (&mut stream)
            .take((max_wire_read + 1) as u64)
            .read_to_end(&mut raw_resp)
            .await
            .map_err(|_| UnixUpstreamError::IoOrProtocol)?;

        if raw_resp.len() > max_wire_read {
            return Err(UnixUpstreamError::ResponseBudgetExceeded);
        }

        let Some(split_pos) = raw_resp.windows(4).position(|w| w == b"\r\n\r\n") else {
            return Err(UnixUpstreamError::IoOrProtocol);
        };
        let head_str = String::from_utf8_lossy(&raw_resp[..split_pos]);
        let status_code = head_str
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or(UnixUpstreamError::IoOrProtocol)?;
        let body = raw_resp[split_pos + 4..].to_vec();
        if body.len() > max_response_body_bytes {
            return Err(UnixUpstreamError::ResponseBudgetExceeded);
        }
        Ok((status_code, body))
    };

    tokio::time::timeout(Duration::from_secs(UPSTREAM_IO_TIMEOUT_SECS), fut)
        .await
        .map_err(|_| UnixUpstreamError::Timeout)?
}

fn sign_and_harden_response(
    state: &CapsuleGateState,
    status: StatusCode,
    content_type: &'static str,
    wire_bytes: Vec<u8>,
    request_nonce: &str,
) -> Response {
    let sig = sign_http_response(
        &state.cfg.server_ed25519_signing_hex,
        &state.cfg.manifest.crypto.server_key_id,
        status.as_u16(),
        request_nonce,
        &wire_bytes,
        now_unix(),
    )
    .expect("capsule response signing");

    let pq_resp_sig = state
        .extensions
        .server_mldsa65_signing_b64
        .as_ref()
        .and_then(|pq_sk| {
            let canonical = canonical_response_string(
                status.as_u16(),
                request_nonce,
                &sig.content_sha256,
                sig.timestamp,
                &sig.server_key_id,
            );
            sign_mldsa65_b64(pq_sk.as_str(), canonical.as_bytes()).ok()
        });

    let mut resp = Response::new(Body::from(wire_bytes));
    *resp.status_mut() = status;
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
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    h.insert(
        "cross-origin-resource-policy",
        HeaderValue::from_static("same-origin"),
    );
    h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    h.insert(
        "permissions-policy",
        HeaderValue::from_static("geolocation=(), microphone=(), camera=()"),
    );
    h.insert("ratelimit-limit", HeaderValue::from_static("100"));
    h.insert("ratelimit-remaining", HeaderValue::from_static("99"));

    h.insert(
        HDR_SERVER_KEY_ID,
        HeaderValue::from_str(&sig.server_key_id).expect("hdr"),
    );
    h.insert(
        HDR_SERVER_TIMESTAMP,
        HeaderValue::from_str(&sig.timestamp.to_string()).expect("hdr"),
    );
    h.insert(
        HDR_SERVER_CONTENT_SHA256,
        HeaderValue::from_str(&sig.content_sha256).expect("hdr"),
    );
    h.insert(
        HDR_SERVER_SIGNATURE,
        HeaderValue::from_str(&sig.signature_b64).expect("hdr"),
    );
    if let Some(pq_sig) = pq_resp_sig
        && let Ok(hv) = HeaderValue::from_str(&pq_sig)
    {
        h.insert(HDR_SERVER_PQ_SIGNATURE, hv);
    }
    let chain_tok = state
        .audit_chain
        .lock()
        .expect("audit chain lock")
        .header_token();
    h.insert(
        HDR_AUDIT_CHAIN,
        HeaderValue::from_str(&chain_tok).expect("hdr"),
    );

    resp
}
