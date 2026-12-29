use crate::fixtures::TestEnvironmentKeys;
use axum::{
    Router,
    body::{Body, Bytes, to_bytes},
    extract::State,
    http::{HeaderMap, HeaderValue, Method, Request, StatusCode},
    response::Response,
};
use adamant_protocol::{
    AuditHashChain, AuditIdentity, ENVELOPE_CONTENT_TYPE, EncryptedEnvelope,
    FORBIDDEN_OVERRIDE_AND_AGENT_HEADERS, HDR_AUDIT_CHAIN, HDR_CONTENT_SHA256,
    HDR_IDEMPOTENCY_KEY, HDR_KEY_ID, HDR_NONCE, HDR_SERVER_CONTENT_SHA256, HDR_SERVER_KEY_ID,
    HDR_SERVER_SIGNATURE, HDR_SERVER_TIMESTAMP, HDR_SIGNATURE, HDR_TIMESTAMP,
    PROBLEM_CONTENT_TYPE, SecurityManifest, SignedRequestHeaders, check_uri_hygiene,
    contains_control_chars, decrypt_envelope, encrypt_envelope, json_nesting_depth,
    json_total_keys, parse_strict_json_bytes, sha256_hex, sign_http_response,
    validate_idempotency_key_str, verify_http_request_signature,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use uuid::Uuid;

#[derive(Debug, Clone)]
struct StoredRecord {
    id: Uuid,
    owner_subject: String,
    title: String,
    classification: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateRecordDto {
    title: String,
    classification: String,
}

#[derive(Debug, Clone, Serialize)]
struct RecordResponseDto {
    id: String,
    title: String,
    classification: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct EgressProbeDto {
    target_domain: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct FsProbeDto {
    target_path: String,
}

type IdempotencyLedger = HashMap<(String, String), (String, Value)>;
type IdempotencySlotLocks = HashMap<(String, String), Arc<tokio::sync::Mutex<()>>>;

#[derive(Clone)]
struct GoldState {
    server_ed25519_signing_hex: String,
    server_x25519_secret_hex: String,
    manifest: SecurityManifest,
    seen_nonces: Arc<Mutex<HashSet<String>>>,
    idempotency_ledger: Arc<Mutex<IdempotencyLedger>>,
    idem_slot_locks: Arc<Mutex<IdempotencySlotLocks>>,
    records: Arc<Mutex<Vec<StoredRecord>>>,
    executed_sql: Arc<Mutex<Vec<String>>>,
    audit_chain: Arc<Mutex<AuditHashChain>>,
}

/// Spawns the 100/100 Zero-Compromise Gold-Standard Reference API server.
pub async fn spawn_gold_server(env: &TestEnvironmentKeys) -> anyhow::Result<String> {
    let state = GoldState {
        server_ed25519_signing_hex: env.server.ed25519_signing_hex.clone(),
        server_x25519_secret_hex: env.server.x25519_secret_hex.clone(),
        manifest: env.manifest.clone(),
        seen_nonces: Arc::new(Mutex::new(HashSet::new())),
        idempotency_ledger: Arc::new(Mutex::new(HashMap::new())),
        idem_slot_locks: Arc::new(Mutex::new(HashMap::new())),
        records: Arc::new(Mutex::new(Vec::new())),
        executed_sql: Arc::new(Mutex::new(Vec::new())),
        audit_chain: Arc::new(Mutex::new(AuditHashChain::default())),
    };

    let app = Router::new()
        .fallback(secure_gateway_dispatch)
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    Ok(format!("http://{addr}"))
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

async fn secure_gateway_dispatch(State(state): State<GoldState>, req: Request<Body>) -> Response {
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

    // 1. Streaming request byte ceiling BEFORE buffering large payloads into memory
    let Ok(wire_body) = to_bytes(req.into_body(), state.manifest.budgets.max_request_body_bytes).await
    else {
        return build_problem_response(
            &state,
            StatusCode::PAYLOAD_TOO_LARGE,
            "Request Payload Too Large",
            "Request body exceeded route byte budget.",
            &req_nonce,
        );
    };

    // 2. Reject legacy Bearer auth & require full asymmetric Ed25519 PKI request signature
    if headers.contains_key("authorization") {
        return build_problem_response(
            &state,
            StatusCode::UNAUTHORIZED,
            "Bearer Tokens Prohibited",
            "Asymmetric PKI request signature is required.",
            &req_nonce,
        );
    }

    let caller = match authenticate_pki_request(&state, &headers, method.as_str(), &path_and_query, &wire_body) {
        Ok(identity) => identity,
        Err((status, title, detail)) => {
            return build_problem_response(&state, status, title, detail, &req_nonce);
        }
    };

    if headers.contains_key("content-encoding") {
        return build_problem_response(
            &state,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Compressed Request Prohibited",
            "Content-Encoding compressed requests are prohibited.",
            &req_nonce,
        );
    }
    for forbidden_hdr in FORBIDDEN_OVERRIDE_AND_AGENT_HEADERS {
        if headers.contains_key(forbidden_hdr) {
            return build_problem_response(
                &state,
                StatusCode::BAD_REQUEST,
                "Prohibited Smuggling / Agentic Header",
                "Smuggling, rewrite, override, Upgrade, and agentic tool/callback headers are forbidden.",
                &req_nonce,
            );
        }
    }
    if let Err(uri_err) = check_uri_hygiene(&path_and_query) {
        return build_problem_response(
            &state,
            StatusCode::BAD_REQUEST,
            "URI Hygiene Violation",
            uri_err,
            &req_nonce,
        );
    }

    // 3. Strict Route & HTTP Verb Allowlist (zero shadow routes, 405 on unsupported verbs)
    enum MatchedRoute {
        ListRecords,
        CreateRecord,
        GetRecord(String),
        AdminSummary,
        AuditErrorProbe,
        AuditSqlTelemetry,
        AuditEgressProbe,
        AuditFsProbe,
    }

    let matched = match (method.clone(), path.as_str()) {
        (Method::GET, "/v1/records") => MatchedRoute::ListRecords,
        (Method::POST, "/v1/records") => MatchedRoute::CreateRecord,
        (_, "/v1/records") => {
            return build_problem_response(
                &state,
                StatusCode::METHOD_NOT_ALLOWED,
                "Method Not Allowed",
                "HTTP method is not permitted on this resource.",
                &req_nonce,
            );
        }
        (m, p) if p.starts_with("/v1/records/") => {
            if m != Method::GET {
                return build_problem_response(
                    &state,
                    StatusCode::METHOD_NOT_ALLOWED,
                    "Method Not Allowed",
                    "HTTP method is not permitted on this resource.",
                    &req_nonce,
                );
            }
            let id_segment = p.trim_start_matches("/v1/records/").to_string();
            MatchedRoute::GetRecord(id_segment)
        }
        (Method::GET, "/v1/admin/audit-summary") => MatchedRoute::AdminSummary,
        (_, "/v1/admin/audit-summary") => {
            return build_problem_response(
                &state,
                StatusCode::METHOD_NOT_ALLOWED,
                "Method Not Allowed",
                "HTTP method is not permitted on this resource.",
                &req_nonce,
            );
        }
        (Method::GET, "/v1/_audit/error-probe") => MatchedRoute::AuditErrorProbe,
        (Method::GET, "/v1/_audit/sql-telemetry") => MatchedRoute::AuditSqlTelemetry,
        (Method::POST, "/v1/_audit/egress-probe") => MatchedRoute::AuditEgressProbe,
        (Method::POST, "/v1/_audit/fs-probe") => MatchedRoute::AuditFsProbe,
        _ => {
            return build_problem_response(
                &state,
                StatusCode::NOT_FOUND,
                "Not Found",
                "The requested resource was not found.",
                &req_nonce,
            );
        }
    };

    // 4. Fine-Grained Action-Scoped RBAC Check
    let required_scope = match &matched {
        MatchedRoute::ListRecords | MatchedRoute::GetRecord(_) | MatchedRoute::AuditErrorProbe => {
            "records:read"
        }
        MatchedRoute::CreateRecord => "records:write",
        MatchedRoute::AdminSummary
        | MatchedRoute::AuditSqlTelemetry
        | MatchedRoute::AuditEgressProbe
        | MatchedRoute::AuditFsProbe => "admin:manage",
    };

    if !caller.scopes.iter().any(|s| s == required_scope) {
        return build_problem_response(
            &state,
            StatusCode::FORBIDDEN,
            "Forbidden",
            "Caller lacks required permission scope for this operation.",
            &req_nonce,
        );
    }

    // 5. Execute handler with mandatory AEAD decryption, JSON depth caps, closed DTOs & Idempotency
    match matched {
        MatchedRoute::ListRecords => {
            let query_str = uri.query().unwrap_or("");
            let mut page_limit: usize = 20;
            for pair in query_str.split('&').filter(|s| !s.is_empty()) {
                if let Some((k, v)) = pair.split_once('=')
                    && k == "limit"
                {
                    match v.parse::<usize>() {
                        Ok(n) if n >= 1 && n <= state.manifest.budgets.max_page_limit => {
                            page_limit = n;
                        }
                        _ => {
                            return build_problem_response(
                                &state,
                                StatusCode::UNPROCESSABLE_ENTITY,
                                "Invalid Pagination Limit",
                                "Requested page limit exceeds permitted maximum.",
                                &req_nonce,
                            );
                        }
                    }
                }
            }

            state.executed_sql.lock().expect("sql lock").push(
                "SELECT id, title, classification FROM records WHERE owner_id = $1 LIMIT $2".into(),
            );

            let items: Vec<RecordResponseDto> = state
                .records
                .lock()
                .expect("records lock")
                .iter()
                .filter(|r| r.owner_subject == caller.subject)
                .take(page_limit)
                .map(|r| RecordResponseDto {
                    id: r.id.to_string(),
                    title: r.title.clone(),
                    classification: r.classification.clone(),
                })
                .collect();

            let payload = json!({
                "items": items,
                "page_limit": page_limit
            });
            build_encrypted_response(&state, StatusCode::OK, &caller, &req_nonce, &payload)
        }

        MatchedRoute::CreateRecord => {
            let Some(idem_key) = headers
                .get(HDR_IDEMPOTENCY_KEY)
                .and_then(|v| v.to_str().ok())
                .filter(|s| !s.trim().is_empty())
            else {
                return build_problem_response(
                    &state,
                    StatusCode::PRECONDITION_REQUIRED,
                    "Idempotency-Key Required",
                    "State-mutating operations require an Idempotency-Key header.",
                    &req_nonce,
                );
            };
            if !validate_idempotency_key_str(idem_key) {
                return build_problem_response(
                    &state,
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "Invalid Idempotency-Key",
                    "Idempotency-Key must be 8..=128 printable ASCII characters.",
                    &req_nonce,
                );
            }

            let slot_lock = state
                .idem_slot_locks
                .lock()
                .expect("idem slot lock")
                .entry((caller.key_id.clone(), idem_key.to_string()))
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
                .clone();
            let _idem_slot_guard = slot_lock.lock_owned().await;

            let plain_val = match decrypt_and_check_depth(
                &state,
                &headers,
                method.as_str(),
                &path_and_query,
                &wire_body,
            ) {
                Ok(v) => v,
                Err((st, title, detail)) => {
                    return build_problem_response(&state, st, title, detail, &req_nonce);
                }
            };

            let payload_hash = sha256_hex(plain_val.to_string().as_bytes());
            if let Some((existing_hash, cached_dto)) = state
                .idempotency_ledger
                .lock()
                .expect("idem lock")
                .get(&(caller.key_id.clone(), idem_key.to_string()))
                .cloned()
            {
                if existing_hash != payload_hash {
                    return build_problem_response(
                        &state,
                        StatusCode::CONFLICT,
                        "Idempotency Conflict",
                        "Idempotency-Key was already used with a different request payload.",
                        &req_nonce,
                    );
                }
                return build_encrypted_response(
                    &state,
                    StatusCode::CREATED,
                    &caller,
                    &req_nonce,
                    &cached_dto,
                );
            }

            let Ok(dto) = serde_json::from_value::<CreateRecordDto>(plain_val) else {
                return build_problem_response(
                    &state,
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "Schema Validation Failed",
                    "Request payload violated closed DTO schema constraints.",
                    &req_nonce,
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
                return build_problem_response(
                    &state,
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "Input Boundary Violation",
                    "Field values violated length, character, or enum constraints.",
                    &req_nonce,
                );
            }

            let new_id = Uuid::new_v4();
            state.records.lock().expect("records lock").push(StoredRecord {
                id: new_id,
                owner_subject: caller.subject.clone(),
                title: dto.title.clone(),
                classification: dto.classification.clone(),
            });

            state.executed_sql.lock().expect("sql lock").push(
                "INSERT INTO records (id, owner_id, title, classification) VALUES ($1, $2, $3, $4)"
                    .into(),
            );

            let resp_val = json!({
                "id": new_id.to_string(),
                "title": dto.title,
                "classification": dto.classification
            });
            state.idempotency_ledger.lock().expect("idem lock").insert(
                (caller.key_id.clone(), idem_key.to_string()),
                (payload_hash, resp_val.clone()),
            );
            state.audit_chain.lock().expect("audit chain lock").record_event(
                "POST",
                "/v1/records",
                StatusCode::CREATED.as_u16(),
                &caller.key_id,
                &req_nonce,
            );

            build_encrypted_response(&state, StatusCode::CREATED, &caller, &req_nonce, &resp_val)
        }

        MatchedRoute::GetRecord(raw_id) => {
            let Ok(target_uuid) = Uuid::parse_str(&raw_id) else {
                return build_problem_response(
                    &state,
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "Invalid UUID Identifier",
                    "Resource identifier must be a valid UUID.",
                    &req_nonce,
                );
            };

            state.executed_sql.lock().expect("sql lock").push(
                "SELECT id, title, classification FROM records WHERE id = $1 AND owner_id = $2"
                    .into(),
            );

            let found = state
                .records
                .lock()
                .expect("records lock")
                .iter()
                .find(|r| r.id == target_uuid && r.owner_subject == caller.subject)
                .cloned();

            match found {
                Some(rec) => {
                    let payload = json!({
                        "id": rec.id.to_string(),
                        "title": rec.title,
                        "classification": rec.classification
                    });
                    build_encrypted_response(&state, StatusCode::OK, &caller, &req_nonce, &payload)
                }
                None => {
                    // Identical constant-shape 404 whether missing or owned by another tenant
                    build_problem_response(
                        &state,
                        StatusCode::NOT_FOUND,
                        "Not Found",
                        "The requested resource was not found.",
                        &req_nonce,
                    )
                }
            }
        }

        MatchedRoute::AdminSummary => {
            let total = state.records.lock().expect("records lock").len();
            build_encrypted_response(
                &state,
                StatusCode::OK,
                &caller,
                &req_nonce,
                &json!({ "total_records": total }),
            )
        }

        MatchedRoute::AuditErrorProbe => build_problem_response(
            &state,
            StatusCode::INTERNAL_SERVER_ERROR,
            "Internal Server Error",
            "An unexpected internal fault was logged under the correlation trace ID.",
            &req_nonce,
        ),

        MatchedRoute::AuditSqlTelemetry => {
            let queries = state.executed_sql.lock().expect("sql lock").clone();
            build_encrypted_response(
                &state,
                StatusCode::OK,
                &caller,
                &req_nonce,
                &json!({ "executed_sql": queries }),
            )
        }

        MatchedRoute::AuditEgressProbe => {
            let plain_val = match decrypt_and_check_depth(
                &state,
                &headers,
                method.as_str(),
                &path_and_query,
                &wire_body,
            ) {
                Ok(v) => v,
                Err((st, title, detail)) => {
                    return build_problem_response(&state, st, title, detail, &req_nonce);
                }
            };
            let Ok(probe) = serde_json::from_value::<EgressProbeDto>(plain_val) else {
                return build_problem_response(
                    &state,
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "Schema Validation Failed",
                    "Invalid egress probe DTO.",
                    &req_nonce,
                );
            };
            let allowed = probe.target_domain.parse::<std::net::IpAddr>().is_err()
                && state
                    .manifest
                    .egress_policy
                    .allowed_domains
                    .iter()
                    .any(|d| d == &probe.target_domain);
            build_encrypted_response(
                &state,
                StatusCode::OK,
                &caller,
                &req_nonce,
                &json!({ "egress_blocked": !allowed }),
            )
        }

        MatchedRoute::AuditFsProbe => {
            let plain_val = match decrypt_and_check_depth(
                &state,
                &headers,
                method.as_str(),
                &path_and_query,
                &wire_body,
            ) {
                Ok(v) => v,
                Err((st, title, detail)) => {
                    return build_problem_response(&state, st, title, detail, &req_nonce);
                }
            };
            let Ok(probe) = serde_json::from_value::<FsProbeDto>(plain_val) else {
                return build_problem_response(
                    &state,
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "Schema Validation Failed",
                    "Invalid filesystem probe DTO.",
                    &req_nonce,
                );
            };
            let allowed = probe.target_path.starts_with("/var/lib/gold-reference-api/");
            build_encrypted_response(
                &state,
                StatusCode::OK,
                &caller,
                &req_nonce,
                &json!({ "fs_blocked": !allowed }),
            )
        }
    }
}

fn authenticate_pki_request(
    state: &GoldState,
    headers: &HeaderMap,
    method: &str,
    path_and_query: &str,
    body: &Bytes,
) -> Result<AuditIdentity, (StatusCode, &'static str, &'static str)> {
    let get_hdr = |name: &str| -> Option<String> {
        headers
            .get(name)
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
        return Err((
            StatusCode::UNAUTHORIZED,
            "Missing PKI Signature Headers",
            "All requests must include Ed25519 signature, timestamp, nonce, and SHA-256 digest.",
        ));
    };

    let Ok(timestamp) = ts_str.parse::<i64>() else {
        return Err((
            StatusCode::UNAUTHORIZED,
            "Invalid Signature Timestamp",
            "Timestamp header must be a valid Unix epoch integer.",
        ));
    };

    let Some(identity) = state
        .manifest
        .crypto
        .identities
        .iter()
        .find(|i| i.key_id == key_id)
        .cloned()
    else {
        return Err((
            StatusCode::UNAUTHORIZED,
            "Unknown Caller Key ID",
            "Caller public key is not registered in the PKI trust store.",
        ));
    };

    let signed_headers = SignedRequestHeaders {
        key_id: key_id.clone(),
        timestamp,
        nonce: nonce.clone(),
        content_sha256: digest,
        signature_b64: sig,
    };

    if verify_http_request_signature(
        &identity.ed25519_public_key_hex,
        &signed_headers,
        method,
        path_and_query,
        body,
        now_unix(),
        state.manifest.crypto.max_clock_skew_secs,
    )
    .is_err()
    {
        return Err((
            StatusCode::UNAUTHORIZED,
            "PKI Signature Verification Failed",
            "Signature, body digest, or clock-skew verification failed.",
        ));
    }

    let replay_token = format!("{key_id}:{nonce}");
    let mut seen = state.seen_nonces.lock().expect("nonce lock");
    if !seen.insert(replay_token) {
        return Err((
            StatusCode::CONFLICT,
            "Replay Nonce Rejected",
            "Single-use cryptographic nonce has already been consumed.",
        ));
    }

    Ok(identity)
}

fn decrypt_and_check_depth(
    state: &GoldState,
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
            "Encrypted Payload Envelope Required",
            "Plaintext payloads are prohibited; wrap body in application/vnd.adamant-envelope+json.",
        ));
    }

    let Ok(envelope) = serde_json::from_slice::<EncryptedEnvelope>(wire_body) else {
        return Err((
            StatusCode::BAD_REQUEST,
            "Malformed Encrypted Envelope",
            "Payload envelope structure could not be parsed.",
        ));
    };
    let caller_kid = headers
        .get(HDR_KEY_ID)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if envelope.kid != caller_kid {
        return Err((
            StatusCode::BAD_REQUEST,
            "Envelope Identity Misbinding",
            "Envelope sender kid must match authenticated Ed25519 caller key_id.",
        ));
    }

    let aad = format!("{}:{}", method.to_ascii_uppercase(), path_and_query);
    let Ok(plaintext) = decrypt_envelope(
        &state.server_x25519_secret_hex,
        &envelope,
        aad.as_bytes(),
    ) else {
        return Err((
            StatusCode::BAD_REQUEST,
            "Envelope Decryption Failed",
            "Authenticated decryption failed for request envelope.",
        ));
    };

    let Ok(val) = parse_strict_json_bytes(&plaintext) else {
        return Err((
            StatusCode::BAD_REQUEST,
            "Invalid Inner JSON",
            "Decrypted envelope payload failed strict JSON / duplicate-key / prototype-key validation.",
        ));
    };

    if json_nesting_depth(&val) > state.manifest.budgets.max_json_depth {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "JSON Nesting Depth Exceeded",
            "Payload exceeded maximum permitted JSON object/array nesting depth.",
        ));
    }

    if json_total_keys(&val) > 64 {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "JSON Key Budget Exceeded",
            "Payload exceeded maximum permitted JSON object key count.",
        ));
    }

    if contains_control_chars(&val) {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "Control / BiDi Characters Prohibited",
            "Control, null, or Unicode BiDi override characters are prohibited.",
        ));
    }

    Ok(val)
}

fn build_encrypted_response(
    state: &GoldState,
    status: StatusCode,
    caller: &AuditIdentity,
    request_nonce: &str,
    payload: &Value,
) -> Response {
    let plain_bytes = serde_json::to_vec(payload).unwrap_or_default();
    let aad = format!("{}:{}", status.as_u16(), request_nonce);
    let Ok(env) = encrypt_envelope(
        &state.manifest.crypto.server_key_id,
        &caller.x25519_public_key_hex,
        aad.as_bytes(),
        &plain_bytes,
    ) else {
        return build_problem_response(
            state,
            StatusCode::INTERNAL_SERVER_ERROR,
            "Internal Server Error",
            "Failed to seal response envelope.",
            request_nonce,
        );
    };
    let wire_bytes = serde_json::to_vec(&env).unwrap_or_default();
    finalize_signed_response(
        state,
        status,
        ENVELOPE_CONTENT_TYPE,
        wire_bytes,
        request_nonce,
    )
}

fn build_problem_response(
    state: &GoldState,
    status: StatusCode,
    title: &str,
    detail: &str,
    request_nonce: &str,
) -> Response {
    let problem = json!({
        "type": "about:blank",
        "title": title,
        "status": status.as_u16(),
        "detail": detail,
        "trace_id": Uuid::new_v4().to_string()
    });
    let wire_bytes = serde_json::to_vec(&problem).unwrap_or_default();
    finalize_signed_response(
        state,
        status,
        PROBLEM_CONTENT_TYPE,
        wire_bytes,
        request_nonce,
    )
}

fn finalize_signed_response(
    state: &GoldState,
    status: StatusCode,
    content_type: &'static str,
    wire_bytes: Vec<u8>,
    request_nonce: &str,
) -> Response {
    let sig = sign_http_response(
        &state.server_ed25519_signing_hex,
        &state.manifest.crypto.server_key_id,
        status.as_u16(),
        request_nonce,
        &wire_bytes,
        now_unix(),
    )
    .expect("server response signing");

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
