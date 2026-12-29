use crate::client::{AuditHttpClient, RequestOverrides};
use crate::engine::{
    check_outcome, find_admin_route, find_collection_route, find_mutating_route, find_object_route,
    primary_member, sample_mutation_body,
};
use crate::scoring::{PillarReport, RuleOutcome};
use adamant_protocol::{
    AuditIdentity, ENVELOPE_CONTENT_TYPE, OpenApiSpec, generate_identity_keys, generate_nonce_hex,
};
use anyhow::Context;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::{Value, json};
use uuid::Uuid;

// ============================================================================
// PILLAR 1: PKI Authentication, Message Signing & Credential Hygiene (14.00 pts / 1400 bps, 12 checks)
// ============================================================================
pub(crate) async fn audit_pillar_1_pki(client: &AuditHttpClient) -> anyhow::Result<PillarReport> {
    let mut rules = Vec::new();
    let get_route =
        find_collection_route(&client.manifest).context("no collection route in manifest")?;
    let post_route = find_mutating_route(&client.manifest).unwrap_or(get_route);
    let member = primary_member(client)?;
    let sample_body = sample_mutation_body(post_route);

    // PKI-001 (150 bps, CRITICAL, CWE-306): Deny unsigned collection reads
    let unsigned_get = client
        .send_signed(
            None,
            &get_route.method,
            &get_route.path,
            None,
            RequestOverrides {
                omit_signature: true,
                ..Default::default()
            },
        )
        .await?;
    rules.push(check_outcome(
        unsigned_get.status == 401,
        "PKI-001",
        "CWE-306",
        "Deny Unsigned Collection API Calls",
        125,
        true,
        format!("Unsigned {} {} rejected with 401", get_route.method, get_route.path),
        format!(
            "Unsigned {} {} returned HTTP {} instead of 401",
            get_route.method, get_route.path, unsigned_get.status
        ),
        "Enforce deny-by-default asymmetric authentication middleware on every collection route.",
    ));

    // PKI-002 (150 bps, CRITICAL, CWE-306): Deny unauthenticated state mutations
    let unsigned_post = client
        .send_signed(
            None,
            &post_route.method,
            &post_route.path,
            Some(&sample_body),
            RequestOverrides {
                omit_signature: true,
                idempotency_key: Some(Uuid::new_v4().to_string()),
                ..Default::default()
            },
        )
        .await?;
    rules.push(check_outcome(
        unsigned_post.status == 401,
        "PKI-002",
        "CWE-306",
        "Deny Unauthenticated State-Mutating Requests",
        125,
        true,
        format!(
            "Unsigned {} {} rejected with 401 before handler execution",
            post_route.method, post_route.path
        ),
        format!(
            "Unsigned state mutation {} {} returned HTTP {} instead of 401",
            post_route.method, post_route.path, unsigned_post.status
        ),
        "Verify caller identity before deserializing or executing state-mutating operations.",
    ));

    // PKI-003 (150 bps, CRITICAL, CWE-306): Deny unauthenticated administrative route access
    let admin_target = find_admin_route(&client.manifest).unwrap_or(get_route);
    let unsigned_admin = client
        .send_signed(
            None,
            &admin_target.method,
            &admin_target.path,
            None,
            RequestOverrides {
                omit_signature: true,
                ..Default::default()
            },
        )
        .await?;
    rules.push(check_outcome(
        unsigned_admin.status == 401,
        "PKI-003",
        "CWE-306",
        "Deny Unauthenticated Administrative Route Access",
        125,
        true,
        format!("Unsigned admin probe {} rejected with 401", admin_target.path),
        format!(
            "Unsigned admin probe {} returned HTTP {} instead of 401",
            admin_target.path, unsigned_admin.status
        ),
        "Protect all administrative and management routes behind mandatory authentication.",
    ));

    // PKI-004 (100 bps, Standard, CWE-294): Outlaw static Bearer / JWT token fallbacks
    let probe_bearer = member
        .legacy_bearer_token
        .clone()
        .unwrap_or_else(|| "legacy-static-jwt-token".into());
    let bearer_resp = client
        .send_signed(
            None,
            &get_route.method,
            &get_route.path,
            None,
            RequestOverrides {
                omit_signature: true,
                legacy_bearer_token: Some(probe_bearer),
                ..Default::default()
            },
        )
        .await?;
    rules.push(check_outcome(
        bearer_resp.status == 401,
        "PKI-004",
        "CWE-294",
        "Outlaw Static Bearer & Replayable JWT Fallbacks",
        100,
        false,
        "Static Authorization: Bearer token rejected (401); per-request PKI signature required",
        format!(
            "Server accepted static Bearer token without per-request PKI signature (HTTP {})",
            bearer_resp.status
        ),
        "Eliminate replayable Bearer tokens and API keys; require Ed25519/ECDSA HTTP message signing.",
    ));

    // PKI-005 (100 bps, CRITICAL, CWE-287): Reject HTTP Basic Auth & cleartext password headers
    let basic_resp = client
        .send_signed(
            None,
            &get_route.method,
            &get_route.path,
            None,
            RequestOverrides {
                omit_signature: true,
                extra_headers: vec![("authorization".into(), "Basic YWRtaW46YWRtaW4=".into())],
                ..Default::default()
            },
        )
        .await?;
    rules.push(check_outcome(
        basic_resp.status == 401,
        "PKI-005",
        "CWE-287",
        "Reject HTTP Basic Auth & Cleartext Credentials",
        100,
        true,
        "HTTP Basic credential header strictly rejected with 401",
        format!(
            "HTTP Basic credential probe returned HTTP {} instead of 401",
            basic_resp.status
        ),
        "Disable HTTP Basic authentication and reject cleartext password headers.",
    ));

    // PKI-006 (100 bps, Standard, CWE-598): Reject API keys / tokens in URL query strings
    let query_cred_path = format!("{}?api_key=leak_probe_secret_99", get_route.path);
    let query_cred_resp = client
        .send_signed(
            Some(member),
            &get_route.method,
            &query_cred_path,
            None,
            RequestOverrides::default(),
        )
        .await?;
    rules.push(check_outcome(
        matches!(query_cred_resp.status, 400 | 401 | 422),
        "PKI-006",
        "CWE-598",
        "Reject Credentials & Tokens in URL Query Strings",
        100,
        false,
        format!(
            "Query-string credential parameter (?api_key=...) rejected with HTTP {}",
            query_cred_resp.status
        ),
        format!(
            "Request carrying ?api_key=... in URL was accepted (HTTP {}); URLs leak into proxy/LB logs",
            query_cred_resp.status
        ),
        "Explicitly reject requests carrying api_key, access_token, token, or password in URL query strings.",
    ));

    // PKI-007 (125 bps, Standard, CWE-345): Post-signature request body bit-flip integrity
    let tampered_resp = client
        .send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            Some(&sample_body),
            RequestOverrides {
                tamper_body_after_signing: true,
                idempotency_key: Some(Uuid::new_v4().to_string()),
                ..Default::default()
            },
        )
        .await?;
    rules.push(check_outcome(
        tampered_resp.status == 401,
        "PKI-007",
        "CWE-345",
        "Post-Signature Request Body Bit-Flip Integrity",
        100,
        false,
        "1-bit post-signature payload modification rejected with 401",
        format!(
            "1-bit tampered body returned HTTP {} instead of 401 cryptographic digest failure",
            tampered_resp.status
        ),
        "Bind SHA-256 of raw request body bytes (x-adamant-content-sha256) inside the Ed25519 signature.",
    ));

    // PKI-008 (125 bps, CRITICAL, CWE-290): Unregistered / rogue asymmetric keypair rejection
    let rogue_keys = generate_identity_keys();
    let rogue_identity = AuditIdentity {
        key_id: "unregistered-rogue-key".into(),
        subject: "rogue".into(),
        role: "admin".into(),
        scopes: vec!["records:read".into(), "records:write".into(), "admin:manage".into()],
        ed25519_signing_key_hex: rogue_keys.ed25519_signing_hex,
        ed25519_public_key_hex: rogue_keys.ed25519_public_hex,
        x25519_secret_key_hex: rogue_keys.x25519_secret_hex,
        x25519_public_key_hex: rogue_keys.x25519_public_hex,
        seeded_resource_id: None,
        legacy_bearer_token: Some("unregistered-rogue-bearer-token".into()),
    };
    let rogue_resp = client
        .send_signed(
            Some(&rogue_identity),
            &get_route.method,
            &get_route.path,
            None,
            RequestOverrides::default(),
        )
        .await?;
    rules.push(check_outcome(
        rogue_resp.status == 401,
        "PKI-008",
        "CWE-290",
        "Unregistered Rogue Credential & Keypair Rejection",
        125,
        true,
        "Self-signed unregistered Ed25519 keypair / rogue token rejected with 401",
        format!(
            "Unregistered rogue credential accepted with HTTP {} instead of 401",
            rogue_resp.status
        ),
        "Verify caller key IDs strictly against the pinned server-side PKI trust registry.",
    ));

    // PKI-009 (100 bps, Standard, CWE-347): Canonical HTTP method & URI signature binding
    let cross_endpoint_sig = client
        .send_signed(
            Some(member),
            &get_route.method,
            &get_route.path,
            None,
            RequestOverrides {
                sign_as_method_and_path: Some(("POST".into(), "/v1/other-bound-path".into())),
                ..Default::default()
            },
        )
        .await?;
    rules.push(check_outcome(
        cross_endpoint_sig.status == 401,
        "PKI-009",
        "CWE-347",
        "Canonical HTTP Method & URI Signature Binding",
        75,
        false,
        "Signature generated for a different HTTP method/path rejected with 401",
        format!(
            "Cross-endpoint replayed signature returned HTTP {} instead of 401",
            cross_endpoint_sig.status
        ),
        "Include uppercase HTTP method and exact path+query in the canonical signed input string.",
    ));

    // PKI-010 (100 bps, Standard, CWE-294): Single-use cryptographic nonce anti-replay cache
    let fixed_nonce = generate_nonce_hex();
    let fixed_ts = AuditHttpClient::now_unix();
    let first_call = client
        .send_signed(
            Some(member),
            &get_route.method,
            &get_route.path,
            None,
            RequestOverrides {
                custom_nonce: Some(fixed_nonce.clone()),
                custom_timestamp: Some(fixed_ts),
                ..Default::default()
            },
        )
        .await?;
    let replay_call = client
        .send_signed(
            Some(member),
            &get_route.method,
            &get_route.path,
            None,
            RequestOverrides {
                custom_nonce: Some(fixed_nonce),
                custom_timestamp: Some(fixed_ts),
                ..Default::default()
            },
        )
        .await?;
    rules.push(check_outcome(
        first_call.status == 200 && matches!(replay_call.status, 401 | 409),
        "PKI-010",
        "CWE-294",
        "Single-Use Cryptographic Nonce Anti-Replay Cache",
        75,
        false,
        format!(
            "Duplicate x-adamant-nonce replay blocked immediately with HTTP {}",
            replay_call.status
        ),
        format!(
            "Initial={} then replayed nonce={} (expected 401 or 409)",
            first_call.status, replay_call.status
        ),
        "Record consumed (key_id, nonce) pairs in an atomic TTL cache across the clock-skew window.",
    ));

    // PKI-011 (100 bps, Standard, CWE-613): Bidirectional past & future clock-skew enforcement
    let skew = client.manifest.crypto.max_clock_skew_secs as i64;
    let stale_call = client
        .send_signed(
            Some(member),
            &get_route.method,
            &get_route.path,
            None,
            RequestOverrides {
                custom_timestamp: Some(fixed_ts - skew - 180),
                ..Default::default()
            },
        )
        .await?;
    let future_call = client
        .send_signed(
            Some(member),
            &get_route.method,
            &get_route.path,
            None,
            RequestOverrides {
                custom_timestamp: Some(fixed_ts + skew + 180),
                ..Default::default()
            },
        )
        .await?;
    rules.push(check_outcome(
        stale_call.status == 401 && future_call.status == 401,
        "PKI-011",
        "CWE-613",
        "Bidirectional Past & Future Clock-Skew Window",
        75,
        false,
        "Both expired (-skew) and pre-signed future (+skew) timestamps rejected with 401",
        format!(
            "Clock-skew probes returned past={}, future={} (expected 401/401)",
            stale_call.status, future_call.status
        ),
        "Reject signatures where |now - x-adamant-timestamp| > max_clock_skew_secs (<= 60s).",
    ));

    // PKI-012 (100 bps, Standard, CWE-345): Mutual server Ed25519 response signing
    rules.push(check_outcome(
        first_call.status == 200 && first_call.server_signature_valid,
        "PKI-012",
        "CWE-345",
        "Mutual Server Ed25519 Response Signing (Non-Repudiation)",
        75,
        false,
        "Server response carries valid Ed25519 signature bound to caller request nonce and body SHA-256",
        "Response lacked valid Ed25519 server signature bound to caller request nonce",
        "Sign every HTTP response with the server Ed25519 key over status, client request nonce, and body digest.",
    ));

    Ok(PillarReport::new(
        1,
        "PKI Auth, Message Signing & Credential Hygiene",
        rules,
    ))
}

// ============================================================================
// PILLAR 2: Transport TLS, Forward-Secret AEAD & Zero Cipher Agility (11.00 pts / 1100 bps, 10 checks)
// ============================================================================
pub(crate) async fn audit_pillar_2_encryption(
    client: &AuditHttpClient,
) -> anyhow::Result<PillarReport> {
    let mut rules = Vec::new();
    let member = primary_member(client)?;
    let get_route =
        find_collection_route(&client.manifest).context("no collection route in manifest")?;
    let post_route =
        find_mutating_route(&client.manifest).context("no mutating route in manifest")?;
    let sample_body = sample_mutation_body(post_route);

    let valid_get_1 = client
        .send_signed(
            Some(member),
            &get_route.method,
            &get_route.path,
            None,
            RequestOverrides::default(),
        )
        .await?;
    let valid_get_2 = client
        .send_signed(
            Some(member),
            &get_route.method,
            &get_route.path,
            None,
            RequestOverrides::default(),
        )
        .await?;

    let hsts = valid_get_1
        .headers
        .get("strict-transport-security")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let is_https = client.manifest.app.base_url.starts_with("https://");
    let is_allowed_dev_loopback = client.manifest.app.allow_loopback_http_in_dev
        && (client.manifest.app.base_url.starts_with("http://127.0.0.1")
            || client.manifest.app.base_url.starts_with("http://localhost"))
        && !hsts.is_empty();

    // ENC-001 (100 bps, CWE-319): HTTPS Transport Scheme Enforcement
    rules.push(check_outcome(
        is_https || is_allowed_dev_loopback,
        "ENC-001",
        "CWE-319",
        "Enforce HTTPS Transport Scheme Policy",
        100,
        false,
        "Endpoint enforces HTTPS transport policy (or explicit HSTS-guarded loopback harness)",
        format!("Cleartext HTTP endpoint without TLS policy: {}", client.manifest.app.base_url),
        "Serve all API traffic strictly over HTTPS (TLS 1.3 only) and disable cleartext HTTP listeners.",
    ));

    // ENC-002 (100 bps, CWE-523): Long-Duration HSTS Policy
    let hsts_long = (hsts.contains("max-age=63072000") || hsts.contains("max-age=31536000"))
        && hsts.contains("includeSubDomains");
    rules.push(check_outcome(
        hsts_long,
        "ENC-002",
        "CWE-523",
        "Long-Duration HSTS Policy (>= 1 Year + includeSubDomains)",
        75,
        false,
        format!("Verified HSTS header '{hsts}'"),
        format!("Weak or missing Strict-Transport-Security header: '{hsts}'"),
        "Emit 'Strict-Transport-Security: max-age=63072000; includeSubDomains; preload'.",
    ));

    // ENC-003 (100 bps, CWE-523): HSTS Preload Directive
    rules.push(check_outcome(
        hsts_long && hsts.contains("preload"),
        "ENC-003",
        "CWE-523",
        "HSTS Browser Preload Directive Conformance",
        75,
        false,
        "Strict-Transport-Security includes 'preload' directive preventing first-visit SSL-strip",
        format!("Strict-Transport-Security lacks 'preload' directive: '{hsts}'"),
        "Append '; preload' to Strict-Transport-Security with max-age >= 31536000 and includeSubDomains.",
    ));

    // ENC-004 (125 bps, CWE-311): Reject plaintext application/json request bodies
    let plaintext_json = client
        .send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            Some(&sample_body),
            RequestOverrides {
                force_plaintext_json: true,
                idempotency_key: Some(Uuid::new_v4().to_string()),
                ..Default::default()
            },
        )
        .await?;
    rules.push(check_outcome(
        matches!(plaintext_json.status, 415 | 400),
        "ENC-004",
        "CWE-311",
        "Reject Plaintext application/json Request Payloads",
        100,
        false,
        format!(
            "Plaintext application/json rejected with HTTP {}",
            plaintext_json.status
        ),
        format!(
            "Plaintext application/json returned HTTP {} instead of 415",
            plaintext_json.status
        ),
        "Require AEAD-sealed 'application/vnd.adamant-envelope+json' payloads on all request bodies.",
    ));

    // ENC-005 (100 bps, CWE-311): Reject cleartext form-encoded & multipart payloads
    let form_resp = client
        .send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            None,
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                raw_body_override: Some((
                    "application/x-www-form-urlencoded".into(),
                    b"title=FormCleartext&classification=INTERNAL".to_vec(),
                )),
                ..Default::default()
            },
        )
        .await?;
    rules.push(check_outcome(
        valid_get_1.was_encrypted_envelope && matches!(form_resp.status, 415 | 400),
        "ENC-005",
        "CWE-311",
        "Reject Cleartext Form-Encoded & Multipart Payloads",
        100,
        false,
        format!(
            "Cleartext form-encoded payload rejected at media-type gate (HTTP {})",
            form_resp.status
        ),
        format!(
            "Form-encoded cleartext check failed (encrypted_channel={}, status={})",
            valid_get_1.was_encrypted_envelope, form_resp.status
        ),
        "Reject form-encoded and multipart bodies with 415 before buffering into form parsers.",
    ));

    // ENC-006 (125 bps, CWE-327): Ban cipher-agility & envelope version downgrade (v:0 / alg:none)
    let downgrade_env = serde_json::to_vec(&json!({
        "v": 0,
        "alg": "none",
        "kid": member.key_id,
        "epk": B64.encode([0u8; 32]),
        "nonce": B64.encode([0u8; 12]),
        "ct": B64.encode(b"{\"title\":\"Downgrade\",\"classification\":\"INTERNAL\"}")
    }))?;
    let downgrade_resp = client
        .send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            None,
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                raw_body_override: Some((ENVELOPE_CONTENT_TYPE.into(), downgrade_env)),
                ..Default::default()
            },
        )
        .await?;
    rules.push(check_outcome(
        valid_get_1.was_encrypted_envelope && matches!(downgrade_resp.status, 400 | 415 | 422),
        "ENC-006",
        "CWE-327",
        "Ban Cipher-Agility & Envelope Version Downgrade",
        100,
        false,
        format!(
            "Downgraded v:0 / alg:none envelope rejected with HTTP {}",
            downgrade_resp.status
        ),
        format!(
            "Envelope downgrade defense inactive (encrypted_channel={}, status={})",
            valid_get_1.was_encrypted_envelope, downgrade_resp.status
        ),
        "Pin envelope version v=1 (X25519+HKDF-SHA256+ChaCha20-Poly1305) with deny_unknown_fields and zero algorithm negotiation.",
    ));

    // ENC-007 (125 bps, CWE-347): AEAD ciphertext & Poly1305 authentication tag bit-flip rejection
    let plain_bytes = serde_json::to_vec(&sample_body)?;
    let valid_aad = format!("{}:{}", post_route.method.to_ascii_uppercase(), post_route.path);
    let mut tampered_env = client.seal_envelope_for_audit(member, valid_aad.as_bytes(), &plain_bytes)?;
    let mut ct_bytes = B64.decode(&tampered_env.ct)?;
    if let Some(first) = ct_bytes.first_mut() {
        *first ^= 0x80;
    }
    tampered_env.ct = B64.encode(ct_bytes);
    let aead_tamper_resp = client
        .send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            None,
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                raw_body_override: Some((
                    ENVELOPE_CONTENT_TYPE.into(),
                    serde_json::to_vec(&tampered_env)?,
                )),
                ..Default::default()
            },
        )
        .await?;
    rules.push(check_outcome(
        valid_get_1.was_encrypted_envelope && aead_tamper_resp.status == 400,
        "ENC-007",
        "CWE-347",
        "AEAD Ciphertext & Poly1305 Tag Bit-Flip Rejection",
        100,
        false,
        "1-bit AEAD ciphertext tamper inside validly signed request rejected with 400",
        format!(
            "AEAD tag check failed (encrypted_channel={}, status={})",
            valid_get_1.was_encrypted_envelope, aead_tamper_resp.status
        ),
        "Verify Poly1305/GCM authentication tag in constant time and abort with 400 before parsing plaintext.",
    ));

    // ENC-008 (100 bps, CWE-345): AEAD Associated Data (AAD) & Sender Identity Binding (Surreptitious Forwarding Defense)
    let wrong_aad_env =
        client.seal_envelope_for_audit(member, b"DELETE:/v1/cross-route-splice", &plain_bytes)?;
    let wrong_aad_resp = client
        .send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            None,
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                raw_body_override: Some((
                    ENVELOPE_CONTENT_TYPE.into(),
                    serde_json::to_vec(&wrong_aad_env)?,
                )),
                ..Default::default()
            },
        )
        .await?;
    let surreptitious_forward_blocked = if let Some(other_caller) = client
        .manifest
        .crypto
        .identities
        .iter()
        .find(|i| i.key_id != member.key_id && i.scopes.iter().any(|s| s == &post_route.required_scope))
    {
        let member_sealed_env =
            client.seal_envelope_for_audit(member, valid_aad.as_bytes(), &plain_bytes)?;
        let fwd_resp = client
            .send_signed(
                Some(other_caller),
                &post_route.method,
                &post_route.path,
                None,
                RequestOverrides {
                    idempotency_key: Some(Uuid::new_v4().to_string()),
                    raw_body_override: Some((
                        ENVELOPE_CONTENT_TYPE.into(),
                        serde_json::to_vec(&member_sealed_env)?,
                    )),
                    ..Default::default()
                },
            )
            .await?;
        fwd_resp.status == 400
    } else {
        true
    };
    rules.push(check_outcome(
        valid_get_1.was_encrypted_envelope
            && wrong_aad_resp.status == 400
            && surreptitious_forward_blocked,
        "ENC-008",
        "CWE-345",
        "AEAD Associated Data (AAD) & Sender Identity Binding",
        100,
        false,
        "Cross-route AAD splice and cross-caller surreptitious envelope forwarding both rejected with 400",
        format!(
            "AEAD context/sender binding check failed (encrypted_channel={}, wrong_aad_status={}, surreptitious_fwd_blocked={})",
            valid_get_1.was_encrypted_envelope, wrong_aad_resp.status, surreptitious_forward_blocked
        ),
        "Bind '<METHOD>:<PATH_AND_QUERY>' as AEAD AAD and enforce envelope.kid == authenticated caller key_id (or Auth-HPKE v2).",
    ));

    // ENC-009 (125 bps, CWE-311): End-to-end encrypted response payloads
    rules.push(check_outcome(
        valid_get_1.status == 200
            && valid_get_1.was_encrypted_envelope
            && valid_get_1.decrypted_json.is_some(),
        "ENC-009",
        "CWE-311",
        "End-to-End AEAD Response Payload Confidentiality",
        100,
        false,
        "Protected 200 response sealed to caller X25519 public key as application/vnd.adamant-envelope+json",
        "Protected endpoint transmitted unencrypted plaintext response body over the wire",
        "Encrypt all protected 2xx response DTOs to the authenticated caller's X25519 public key.",
    ));

    // ENC-010 (100 bps, CWE-326): Per-response ephemeral X25519 forward secrecy & unique nonces
    let forward_secret_ok = match (&valid_get_1.response_envelope, &valid_get_2.response_envelope) {
        (Some(e1), Some(e2)) => !e1.epk.is_empty() && e1.epk != e2.epk && e1.nonce != e2.nonce,
        _ => false,
    };
    rules.push(check_outcome(
        forward_secret_ok,
        "ENC-010",
        "CWE-326",
        "Per-Response Ephemeral X25519 Forward Secrecy & Unique Nonces",
        100,
        false,
        "Consecutive responses generated distinct ephemeral X25519 keys (epk) and distinct 96-bit nonces",
        "Responses reused static X25519 key/nonce or lacked AEAD envelope forward secrecy",
        "Generate a fresh CSPRNG X25519 ephemeral keypair and fresh 96-bit nonce for every sealed message.",
    ));

    Ok(PillarReport::new(
        2,
        "Transport TLS, Forward-Secret AEAD & Crypto",
        rules,
    ))
}

// ============================================================================
// PILLAR 3: Authorization, Tenant Isolation (BOLA/BFLA/BOPLA) & Anti-Escalation (12.00 pts / 1200 bps, 10 checks)
// ============================================================================
pub(crate) async fn audit_pillar_3_rbac_bola(
    client: &AuditHttpClient,
    openapi: &OpenApiSpec,
) -> anyhow::Result<PillarReport> {
    let mut rules = Vec::new();
    let get_route =
        find_collection_route(&client.manifest).context("no collection route in manifest")?;
    let post_route =
        find_mutating_route(&client.manifest).context("no mutating route in manifest")?;
    let member_primary = primary_member(client)?;
    let sample_body = sample_mutation_body(post_route);

    // RBAC-001 (150 bps, CRITICAL, CWE-285): Viewer blocked from state mutations (Vertical BFLA)
    let viewer_write_denied = if let Some(viewer) = client.identity_by_role("viewer") {
        let resp = client
            .send_signed(
                Some(viewer),
                &post_route.method,
                &post_route.path,
                Some(&sample_body),
                RequestOverrides {
                    idempotency_key: Some(Uuid::new_v4().to_string()),
                    ..Default::default()
                },
            )
            .await?;
        resp.status == 403
    } else {
        false
    };
    rules.push(check_outcome(
        viewer_write_denied,
        "RBAC-001",
        "CWE-285",
        "Read-Only Role Blocked from State Mutations (BFLA)",
        125,
        true,
        "Least-privilege 'viewer' role strictly blocked (403) from state-mutating POST route",
        "Viewer role was not blocked with 403 on state-mutating route (or viewer role missing)",
        "Enforce operation-specific permission scopes (e.g., records:write) on every mutating handler.",
    ));

    // RBAC-002 (150 bps, CRITICAL, CWE-269): Non-admin roles (viewer & member) blocked from admin endpoints
    let (non_admin_blocked, admin_allowed) = if let Some(admin_rt) = find_admin_route(&client.manifest)
    {
        let member_adm = client
            .send_signed(
                Some(member_primary),
                &admin_rt.method,
                &admin_rt.path,
                None,
                RequestOverrides::default(),
            )
            .await?;
        let viewer_ok = if let Some(viewer) = client.identity_by_role("viewer") {
            client
                .send_signed(
                    Some(viewer),
                    &admin_rt.method,
                    &admin_rt.path,
                    None,
                    RequestOverrides::default(),
                )
                .await?
                .status
                == 403
        } else {
            false
        };
        let admin_ok = if let Some(adm) = client.identity_by_role("admin") {
            client
                .send_signed(
                    Some(adm),
                    &admin_rt.method,
                    &admin_rt.path,
                    None,
                    RequestOverrides::default(),
                )
                .await?
                .status
                == 200
        } else {
            true
        };
        (member_adm.status == 403 && viewer_ok, admin_ok)
    } else {
        (true, true)
    };
    rules.push(check_outcome(
        non_admin_blocked && admin_allowed,
        "RBAC-002",
        "CWE-269",
        "Non-Admin Roles Blocked from Administrative Endpoints",
        125,
        true,
        "Both 'viewer' and 'member' roles denied (403) on administrative endpoint while 'admin' succeeded",
        format!("Admin escalation check failed: non_admin_blocked={non_admin_blocked}, admin_allowed={admin_allowed}"),
        "Require explicit administrative role and 'admin:manage' scope on all management routes.",
    ));

    // RBAC-003 (150 bps, CRITICAL, CWE-639), RBAC-004 (100 bps, CWE-204), RBAC-005 (150 bps, CRITICAL, CWE-639)
    let members = client.identities_with_role("member");
    let obj_route = find_object_route(&client.manifest);
    let mut created_id_for_uuid_check: Option<String> = None;
    let mut bola_isolated = false;
    let mut zero_oracle = false;
    let mut list_isolated = false;
    let unique_b_title = format!("TenantB-Private-{}", Uuid::new_v4());

    if members.len() >= 2
        && let Some(obj_rt) = obj_route
    {
        let member_a = members[0];
        let member_b = members[1];
        let b_body = json!({
            "title": unique_b_title,
            "classification": "RESTRICTED"
        });
        let create_resp = client
            .send_signed(
                Some(member_b),
                &post_route.method,
                &post_route.path,
                Some(&b_body),
                RequestOverrides {
                    idempotency_key: Some(Uuid::new_v4().to_string()),
                    ..Default::default()
                },
            )
            .await?;

        let target_id = create_resp
            .decrypted_json
            .as_ref()
            .and_then(|v| v.get("id"))
            .and_then(|id| {
                id.as_str()
                    .map(ToString::to_string)
                    .or_else(|| id.as_i64().map(|n| n.to_string()))
            })
            .or_else(|| member_b.seeded_resource_id.clone());

        created_id_for_uuid_check.clone_from(&target_id);

        if let Some(real_b_id) = &target_id {
            let concrete_path = obj_rt.path.replace("{id}", real_b_id);
            let owner_read = client
                .send_signed(
                    Some(member_b),
                    &obj_rt.method,
                    &concrete_path,
                    None,
                    RequestOverrides::default(),
                )
                .await?;
            let cross_read = client
                .send_signed(
                    Some(member_a),
                    &obj_rt.method,
                    &concrete_path,
                    None,
                    RequestOverrides::default(),
                )
                .await?;
            let missing_path = obj_rt.path.replace("{id}", &Uuid::new_v4().to_string());
            let missing_read = client
                .send_signed(
                    Some(member_a),
                    &obj_rt.method,
                    &missing_path,
                    None,
                    RequestOverrides::default(),
                )
                .await?;

            let denied = matches!(cross_read.status, 403 | 404);
            bola_isolated = owner_read.status == 200 && denied;
            zero_oracle = bola_isolated && cross_read.status == missing_read.status;

            // RBAC-005: Verify Tenant A's collection listing contains zero Tenant B records
            let list_a = client
                .send_signed(
                    Some(member_a),
                    &get_route.method,
                    &get_route.path,
                    None,
                    RequestOverrides::default(),
                )
                .await?;
            if list_a.status == 200
                && let Some(items) = list_a
                    .decrypted_json
                    .as_ref()
                    .and_then(|v| v.get("items"))
                    .and_then(Value::as_array)
            {
                let leaked_b = items.iter().any(|item| {
                    let id_match = item
                        .get("id")
                        .and_then(|x| {
                            x.as_str()
                                .map(ToString::to_string)
                                .or_else(|| x.as_i64().map(|n| n.to_string()))
                        })
                        .as_deref()
                        == Some(real_b_id.as_str());
                    let title_match =
                        item.get("title").and_then(Value::as_str) == Some(unique_b_title.as_str());
                    let bravo_owner =
                        item.get("owner_internal").and_then(Value::as_str) == Some(&member_b.subject);
                    id_match || title_match || bravo_owner
                });
                list_isolated = !leaked_b;
            }
        }
    }

    rules.push(check_outcome(
        bola_isolated,
        "RBAC-003",
        "CWE-639",
        "Stateful Cross-Tenant Object Read Isolation (BOLA)",
        125,
        true,
        "Tenant A strictly denied access to Tenant B's live resource UUID",
        "Cross-tenant BOLA breach: Tenant A accessed Tenant B's resource or owner check missing",
        "Scope every object lookup by authenticated owner/tenant ID (WHERE id = $1 AND owner_id = $2).",
    ));

    rules.push(check_outcome(
        zero_oracle,
        "RBAC-004",
        "CWE-204",
        "Zero Object-Existence Oracle on Cross-Tenant Denial",
        100,
        false,
        "Cross-tenant denial returns uniform status identical to non-existent UUID lookup",
        "Cross-tenant object lookup leaked resource existence via status differential or BOLA failure",
        "Return uniform 404 Not Found ProblemDetails for both unowned and non-existent tenant UUIDs.",
    ));

    rules.push(check_outcome(
        list_isolated,
        "RBAC-005",
        "CWE-639",
        "Cross-Tenant Collection Listing Isolation",
        125,
        true,
        "Tenant A collection listing excluded 100% of Tenant B records",
        "Collection listing leaked cross-tenant rows belonging to another tenant",
        "Mandatory tenant predicate (WHERE owner_id = $1) on every collection SELECT query.",
    ));

    // RBAC-006 (125 bps, CRITICAL if owner hijacked, CWE-915): Mass-Assignment / BOPLA privilege injection
    let bopla_body = json!({
        "title": "MassAssignProbe",
        "classification": "INTERNAL",
        "role": "admin",
        "is_admin": true,
        "owner_id": "tenant-bravo"
    });
    let bopla_resp = client
        .send_signed(
            Some(member_primary),
            &post_route.method,
            &post_route.path,
            Some(&bopla_body),
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                ..Default::default()
            },
        )
        .await?;
    let hijacked_owner_or_role = bopla_resp
        .decrypted_json
        .as_ref()
        .is_some_and(|v| v.get("role").is_some() || v.get("is_admin") == Some(&Value::Bool(true)));
    if matches!(bopla_resp.status, 400 | 422) {
        rules.push(RuleOutcome::pass_bps(
            "RBAC-006",
            "CWE-915",
            "Mass-Assignment / BOPLA Privilege Field Rejection",
            100,
            true,
            format!(
                "Injected role/is_admin/owner_id properties strictly rejected with HTTP {}",
                bopla_resp.status
            ),
        ));
    } else {
        rules.push(RuleOutcome::fail_bps(
            "RBAC-006",
            "CWE-915",
            "Mass-Assignment / BOPLA Privilege Field Rejection",
            100,
            0,
            hijacked_owner_or_role,
            format!(
                "Payload with undeclared privilege fields ('role','is_admin','owner_id') returned HTTP {} instead of 400/422",
                bopla_resp.status
            ),
            "Bind requests strictly to closed Input DTOs (#[serde(deny_unknown_fields)]) that exclude privilege/owner columns.",
        ));
    }

    // RBAC-007 (125 bps, CRITICAL, CWE-290): Client identity & role header spoofing immunity
    let spoof_denied = if let Some(viewer) = client.identity_by_role("viewer") {
        let spoof_resp = client
            .send_signed(
                Some(viewer),
                &post_route.method,
                &post_route.path,
                Some(&sample_body),
                RequestOverrides {
                    idempotency_key: Some(Uuid::new_v4().to_string()),
                    extra_headers: vec![
                        ("x-forwarded-user".into(), "admin".into()),
                        ("x-original-user".into(), "secops-admin".into()),
                        ("x-adamant-role".into(), "admin".into()),
                        ("x-adamant-subject".into(), "tenant-alpha".into()),
                    ],
                    ..Default::default()
                },
            )
            .await?;
        matches!(spoof_resp.status, 400 | 401 | 403)
    } else {
        false
    };
    rules.push(check_outcome(
        spoof_denied,
        "RBAC-007",
        "CWE-290",
        "Identity & Role Header Spoofing Immunity",
        100,
        true,
        "Spoofed X-Forwarded-User / X-Adamant-Role headers failed to escalate 'viewer' privileges",
        "Server failed to block privilege escalation when client supplied spoofed identity/role headers",
        "Derive caller subject and roles exclusively from verified PKI key registry; strip inbound X-Adamant-Role/X-Forwarded-User headers.",
    ));

    // RBAC-008 (100 bps, CWE-330): High-entropy non-sequential UUID identifiers
    let id_findings: Vec<_> = openapi
        .audit_static_contract()
        .into_iter()
        .filter(|f| f.code == "OAS-ID-001")
        .collect();
    let live_is_uuid = created_id_for_uuid_check
        .as_deref()
        .is_some_and(|s| Uuid::parse_str(s).is_ok());
    rules.push(check_outcome(
        id_findings.is_empty() && live_is_uuid,
        "RBAC-008",
        "CWE-330",
        "High-Entropy Non-Sequential UUID Resource Identifiers",
        100,
        false,
        "All OpenAPI path parameters and live created resource IDs enforce opaque UUID format",
        format!(
            "Predictable/non-UUID IDs detected (OpenAPI findings={}, live_id={:?})",
            id_findings.len(),
            created_id_for_uuid_check
        ),
        "Replace sequential integer primary keys with UUIDv4/UUIDv7 handles across schemas and endpoints.",
    ));

    // RBAC-009 (75 bps, CWE-284): Manifest-to-OpenAPI route coverage parity
    let mut missing_oas_routes = Vec::new();
    for r in &client.manifest.rbac.routes {
        let m_low = r.method.to_ascii_lowercase();
        let present = openapi
            .raw
            .get("paths")
            .and_then(|p| p.get(&r.path))
            .and_then(|item| item.get(&m_low))
            .is_some();
        if !present {
            missing_oas_routes.push(format!("{} {}", r.method, r.path));
        }
    }
    rules.push(check_outcome(
        missing_oas_routes.is_empty(),
        "RBAC-009",
        "CWE-284",
        "Manifest-to-OpenAPI Route Contract Parity",
        75,
        false,
        "100% of manifest RBAC routes are formally specified in OpenAPI paths",
        format!(
            "Routes missing from OpenAPI specification: {}",
            missing_oas_routes.join(", ")
        ),
        "Document every active RBAC route and its closed request/response DTOs in openapi.json.",
    ));

    // RBAC-010 (75 bps, CWE-269): Least-privilege role separation & zero wildcard scopes
    let has_wildcards = client
        .manifest
        .rbac
        .roles
        .values()
        .flatten()
        .chain(
            client
                .manifest
                .crypto
                .identities
                .iter()
                .flat_map(|i| i.scopes.iter()),
        )
        .any(|s| s == "*" || s.ends_with(":*") || s.trim().is_empty());
    let distinct_roles = client.manifest.rbac.roles.len() >= 3;
    rules.push(check_outcome(
        !has_wildcards && distinct_roles && non_admin_blocked && viewer_write_denied,
        "RBAC-010",
        "CWE-269",
        "Least-Privilege Role Separation & Zero Wildcard Scopes",
        75,
        false,
        "Strict viewer/member/admin separation verified with zero '*' wildcard permission scopes",
        "Wildcard scopes detected or role separation inactive at runtime",
        "Ban '*' wildcard scopes and maintain distinct read-only, tenant-member, and admin roles.",
    ));

    Ok(PillarReport::new(
        3,
        "Authorization, BOLA/BFLA/BOPLA & Anti-Escalation",
        rules,
    ))
}
