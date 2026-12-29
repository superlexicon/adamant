use adamant_protocol::{
    AuditIdentity, CallerPqKeyEntry, ENVELOPE_CONTENT_TYPE, EncryptedEnvelope, HDR_CLIENT_CERT,
    HDR_CONTENT_SHA256, HDR_IDEMPOTENCY_KEY, HDR_KEY_ID, HDR_NONCE, HDR_PQ_SIGNATURE,
    HDR_SERVER_CONTENT_SHA256, HDR_SERVER_KEY_ID, HDR_SERVER_PQ_SIGNATURE, HDR_SERVER_SIGNATURE,
    HDR_SERVER_TIMESTAMP, HDR_SIGNATURE, HDR_TIMESTAMP, SecurityManifest, SignedResponseHeaders,
    canonical_request_string, canonical_response_string, decrypt_envelope,
    decrypt_hybrid_pq_envelope, encrypt_envelope, encrypt_hybrid_pq_envelope, generate_nonce_hex,
    sign_http_request, sign_mldsa65_b64, verify_http_response_signature, verify_mldsa65_b64,
};
use anyhow::Context;
use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use serde_json::Value;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Debug)]
pub struct AuditHttpResponse {
    pub status: u16,
    pub headers: HeaderMap,
    pub raw_body: Vec<u8>,
    pub request_nonce: String,
    pub was_encrypted_envelope: bool,
    pub response_envelope: Option<EncryptedEnvelope>,
    pub decrypted_json: Option<Value>,
    pub server_signature_valid: bool,
}

#[derive(Clone)]
pub struct AuditHttpClient {
    http: reqwest::Client,
    pub manifest: SecurityManifest,
}

#[derive(Debug, Clone, Default)]
pub struct RequestOverrides {
    pub custom_timestamp: Option<i64>,
    pub custom_nonce: Option<String>,
    pub force_plaintext_json: bool,
    pub tamper_body_after_signing: bool,
    pub omit_signature: bool,
    pub legacy_bearer_token: Option<String>,
    pub idempotency_key: Option<String>,
    pub extra_headers: Vec<(String, String)>,
    pub raw_body_override: Option<(String, Vec<u8>)>,
    /// Signs canonical string for `(alt_method, alt_path)` while sending to `(method, path_and_query)`.
    pub sign_as_method_and_path: Option<(String, String)>,
}

impl AuditHttpClient {
    pub fn new(manifest: SecurityManifest) -> anyhow::Result<Self> {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(10))
            .build()?;
        Ok(Self { http, manifest })
    }

    pub fn now_unix() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64
    }

    pub fn identity_by_role(&self, role: &str) -> Option<&AuditIdentity> {
        self.manifest
            .crypto
            .identities
            .iter()
            .find(|i| i.role == role)
    }

    pub fn identities_with_role(&self, role: &str) -> Vec<&AuditIdentity> {
        self.manifest
            .crypto
            .identities
            .iter()
            .filter(|i| i.role == role)
            .collect()
    }

    pub fn caller_pq_entry(&self, key_id: &str) -> Option<&CallerPqKeyEntry> {
        self.manifest
            .pq_hybrid_policy
            .as_ref()
            .and_then(|p| p.caller_pq_keys.get(key_id))
    }

    pub fn seal_envelope_for_audit(
        &self,
        identity: &AuditIdentity,
        aad: &[u8],
        plaintext: &[u8],
    ) -> anyhow::Result<EncryptedEnvelope> {
        if let Some(pq) = &self.manifest.pq_hybrid_policy
            && pq.require_hybrid_auth_hpke_envelopes
            && let Some(server_mlkem_pub) = &pq.server_mlkem768_public_key_b64
        {
            Ok(encrypt_hybrid_pq_envelope(
                &identity.key_id,
                &identity.x25519_secret_key_hex,
                &self.manifest.crypto.server_key_id,
                &self.manifest.crypto.server_x25519_public_key_hex,
                server_mlkem_pub,
                aad,
                plaintext,
            )?)
        } else {
            Ok(encrypt_envelope(
                &identity.key_id,
                &self.manifest.crypto.server_x25519_public_key_hex,
                aad,
                plaintext,
            )?)
        }
    }

    pub async fn send_signed(
        &self,
        identity: Option<&AuditIdentity>,
        method: &str,
        path_and_query: &str,
        json_body: Option<&Value>,
        overrides: RequestOverrides,
    ) -> anyhow::Result<AuditHttpResponse> {
        let url = format!(
            "{}{}",
            self.manifest.app.base_url.trim_end_matches('/'),
            path_and_query
        );
        let req_method = reqwest::Method::from_bytes(method.as_bytes())?;

        let nonce = overrides
            .custom_nonce
            .clone()
            .unwrap_or_else(generate_nonce_hex);
        let timestamp = overrides.custom_timestamp.unwrap_or_else(Self::now_unix);

        let (content_type, mut wire_body) =
            if let Some((ct, raw_bytes)) = overrides.raw_body_override.clone() {
                (
                    if ct.is_empty() { None } else { Some(ct) },
                    raw_bytes,
                )
            } else if let Some(val) = json_body {
                let plain = serde_json::to_vec(val)?;
                if !overrides.force_plaintext_json
                    && self.manifest.crypto.require_payload_encryption
                    && let Some(id) = identity
                {
                    let aad = format!("{}:{}", method.to_ascii_uppercase(), path_and_query);
                    let env = self.seal_envelope_for_audit(id, aad.as_bytes(), &plain)?;
                    (
                        Some(ENVELOPE_CONTENT_TYPE.to_string()),
                        serde_json::to_vec(&env)?,
                    )
                } else {
                    (Some("application/json".to_string()), plain)
                }
            } else {
                (None, Vec::new())
            };

        let mut req_builder = self.http.request(req_method, &url);

        if let Some(ct) = &content_type {
            req_builder = req_builder.header(CONTENT_TYPE, ct);
        }

        if let Some(idem) = &overrides.idempotency_key {
            req_builder = req_builder.header(HDR_IDEMPOTENCY_KEY, idem);
        }

        let effective_bearer = overrides.legacy_bearer_token.as_ref().or_else(|| {
            if !self.manifest.crypto.require_pki_request_signing && !overrides.omit_signature {
                identity.and_then(|i| i.legacy_bearer_token.as_ref())
            } else {
                None
            }
        });
        if let Some(bearer) = effective_bearer {
            req_builder = req_builder.header("authorization", format!("Bearer {bearer}"));
        }

        for (k, v) in &overrides.extra_headers {
            req_builder = req_builder.header(
                HeaderName::from_bytes(k.as_bytes())?,
                HeaderValue::from_str(v)?,
            );
        }

        if self.manifest.crypto.require_pki_request_signing
            && !overrides.omit_signature
            && let Some(id) = identity
        {
            let (sig_m, sig_p) = overrides
                .sign_as_method_and_path
                .as_ref()
                .map_or((method, path_and_query), |(m, p)| (m.as_str(), p.as_str()));

            let sig_headers = sign_http_request(
                &id.ed25519_signing_key_hex,
                &id.key_id,
                sig_m,
                sig_p,
                &wire_body,
                timestamp,
                nonce.clone(),
            )?;

            if overrides.tamper_body_after_signing && !wire_body.is_empty() {
                wire_body[0] ^= 0x01;
            }

            req_builder = req_builder
                .header(HDR_KEY_ID, &sig_headers.key_id)
                .header(HDR_TIMESTAMP, sig_headers.timestamp.to_string())
                .header(HDR_NONCE, &sig_headers.nonce)
                .header(HDR_CONTENT_SHA256, &sig_headers.content_sha256)
                .header(HDR_SIGNATURE, &sig_headers.signature_b64);

            if let Some(pq_policy) = &self.manifest.pq_hybrid_policy
                && let Some(pq_entry) = self.caller_pq_entry(&id.key_id)
            {
                if pq_policy.require_ca_client_certificates
                    && !overrides
                        .extra_headers
                        .iter()
                        .any(|(k, _)| k.eq_ignore_ascii_case(HDR_CLIENT_CERT))
                    && let Some(cert_b64) = &pq_entry.client_certificate_b64
                {
                    req_builder = req_builder.header(HDR_CLIENT_CERT, cert_b64);
                }
                if pq_policy.require_hybrid_pq_signatures
                    && !overrides
                        .extra_headers
                        .iter()
                        .any(|(k, _)| k.eq_ignore_ascii_case(HDR_PQ_SIGNATURE))
                    && let Some(pq_sk) = &pq_entry.mldsa65_signing_key_b64
                {
                    let canonical = canonical_request_string(
                        sig_m,
                        sig_p,
                        &sig_headers.content_sha256,
                        sig_headers.timestamp,
                        &sig_headers.nonce,
                        &sig_headers.key_id,
                    );
                    let pq_sig = sign_mldsa65_b64(pq_sk, canonical.as_bytes())?;
                    req_builder = req_builder.header(HDR_PQ_SIGNATURE, pq_sig);
                }
            }
        }

        if !wire_body.is_empty() {
            req_builder = req_builder.body(wire_body);
        }

        let resp = req_builder
            .send()
            .await
            .with_context(|| format!("HTTP request failed: {method} {url}"))?;

        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        let raw_body = resp.bytes().await?.to_vec();

        let expected_sig_nonce = if self.manifest.crypto.require_pki_request_signing
            && !overrides.omit_signature
            && identity.is_some()
        {
            nonce.as_str()
        } else {
            "unsigned"
        };
        let server_signature_valid =
            self.verify_server_signature(status, expected_sig_nonce, &headers, &raw_body);

        let resp_ct = headers
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let mut was_encrypted_envelope = false;
        let mut response_envelope = None;
        let decrypted_json = if resp_ct.starts_with(ENVELOPE_CONTENT_TYPE) {
            if let (Some(id), Ok(env)) = (
                identity,
                serde_json::from_slice::<EncryptedEnvelope>(&raw_body),
            ) {
                was_encrypted_envelope = true;
                let aad = format!("{status}:{nonce}");
                let decoded = if env.v == 2 {
                    self.caller_pq_entry(&id.key_id)
                        .and_then(|e| e.mlkem768_secret_key_b64.as_deref())
                        .and_then(|mlkem_sk| {
                            decrypt_hybrid_pq_envelope(
                                &self.manifest.crypto.server_key_id,
                                &self.manifest.crypto.server_x25519_public_key_hex,
                                &id.key_id,
                                &id.x25519_secret_key_hex,
                                mlkem_sk,
                                &env,
                                aad.as_bytes(),
                            )
                            .ok()
                        })
                        .and_then(|plain| serde_json::from_slice::<Value>(&plain).ok())
                } else {
                    decrypt_envelope(&id.x25519_secret_key_hex, &env, aad.as_bytes())
                        .ok()
                        .and_then(|plain| serde_json::from_slice::<Value>(&plain).ok())
                };
                response_envelope = Some(env);
                decoded
            } else {
                None
            }
        } else {
            serde_json::from_slice::<Value>(&raw_body).ok()
        };

        Ok(AuditHttpResponse {
            status,
            headers,
            raw_body,
            request_nonce: nonce,
            was_encrypted_envelope,
            response_envelope,
            decrypted_json,
            server_signature_valid,
        })
    }

    /// Sends a raw HTTP/1.1 frame directly over TCP (when `base_url` uses `http://host:port`)
    /// to test wire-level request smuggling defenses (`CL.TE`, `TE.TE`, duplicate `Content-Length`)
    /// that high-level HTTP clients refuse to serialize.
    pub async fn send_raw_http11_wire_probe(&self, raw_frame: &[u8]) -> Option<u16> {
        let host_port = self.manifest.app.base_url.strip_prefix("http://")?;
        let host_port = host_port.split('/').next()?;
        let mut stream = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            TcpStream::connect(host_port),
        )
        .await
        .ok()?
        .ok()?;

        stream.write_all(raw_frame).await.ok()?;
        let _ = stream.flush().await;

        let mut buf = [0u8; 512];
        let n = tokio::time::timeout(std::time::Duration::from_secs(3), stream.read(&mut buf))
            .await
            .ok()?
            .ok()?;
        if n == 0 {
            // Immediate EOF / connection reset on malformed smuggling frame is also a valid hard reject (400 equivalent)
            return Some(400);
        }
        let head = String::from_utf8_lossy(&buf[..n]);
        let first_line = head.lines().next()?;
        let status_tok = first_line.split_whitespace().nth(1)?;
        status_tok.parse::<u16>().ok()
    }

    /// Helper to seal an arbitrary byte slice into an `EncryptedEnvelope` (used for parser fuzzing inside AEAD).
    pub fn seal_raw_bytes_if_encrypted(
        &self,
        identity: &AuditIdentity,
        method: &str,
        path_and_query: &str,
        raw_inner_bytes: &[u8],
    ) -> anyhow::Result<(String, Vec<u8>)> {
        if self.manifest.crypto.require_payload_encryption {
            let aad = format!("{}:{}", method.to_ascii_uppercase(), path_and_query);
            let env = self.seal_envelope_for_audit(identity, aad.as_bytes(), raw_inner_bytes)?;
            Ok((ENVELOPE_CONTENT_TYPE.to_string(), serde_json::to_vec(&env)?))
        } else {
            Ok(("application/json".to_string(), raw_inner_bytes.to_vec()))
        }
    }

    fn verify_server_signature(
        &self,
        status: u16,
        request_nonce: &str,
        headers: &HeaderMap,
        raw_body: &[u8],
    ) -> bool {
        let Some(server_kid) = headers.get(HDR_SERVER_KEY_ID).and_then(|v| v.to_str().ok()) else {
            return false;
        };
        let Some(ts_str) = headers
            .get(HDR_SERVER_TIMESTAMP)
            .and_then(|v| v.to_str().ok())
        else {
            return false;
        };
        let Ok(timestamp) = ts_str.parse::<i64>() else {
            return false;
        };
        let Some(digest) = headers
            .get(HDR_SERVER_CONTENT_SHA256)
            .and_then(|v| v.to_str().ok())
        else {
            return false;
        };
        let Some(sig) = headers
            .get(HDR_SERVER_SIGNATURE)
            .and_then(|v| v.to_str().ok())
        else {
            return false;
        };

        let signed = SignedResponseHeaders {
            server_key_id: server_kid.to_string(),
            timestamp,
            content_sha256: digest.to_string(),
            signature_b64: sig.to_string(),
        };

        if verify_http_response_signature(
            &self.manifest.crypto.server_ed25519_public_key_hex,
            &signed,
            status,
            request_nonce,
            raw_body,
        )
        .is_err()
        {
            return false;
        }

        if let Some(pq_policy) = &self.manifest.pq_hybrid_policy
            && pq_policy.require_hybrid_pq_signatures
            && let Some(server_pq_pub) = &pq_policy.server_mldsa65_public_key_b64
        {
            let Some(pq_sig) = headers
                .get(HDR_SERVER_PQ_SIGNATURE)
                .and_then(|v| v.to_str().ok())
            else {
                return false;
            };
            let canonical =
                canonical_response_string(status, request_nonce, digest, timestamp, server_kid);
            return verify_mldsa65_b64(server_pq_pub, canonical.as_bytes(), pq_sig).is_ok();
        }

        true
    }
}
