use adamant_protocol::{S3Policy, hmac_sha256, hmac_sha256_hex, sha256_hex};
use anyhow::Context;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use rand::RngCore;
use rand::rngs::OsRng;
use regex::Regex;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::{CertificateDer, ServerName};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener};
use tokio_rustls::TlsConnector;

pub const S3_AEAD_MAGIC: [u8; 8] = *b"ADMS3V1\0";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct S3GatewayTelemetry {
    pub allowed_operations: usize,
    pub blocked_bucket_or_prefix: usize,
    pub blocked_subresource_or_method: usize,
    pub blocked_dlp: usize,
    pub blocked_integrity_or_upstream: usize,
}

#[derive(Clone)]
pub struct S3GatewayConfig {
    pub policy: S3Policy,
    pub upstream_endpoint: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: Option<String>,
    pub object_encryption_key: [u8; 32],
    pub allow_plaintext_loopback_upstream: bool,
    pub pinned_upstream_addr: Option<SocketAddr>,
    pub extra_upstream_roots: Vec<CertificateDer<'static>>,
}

impl S3GatewayConfig {
    pub fn derive_object_key_from_hex(seed_hex: &str) -> anyhow::Result<[u8; 32]> {
        let seed = hex::decode(seed_hex.trim()).context("decode S3 object encryption seed hex")?;
        let hk = Hkdf::<Sha256>::new(Some(b"adamant-s3-object-vault-salt-v1"), &seed);
        let mut okm = [0u8; 32];
        hk.expand(b"adamant-s3-object-aead-master-v1", &mut okm)
            .map_err(|_| anyhow::anyhow!("HKDF expand failed for S3 object key"))?;
        Ok(okm)
    }
}

#[derive(Clone)]
pub struct S3WireGateway {
    cfg: Arc<S3GatewayConfig>,
    pub telemetry: Arc<Mutex<S3GatewayTelemetry>>,
}

impl S3WireGateway {
    pub fn new(cfg: S3GatewayConfig) -> Self {
        Self {
            cfg: Arc::new(cfg),
            telemetry: Arc::new(Mutex::new(S3GatewayTelemetry::default())),
        }
    }

    pub async fn spawn(self, bind_addr: &str) -> anyhow::Result<SocketAddr> {
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let gw = self.clone();
                tokio::spawn(async move {
                    let _ = gw.handle_client(stream).await;
                });
            }
        });
        Ok(local_addr)
    }

    pub fn spawn_unix(self, socket_path: PathBuf) -> anyhow::Result<()> {
        if socket_path.exists() {
            let _ = std::fs::remove_file(&socket_path);
        }
        let listener = UnixListener::bind(&socket_path)?;
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let gw = self.clone();
                tokio::spawn(async move {
                    let _ = gw.handle_client(stream).await;
                });
            }
        });
        Ok(())
    }

    async fn handle_client<S>(&self, mut client: S) -> anyhow::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let max_req = self.cfg.policy.max_object_bytes;
        let req = match read_s3_http1_message(&mut client, max_req, true).await {
            Ok(Some(m)) => m,
            Ok(None) => return Ok(()),
            Err(e) => {
                if let Ok(mut t) = self.telemetry.lock() {
                    t.blocked_subresource_or_method += 1;
                }
                let code = if e.contains("budget") { 413 } else { 400 };
                write_s3_xml_error(&mut client, code, "InvalidRequest", &e).await?;
                return Ok(());
            }
        };

        let parts: Vec<&str> = req.first_line.split_whitespace().collect();
        if parts.len() != 3 || !parts[2].starts_with("HTTP/1.") {
            if let Ok(mut t) = self.telemetry.lock() {
                t.blocked_subresource_or_method += 1;
            }
            write_s3_xml_error(&mut client, 400, "BadRequest", "HTTP/1.1 framing required").await?;
            return Ok(());
        }
        let method = parts[0].to_ascii_uppercase();
        if !matches!(method.as_str(), "GET" | "HEAD" | "PUT" | "DELETE") {
            if let Ok(mut t) = self.telemetry.lock() {
                t.blocked_subresource_or_method += 1;
            }
            write_s3_xml_error(
                &mut client,
                405,
                "MethodNotAllowed",
                "Only GET, HEAD, PUT, and DELETE object operations are permitted",
            )
            .await?;
            return Ok(());
        }

        let raw_target = parts[1];
        let lower_target = raw_target.to_ascii_lowercase();
        if raw_target.contains("..")
            || lower_target.contains("%2e")
            || lower_target.contains("%5c")
            || lower_target.contains("%00")
            || raw_target.contains('\\')
            || raw_target.contains('\0')
            || raw_target.contains("//")
        {
            if let Ok(mut t) = self.telemetry.lock() {
                t.blocked_bucket_or_prefix += 1;
            }
            write_s3_xml_error(
                &mut client,
                403,
                "AccessDenied",
                "Path traversal or double-slash segment blocked by S3WireGateway",
            )
            .await?;
            return Ok(());
        }

        // Prevent virtual-hosted bucket confusion if client sets Host: other-bucket.s3...
        if let Some((_, host_val)) = req
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        {
            let h = host_val.split(':').next().unwrap_or("").trim().to_ascii_lowercase();
            if h.contains(".s3.") || h.ends_with(".amazonaws.com") || h.ends_with(".r2.cloudflarestorage.com") {
                let prefix_bucket = h.split('.').next().unwrap_or("");
                if prefix_bucket != "s3" && prefix_bucket != self.cfg.policy.allowed_bucket.to_ascii_lowercase() {
                    if let Ok(mut t) = self.telemetry.lock() {
                        t.blocked_bucket_or_prefix += 1;
                    }
                    write_s3_xml_error(
                        &mut client,
                        403,
                        "AccessDenied",
                        "Virtual-hosted Host header bucket mismatches allowed_bucket",
                    )
                    .await?;
                    return Ok(());
                }
            }
        }

        let (raw_path, raw_query) = match raw_target.split_once('?') {
            Some((p, q)) => (p, q),
            None => (raw_target, ""),
        };
        let trimmed_path = raw_path.trim_start_matches('/');
        let (bucket, object_key_opt) = match trimmed_path.split_once('/') {
            Some((b, k)) if !k.is_empty() => (b, Some(k)),
            Some((b, _)) => (b, None),
            None => (trimmed_path, None),
        };

        if bucket != self.cfg.policy.allowed_bucket {
            if let Ok(mut t) = self.telemetry.lock() {
                t.blocked_bucket_or_prefix += 1;
            }
            write_s3_xml_error(
                &mut client,
                403,
                "AccessDenied",
                "Target S3 bucket is not allowlisted in adamant.toml [s3_policy]",
            )
            .await?;
            return Ok(());
        }

        // Validate query parameters (block ?acl, ?policy, ?publicAccessBlock, ?cors, ?replication, etc.)
        let allowed_query_keys = [
            "list-type",
            "prefix",
            "continuation-token",
            "max-keys",
            "delimiter",
            "start-after",
            "versionId",
        ];
        let mut parsed_query: Vec<(String, String)> = Vec::new();
        if !raw_query.is_empty() {
            for pair in raw_query.split('&').filter(|s| !s.is_empty()) {
                let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                if !allowed_query_keys.contains(&k) {
                    if let Ok(mut t) = self.telemetry.lock() {
                        t.blocked_subresource_or_method += 1;
                    }
                    write_s3_xml_error(
                        &mut client,
                        403,
                        "AccessDenied",
                        "S3 bucket/object administrative sub-resource query parameter prohibited",
                    )
                    .await?;
                    return Ok(());
                }
                parsed_query.push((url_decode_simple(k), url_decode_simple(v)));
            }
        }

        match object_key_opt {
            None => {
                // Bucket-root operation: ONLY `GET /<bucket>?list-type=2...` is allowed; PUT/DELETE bucket is prohibited.
                let is_list_v2 = method == "GET"
                    && parsed_query
                        .iter()
                        .any(|(k, v)| k == "list-type" && v == "2");
                if !is_list_v2 {
                    if let Ok(mut t) = self.telemetry.lock() {
                        t.blocked_subresource_or_method += 1;
                    }
                    write_s3_xml_error(
                        &mut client,
                        403,
                        "AccessDenied",
                        "Bucket-level mutation or legacy unfiltered bucket listing prohibited",
                    )
                    .await?;
                    return Ok(());
                }
                if !self.cfg.policy.allowed_prefixes.is_empty() {
                    let list_prefix = parsed_query
                        .iter()
                        .find(|(k, _)| k == "prefix")
                        .map(|(_, v)| v.as_str())
                        .unwrap_or("");
                    if !self
                        .cfg
                        .policy
                        .allowed_prefixes
                        .iter()
                        .any(|ap| list_prefix.starts_with(ap))
                    {
                        if let Ok(mut t) = self.telemetry.lock() {
                            t.blocked_bucket_or_prefix += 1;
                        }
                        write_s3_xml_error(
                            &mut client,
                            403,
                            "AccessDenied",
                            "ListObjectsV2 prefix is outside allowed_prefixes",
                        )
                        .await?;
                        return Ok(());
                    }
                }
            }
            Some(obj_key) => {
                let decoded_key = url_decode_simple(obj_key);
                if decoded_key.contains("..") || decoded_key.contains('\\') || decoded_key.contains('\0') {
                    if let Ok(mut t) = self.telemetry.lock() {
                        t.blocked_bucket_or_prefix += 1;
                    }
                    write_s3_xml_error(&mut client, 403, "AccessDenied", "Invalid object key").await?;
                    return Ok(());
                }
                if !self.cfg.policy.allowed_prefixes.is_empty()
                    && !self
                        .cfg
                        .policy
                        .allowed_prefixes
                        .iter()
                        .any(|ap| decoded_key.starts_with(ap))
                {
                    if let Ok(mut t) = self.telemetry.lock() {
                        t.blocked_bucket_or_prefix += 1;
                    }
                    write_s3_xml_error(
                        &mut client,
                        403,
                        "AccessDenied",
                        "Object key is outside allowed_prefixes in [s3_policy]",
                    )
                    .await?;
                    return Ok(());
                }
            }
        }

        // Outbound DLP scan before client-side encryption so database canaries or secret keys cannot be exfiltrated via S3
        let mut dlp_buf = String::with_capacity(req.body.len() + 128);
        dlp_buf.push_str(raw_target);
        dlp_buf.push('\n');
        for (k, v) in &req.headers {
            if k.to_ascii_lowercase().starts_with("x-amz-meta-") {
                dlp_buf.push_str(v);
                dlp_buf.push('\n');
            }
        }
        dlp_buf.push_str(&String::from_utf8_lossy(&req.body));
        if let Some(hit) = detect_s3_outbound_dlp(&dlp_buf) {
            if let Ok(mut t) = self.telemetry.lock() {
                t.blocked_dlp += 1;
            }
            write_s3_xml_error(
                &mut client,
                403,
                "AccessDenied",
                &format!("S3 outbound DLP blocked secret leak ({hit})"),
            )
            .await?;
            return Ok(());
        }

        let aad_binding = format!(
            "{}/{}",
            bucket,
            object_key_opt.map(url_decode_simple).unwrap_or_default()
        );
        let upstream_body = if method == "PUT" && self.cfg.policy.encrypt_objects {
            seal_s3_object(&self.cfg.object_encryption_key, &aad_binding, &req.body)?
        } else {
            req.body.clone()
        };

        let upstream_resp = match self
            .forward_signed_sigv4(&method, raw_path, &parsed_query, &upstream_body)
            .await
        {
            Ok(r) => r,
            Err(e) => {
                if let Ok(mut t) = self.telemetry.lock() {
                    t.blocked_integrity_or_upstream += 1;
                }
                write_s3_xml_error(&mut client, 502, "BadGateway", &e.to_string()).await?;
                return Ok(());
            }
        };

        let status_code = upstream_resp
            .first_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(502);

        if (300..400).contains(&status_code) {
            if let Ok(mut t) = self.telemetry.lock() {
                t.blocked_integrity_or_upstream += 1;
            }
            write_s3_xml_error(
                &mut client,
                502,
                "BadGateway",
                "Blocked 3xx redirect from upstream S3 endpoint",
            )
            .await?;
            return Ok(());
        }

        // Guard against XML XXE DTD injection from malicious/compromised S3 endpoints
        let body_lossy = String::from_utf8_lossy(&upstream_resp.body);
        if body_lossy.contains("<!DOCTYPE") || body_lossy.contains("<!ENTITY") {
            if let Ok(mut t) = self.telemetry.lock() {
                t.blocked_integrity_or_upstream += 1;
            }
            write_s3_xml_error(
                &mut client,
                502,
                "BadGateway",
                "Blocked XML DOCTYPE/ENTITY response from S3 upstream",
            )
            .await?;
            return Ok(());
        }

        let final_body = if method == "GET"
            && object_key_opt.is_some()
            && status_code == 200
            && self.cfg.policy.encrypt_objects
        {
            match unseal_s3_object(&self.cfg.object_encryption_key, &aad_binding, &upstream_resp.body) {
                Ok(plain) => plain,
                Err(_) => {
                    if let Ok(mut t) = self.telemetry.lock() {
                        t.blocked_integrity_or_upstream += 1;
                    }
                    write_s3_xml_error(
                        &mut client,
                        502,
                        "ObjectIntegrityError",
                        "S3 object failed ChaCha20-Poly1305 AEAD verification or key-path AAD binding",
                    )
                    .await?;
                    return Ok(());
                }
            }
        } else {
            upstream_resp.body
        };

        if let Ok(mut t) = self.telemetry.lock() {
            t.allowed_operations += 1;
        }

        let mut resp_wire = format!(
            "{}\r\nConnection: close\r\nContent-Length: {}\r\n",
            upstream_resp.first_line,
            final_body.len()
        );
        for (k, v) in &upstream_resp.headers {
            if !matches!(
                k.to_ascii_lowercase().as_str(),
                "connection" | "transfer-encoding" | "content-length"
            ) {
                resp_wire.push_str(&format!("{k}: {v}\r\n"));
            }
        }
        resp_wire.push_str("\r\n");
        client.write_all(resp_wire.as_bytes()).await?;
        if !final_body.is_empty() && method != "HEAD" {
            client.write_all(&final_body).await?;
        }
        let _ = client.shutdown().await;
        Ok(())
    }

    async fn forward_signed_sigv4(
        &self,
        method: &str,
        canonical_uri: &str,
        query_pairs: &[(String, String)],
        body: &[u8],
    ) -> anyhow::Result<S3HttpMessage> {
        let ep = self.cfg.upstream_endpoint.trim().trim_end_matches('/');
        let (use_tls, authority) = if let Some(rest) = ep.strip_prefix("https://") {
            (true, rest)
        } else if let Some(rest) = ep.strip_prefix("http://") {
            if !self.cfg.allow_plaintext_loopback_upstream {
                anyhow::bail!("Plaintext http:// S3 upstream prohibited; https:// required");
            }
            (false, rest)
        } else {
            (true, ep)
        };

        let (host_only, port) = match authority.split_once(':') {
            Some((h, p)) => (h, p.parse::<u16>().unwrap_or(if use_tls { 443 } else { 80 })),
            None => (authority, if use_tls { 443 } else { 80 }),
        };
        let host_header = if (use_tls && port == 443) || (!use_tls && port == 80) {
            host_only.to_string()
        } else {
            format!("{host_only}:{port}")
        };

        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let (amz_date, date_stamp) = format_amz_timestamps(now_secs);
        let payload_hash = sha256_hex(body);

        let (canonical_qs, auth_header) = compute_aws_sigv4_authorization(
            method,
            canonical_uri,
            query_pairs,
            &host_header,
            &amz_date,
            &date_stamp,
            &self.cfg.policy.region,
            &self.cfg.access_key_id,
            &self.cfg.secret_access_key,
            self.cfg.session_token.as_deref(),
            &payload_hash,
        );

        let request_target = if canonical_qs.is_empty() {
            canonical_uri.to_string()
        } else {
            format!("{canonical_uri}?{canonical_qs}")
        };

        let mut wire = format!(
            "{method} {request_target} HTTP/1.1\r\nHost: {host_header}\r\nx-amz-content-sha256: {payload_hash}\r\nx-amz-date: {amz_date}\r\n"
        );
        if let Some(tok) = &self.cfg.session_token {
            wire.push_str(&format!("x-amz-security-token: {tok}\r\n"));
        }
        if self.cfg.policy.encrypt_objects && method == "PUT" {
            wire.push_str("x-amz-meta-adamant-aead: chacha20-poly1305-v1\r\n");
        }
        wire.push_str(&format!(
            "Authorization: {auth_header}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
            body.len()
        ));

        let max_resp = self.cfg.policy.max_object_bytes.saturating_add(65_536);
        let connect_target = if let Some(pinned) = self.cfg.pinned_upstream_addr {
            TcpStream::connect(pinned).await?
        } else {
            TcpStream::connect((host_only, port)).await?
        };

        if use_tls {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            for extra in &self.cfg.extra_upstream_roots {
                roots.add(extra.clone()).context("add extra S3 root CA")?;
            }
            let provider = crate::l7_egress_dpi::ring_provider();
            let mut client_cfg = ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .context("S3 TLS protocol versions")?
                .with_root_certificates(roots)
                .with_no_client_auth();
            client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
            let connector = TlsConnector::from(Arc::new(client_cfg));
            let sni = ServerName::try_from(host_only.to_string())
                .map_err(|_| anyhow::anyhow!("invalid S3 TLS server name '{host_only}'"))?;
            let mut tls_stream = connector.connect(sni, connect_target).await?;
            tls_stream.write_all(wire.as_bytes()).await?;
            if !body.is_empty() {
                tls_stream.write_all(body).await?;
            }
            tls_stream.flush().await?;
            read_s3_http1_message(&mut tls_stream, max_resp, method != "HEAD")
                .await
                .map_err(|e| anyhow::anyhow!(e))?
                .context("empty S3 upstream response")
        } else {
            let mut tcp = connect_target;
            tcp.write_all(wire.as_bytes()).await?;
            if !body.is_empty() {
                tcp.write_all(body).await?;
            }
            tcp.flush().await?;
            read_s3_http1_message(&mut tcp, max_resp, method != "HEAD")
                .await
                .map_err(|e| anyhow::anyhow!(e))?
                .context("empty S3 upstream response")
        }
    }
}

pub fn seal_s3_object(master_key: &[u8; 32], aad_path: &str, plaintext: &[u8]) -> anyhow::Result<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(master_key));
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: aad_path.as_bytes(),
            },
        )
        .map_err(|_| anyhow::anyhow!("S3 object ChaCha20-Poly1305 seal failed"))?;
    let mut out = Vec::with_capacity(8 + 12 + ct.len());
    out.extend_from_slice(&S3_AEAD_MAGIC);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn unseal_s3_object(master_key: &[u8; 32], aad_path: &str, sealed: &[u8]) -> anyhow::Result<Vec<u8>> {
    if sealed.len() < 36 || sealed[..8] != S3_AEAD_MAGIC {
        anyhow::bail!("missing ADMS3V1 magic header");
    }
    let nonce = &sealed[8..20];
    let ct = &sealed[20..];
    let cipher = ChaCha20Poly1305::new(Key::from_slice(master_key));
    cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ct,
                aad: aad_path.as_bytes(),
            },
        )
        .map_err(|_| anyhow::anyhow!("S3 object AEAD tag or path AAD mismatch"))
}

#[allow(clippy::too_many_arguments)]
pub fn compute_aws_sigv4_authorization(
    method: &str,
    canonical_uri: &str,
    query_pairs: &[(String, String)],
    host_header: &str,
    amz_date: &str,
    date_stamp: &str,
    region: &str,
    access_key_id: &str,
    secret_access_key: &str,
    session_token: Option<&str>,
    payload_sha256_hex: &str,
) -> (String, String) {
    let mut encoded_q: Vec<(String, String)> = query_pairs
        .iter()
        .map(|(k, v)| (aws_uri_encode(k), aws_uri_encode(v)))
        .collect();
    encoded_q.sort();
    let canonical_qs = encoded_q
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");

    let (canonical_headers, signed_headers) = if let Some(tok) = session_token {
        (
            format!(
                "host:{host_header}\nx-amz-content-sha256:{payload_sha256_hex}\nx-amz-date:{amz_date}\nx-amz-security-token:{tok}\n"
            ),
            "host;x-amz-content-sha256;x-amz-date;x-amz-security-token",
        )
    } else {
        (
            format!(
                "host:{host_header}\nx-amz-content-sha256:{payload_sha256_hex}\nx-amz-date:{amz_date}\n"
            ),
            "host;x-amz-content-sha256;x-amz-date",
        )
    };

    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_qs}\n{canonical_headers}\n{signed_headers}\n{payload_sha256_hex}"
    );
    let credential_scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let k_secret = format!("AWS4{secret_access_key}");
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hmac_sha256_hex(&k_signing, string_to_sign.as_bytes());

    let auth = format!(
        "AWS4-HMAC-SHA256 Credential={access_key_id}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );
    (canonical_qs, auth)
}

fn aws_uri_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn url_decode_simple(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex_str, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Converts Unix epoch seconds into `(YYYYMMDDTHHMMSSZ, YYYYMMDD)` using Howard Hinnant's civil-from-days formula.
pub fn format_amz_timestamps(unix_secs: u64) -> (String, String) {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    let date_stamp = format!("{year:04}{m:02}{d:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{minute:02}{second:02}Z");
    (amz_date, date_stamp)
}

fn detect_s3_outbound_dlp(text: &str) -> Option<&'static str> {
    let checks: [(&str, &str); 6] = [
        ("canary honeytoken", r"CANARY_SECRET_[A-Z0-9_]+"),
        ("live Stripe secret key", r"sk_live_[0-9a-zA-Z]{10,}"),
        ("AWS access key ID", r"AKIA[0-9A-Z]{16}"),
        ("PEM private key", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
        ("password hash dump", r"(\$2[aby]\$\d+\$|argon2id\$|pbkdf2_sha256\$)"),
        ("database connection URI", r"(postgres(?:ql)?|mysql|mongodb|redis)://[^\s\x22]+"),
    ];
    for (label, pat) in checks {
        if Regex::new(pat).is_ok_and(|re| re.is_match(text)) {
            return Some(label);
        }
    }
    None
}

struct S3HttpMessage {
    first_line: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

async fn read_s3_http1_message<R: AsyncRead + Unpin>(
    stream: &mut R,
    max_body_bytes: usize,
    expect_body: bool,
) -> Result<Option<S3HttpMessage>, String> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut tmp).await.map_err(|e| format!("read error: {e}"))?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err("truncated S3 HTTP headers".into());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 16_384 {
            return Err("S3 HTTP header block exceeded 16 KiB".into());
        }
    };

    let head_str = std::str::from_utf8(&buf[..header_end]).map_err(|_| "non-UTF8 HTTP headers".to_string())?;
    let mut lines = head_str.split("\r\n");
    let first_line = lines.next().unwrap_or("").trim().to_string();
    let mut headers = Vec::new();
    let mut content_len: Option<usize> = None;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err("malformed S3 HTTP header".into());
        };
        let k_t = k.trim().to_string();
        let v_t = v.trim().to_string();
        if k_t.eq_ignore_ascii_case("transfer-encoding") {
            return Err("Transfer-Encoding prohibited on S3WireGateway; explicit Content-Length required".into());
        }
        if k_t.eq_ignore_ascii_case("content-length") {
            let parsed = v_t.parse::<usize>().map_err(|_| "invalid Content-Length".to_string())?;
            if content_len.is_some_and(|prev| prev != parsed) {
                return Err("conflicting Content-Length headers".into());
            }
            content_len = Some(parsed);
        }
        headers.push((k_t, v_t));
    }

    if !expect_body {
        return Ok(Some(S3HttpMessage {
            first_line,
            headers,
            body: Vec::new(),
        }));
    }

    let target_len = content_len.unwrap_or(0);
    if target_len > max_body_bytes {
        return Err(format!("S3 object exceeded max_object_bytes budget ({max_body_bytes})"));
    }

    let already = &buf[header_end + 4..];
    if already.len() > target_len && content_len.is_some() {
        return Err("trailing pipelined bytes after S3 payload prohibited".into());
    }
    let mut body = Vec::with_capacity(target_len);
    body.extend_from_slice(&already[..already.len().min(target_len)]);
    while body.len() < target_len {
        let rem = target_len - body.len();
        let chunk_cap = rem.min(tmp.len());
        let n = stream
            .read(&mut tmp[..chunk_cap])
            .await
            .map_err(|e| format!("S3 body read error: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF reading S3 payload".into());
        }
        body.extend_from_slice(&tmp[..n]);
    }

    Ok(Some(S3HttpMessage {
        first_line,
        headers,
        body,
    }))
}

async fn write_s3_xml_error<W: AsyncWrite + Unpin>(
    stream: &mut W,
    status: u16,
    code: &str,
    message: &str,
) -> anyhow::Result<()> {
    let reason = match status {
        400 => "Bad Request",
        403 => "Forbidden",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        _ => "Bad Gateway",
    };
    let escaped = message
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>{code}</Code><Message>{escaped}</Message></Error>"
    );
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/xml\r\nX-Adamant-Capsule: s3-gateway-blocked\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
        xml.len(),
        xml
    );
    stream.write_all(resp.as_bytes()).await?;
    let _ = stream.shutdown().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amz_timestamp_and_object_aead_aad_binding() {
        let (amz, day) = format_amz_timestamps(1_798_609_500);
        assert_eq!(day.len(), 8);
        assert!(amz.ends_with('Z'));

        let key = [0x5Au8; 32];
        let sealed = seal_s3_object(&key, "corp-vault/tenants/a/doc.bin", b"confidential-bytes")
            .expect("seal");
        assert_ne!(&sealed[20..], b"confidential-bytes");
        let plain = unseal_s3_object(&key, "corp-vault/tenants/a/doc.bin", &sealed).expect("unseal");
        assert_eq!(plain, b"confidential-bytes");

        // Cross-key swap fails AAD verification
        assert!(unseal_s3_object(&key, "corp-vault/tenants/b/doc.bin", &sealed).is_err());
    }
}
