use adamant_protocol::{contains_control_chars, parse_strict_json_bytes};
use anyhow::Context;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, date_time_ymd,
};
use regex::Regex;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::Cursor;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};

/// Parsed representation of a single entry in `adamant.toml` `[egress_policy].allowed_domains`.
///
/// - **SNI Passthrough Rule** (`"api.stripe.com"`, `"*.internal.corp"`, `"vault.internal.corp:8443"`):
///   Zero-CA TLS `ClientHello` SNI inspection without terminating TLS.
/// - **Opt-In L7 HTTPS Break-and-Inspect Rule** (`"POST https://hooks.slack.com/services/T_CORP/*"`,
///   `"GET https://s3.amazonaws.com/corp-bucket/*"`, `"https://kms.internal.corp/v1/keys/*"`):
///   Terminates inner TLS using an ephemeral per-boot in-memory Root CA, enforces exact HTTP verb +
///   URL path allowlisting, scans outgoing headers/URL/body for DLP secrets & byte ceilings, and
///   sanitizes incoming third-party responses (`OWASP API10:2023`).
#[derive(Debug, Clone)]
pub struct ParsedEgressRule {
    pub host_pattern: String,
    pub port: u16,
    pub l7_contract: Option<L7UrlContract>,
}

#[derive(Debug, Clone)]
pub struct L7UrlContract {
    pub allowed_methods: Vec<String>,
    pub path_prefix: String,
    pub prefix_wildcard: bool,
}

impl ParsedEgressRule {
    pub fn parse(raw_entry: &str) -> Option<Self> {
        let trimmed = raw_entry.trim();
        if trimmed.is_empty() {
            return None;
        }

        // Check for optional leading HTTP method(s), e.g. "POST https://hooks.slack.com/services/T1/*"
        // or "GET,HEAD https://s3.amazonaws.com/corp-bucket/*"
        let (explicit_methods, target_part) = if let Some((left, right)) = trimmed.split_once(char::is_whitespace) {
            let right_trim = right.trim();
            let methods: Vec<String> = left
                .split(',')
                .map(|m| m.trim().to_ascii_uppercase())
                .filter(|m| !m.is_empty())
                .collect();
            if methods.is_empty() {
                (None, trimmed)
            } else {
                (Some(methods), right_trim)
            }
        } else {
            (None, trimmed)
        };

        let lower_target = target_part.to_ascii_lowercase();
        if lower_target.starts_with("http://") {
            // Plaintext http:// egress rules are never valid in Adamant
            return None;
        }

        let (has_https_scheme, rest) = if let Some(stripped) = target_part
            .strip_prefix("https://")
            .or_else(|| target_part.strip_prefix("HTTPS://"))
        {
            (true, stripped)
        } else {
            (false, target_part)
        };

        let (authority, raw_path_opt) = match rest.split_once('/') {
            Some((auth, path_tail)) => (auth, Some(format!("/{path_tail}"))),
            None => (rest, None),
        };

        let (host_raw, port) = split_host_port(authority, 443);
        let host_pattern = host_raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if host_pattern.is_empty() {
            return None;
        }

        // Determine if this rule opts into L7 HTTPS Break-and-Inspect DPI:
        // Activated whenever explicit HTTP verbs were specified OR a non-trivial URL path was given.
        let has_meaningful_path = raw_path_opt
            .as_deref()
            .is_some_and(|p| p != "/" && !p.is_empty());

        let l7_contract = if explicit_methods.is_some() || (has_https_scheme && has_meaningful_path) {
            let methods = explicit_methods.unwrap_or_else(|| {
                vec![
                    "GET".into(),
                    "HEAD".into(),
                    "POST".into(),
                    "PUT".into(),
                    "PATCH".into(),
                ]
            });
            let raw_path = raw_path_opt.unwrap_or_else(|| "/*".into());
            let (path_prefix, prefix_wildcard) = if let Some(stripped) = raw_path.strip_suffix('*') {
                (stripped.to_string(), true)
            } else {
                (raw_path, false)
            };
            Some(L7UrlContract {
                allowed_methods: methods,
                path_prefix,
                prefix_wildcard,
            })
        } else {
            None
        };

        Some(Self {
            host_pattern,
            port,
            l7_contract,
        })
    }

    pub fn matches_host_and_port(&self, host: &str, port: u16) -> bool {
        if self.port != port {
            return false;
        }
        if let Some(suffix) = self.host_pattern.strip_prefix("*.") {
            host.ends_with(&format!(".{suffix}"))
        } else {
            host == self.host_pattern
        }
    }
}

impl L7UrlContract {
    pub fn permits(&self, method: &str, path_and_query: &str) -> bool {
        let m_upper = method.to_ascii_uppercase();
        if !self.allowed_methods.iter().any(|m| m == "*" || m == &m_upper) {
            return false;
        }
        let path_only = path_and_query.split('?').next().unwrap_or(path_and_query);
        if self.prefix_wildcard {
            path_only.starts_with(&self.path_prefix)
        } else {
            path_only == self.path_prefix
        }
    }
}

fn split_host_port(authority: &str, default_port: u16) -> (&str, u16) {
    if let Some((h, p)) = authority.rsplit_once(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return (h, port);
    }
    (authority, default_port)
}

/// Ephemeral per-boot Root CA held strictly in `adamant-capsule` supervisor RAM (`PR_SET_DUMPABLE=0`).
/// Its private key NEVER touches disk; only `ca_cert_pem` is shared read-only with the sandboxed child.
pub struct EphemeralCapsuleCa {
    ca_cert: Certificate,
    ca_key: KeyPair,
    ca_pem: String,
    leaf_cache: Mutex<HashMap<String, Arc<ServerConfig>>>,
}

#[allow(deprecated)]
pub(crate) fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

impl EphemeralCapsuleCa {
    pub fn generate_in_memory() -> anyhow::Result<Self> {
        let ca_key = KeyPair::generate().context("generate ephemeral CA keypair")?;
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.use_authority_key_identifier_extension = true;
        let mut dn = DistinguishedName::new();
        dn.push(
            DnType::CommonName,
            "Adamant Capsule Ephemeral In-Memory Egress Root CA",
        );
        dn.push(DnType::OrganizationName, "Adamant Zero-Compromise Capsule");
        params.distinguished_name = dn;
        params.not_before = date_time_ymd(2024, 1, 1);
        params.not_after = date_time_ymd(2030, 1, 1);

        let ca_cert = params
            .self_signed(&ca_key)
            .context("self-sign ephemeral Root CA")?;
        let ca_pem = ca_cert.pem();

        Ok(Self {
            ca_cert,
            ca_key,
            ca_pem,
            leaf_cache: Mutex::new(HashMap::new()),
        })
    }

    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_pem
    }

    pub fn server_config_for_domain(&self, domain: &str) -> anyhow::Result<Arc<ServerConfig>> {
        let key_domain = domain.to_ascii_lowercase();
        if let Some(cached) = self.leaf_cache.lock().expect("leaf cache").get(&key_domain) {
            return Ok(Arc::clone(cached));
        }

        let leaf_key = KeyPair::generate().context("generate ephemeral leaf keypair")?;
        let mut leaf_params =
            CertificateParams::new(vec![key_domain.clone()]).context("leaf SAN params")?;
        leaf_params.is_ca = IsCa::NoCa;
        leaf_params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        leaf_params.use_authority_key_identifier_extension = true;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, key_domain.clone());
        leaf_params.distinguished_name = dn;
        leaf_params.not_before = date_time_ymd(2024, 1, 1);
        leaf_params.not_after = date_time_ymd(2030, 1, 1);

        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &self.ca_cert, &self.ca_key)
            .context("sign ephemeral domain leaf cert")?;

        let cert_chain = vec![
            CertificateDer::from(leaf_cert.der().to_vec()),
            CertificateDer::from(self.ca_cert.der().to_vec()),
        ];
        let priv_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

        let mut cfg = ServerConfig::builder_with_provider(ring_provider())
            .with_safe_default_protocol_versions()
            .context("rustls protocol versions")?
            .with_no_client_auth()
            .with_single_cert(cert_chain, priv_key)
            .context("rustls leaf ServerConfig")?;
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

        let arc_cfg = Arc::new(cfg);
        self.leaf_cache
            .lock()
            .expect("leaf cache")
            .insert(key_domain, Arc::clone(&arc_cfg));
        Ok(arc_cfg)
    }
}

/// Replays an already-inspected initial TLS `ClientHello` buffer followed by the underlying stream.
pub struct PrefixedStream<S> {
    prefix: Cursor<Vec<u8>>,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(prefix_bytes: Vec<u8>, inner: S) -> Self {
        Self {
            prefix: Cursor::new(prefix_bytes),
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let pos = self.prefix.position() as usize;
        let slice = self.prefix.get_ref();
        if pos < slice.len() {
            let rem = &slice[pos..];
            let to_copy = rem.len().min(buf.remaining());
            buf.put_slice(&rem[..to_copy]);
            self.prefix.set_position((pos + to_copy) as u64);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgressPhantomCredential {
    pub domain: String,
    pub path_prefix: String,
    pub header_name: String,
    pub header_value: String,
}

#[derive(Debug, Clone)]
pub struct L7DpiLimits {
    pub max_outbound_request_bytes: usize,
    pub max_inbound_response_bytes: usize,
}

impl Default for L7DpiLimits {
    fn default() -> Self {
        Self {
            max_outbound_request_bytes: 65_536,
            max_inbound_response_bytes: 262_144,
        }
    }
}

pub enum L7InspectionOutcome {
    Allowed {
        summary: String,
        phantom_injected: bool,
    },
    BlockedMethodOrUrl {
        target: String,
        reason: String,
    },
    BlockedDlpOrBudget {
        target: String,
        reason: String,
    },
    BlockedUpstreamApi10 {
        target: String,
        reason: String,
    },
}

struct ParsedHttp1Message {
    first_line: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

/// Terminates the sandboxed client's TLS connection using an on-the-fly leaf cert for `domain`,
/// inspects the cleartext HTTP/1.1 request against `contracts` + outbound DLP + byte budgets,
/// re-encrypts upstream via `tokio-rustls` TLS 1.3, and inspects the vendor's response (`OWASP API10:2023`).
#[allow(clippy::too_many_arguments)]
pub async fn handle_l7_https_inspection<S>(
    client_stream: PrefixedStream<S>,
    domain: &str,
    port: u16,
    target_addr: SocketAddr,
    ca: &EphemeralCapsuleCa,
    contracts: &[L7UrlContract],
    extra_upstream_roots: &[CertificateDer<'static>],
    limits: &L7DpiLimits,
    phantom_credentials: &[EgressPhantomCredential],
) -> anyhow::Result<L7InspectionOutcome>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let server_cfg = ca.server_config_for_domain(domain)?;
    let acceptor = TlsAcceptor::from(server_cfg);
    let mut tls_client = acceptor
        .accept(client_stream)
        .await
        .context("inner L7 egress TLS handshake failed")?;

    // 1. Read & bound cleartext outgoing HTTP/1.1 request BEFORE dialing upstream.
    let req = match read_bounded_http1(&mut tls_client, limits.max_outbound_request_bytes).await {
        Ok(Some(msg)) => msg,
        Ok(None) => {
            return Ok(L7InspectionOutcome::BlockedMethodOrUrl {
                target: format!("{domain}:{port}"),
                reason: "empty TLS stream without HTTP request".into(),
            });
        }
        Err(err_msg) => {
            let status_line = if err_msg.contains("exceeded byte budget") {
                "HTTP/1.1 413 Payload Too Large\r\nX-Adamant-Capsule: egress-budget-blocked\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
            } else {
                "HTTP/1.1 400 Bad Request\r\nX-Adamant-Capsule: egress-framing-blocked\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
            };
            let _ = tls_client.write_all(status_line.as_bytes()).await;
            let _ = tls_client.shutdown().await;
            return Ok(L7InspectionOutcome::BlockedDlpOrBudget {
                target: format!("{domain}:{port}"),
                reason: err_msg,
            });
        }
    };

    let parts: Vec<&str> = req.first_line.split_whitespace().collect();
    if parts.len() != 3 || !parts[2].starts_with("HTTP/1.") {
        let _ = tls_client
            .write_all(b"HTTP/1.1 400 Bad Request\r\nX-Adamant-Capsule: egress-non-http-blocked\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
            .await;
        let _ = tls_client.shutdown().await;
        return Ok(L7InspectionOutcome::BlockedMethodOrUrl {
            target: format!("{domain}:{port}"),
            reason: "non-HTTP/1.x binary protocol inside TLS tunnel prohibited".into(),
        });
    }
    let method = parts[0].to_ascii_uppercase();
    let raw_target = parts[1];
    let path_and_query = normalize_request_target(raw_target, domain);
    let full_url_label = format!("{method} https://{domain}:{port}{path_and_query}");

    // 2. Verify HTTP Host header matches TLS SNI (anti-Host-header domain-fronting inside TLS!)
    let host_hdr = req
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| split_host_port(v.trim(), port).0.to_ascii_lowercase())
        .unwrap_or_default();
    if !host_hdr.is_empty() && host_hdr != domain {
        let _ = tls_client
            .write_all(b"HTTP/1.1 403 Forbidden\r\nX-Adamant-Capsule: egress-host-sni-mismatch\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
            .await;
        let _ = tls_client.shutdown().await;
        return Ok(L7InspectionOutcome::BlockedMethodOrUrl {
            target: full_url_label,
            reason: format!("inner HTTP Host '{host_hdr}' mismatched TLS SNI '{domain}'"),
        });
    }

    // 3. Enforce exact [METHOD] https://domain/path-prefix allowlist contract.
    if matches!(method.as_str(), "TRACE" | "CONNECT")
        || !contracts.iter().any(|c| c.permits(&method, &path_and_query))
    {
        let _ = tls_client
            .write_all(b"HTTP/1.1 403 Forbidden\r\nX-Adamant-Capsule: egress-url-or-method-blocked\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
            .await;
        let _ = tls_client.shutdown().await;
        return Ok(L7InspectionOutcome::BlockedMethodOrUrl {
            target: full_url_label,
            reason: "outbound HTTP method or URL path is not allowlisted in adamant.toml".into(),
        });
    }

    // 4. Outbound Payload & Header DLP / Honeytoken / Credential Exfiltration Scan.
    let mut inspectable_text = String::with_capacity(req.body.len() + 256);
    inspectable_text.push_str(&path_and_query);
    inspectable_text.push('\n');
    for (k, v) in &req.headers {
        inspectable_text.push_str(k);
        inspectable_text.push_str(": ");
        inspectable_text.push_str(v);
        inspectable_text.push('\n');
    }
    inspectable_text.push_str(&String::from_utf8_lossy(&req.body));

    if let Some(dlp_hit) = detect_outbound_dlp_leak(&inspectable_text) {
        let _ = tls_client
            .write_all(b"HTTP/1.1 403 Forbidden\r\nX-Adamant-Capsule: egress-dlp-blocked\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
            .await;
        let _ = tls_client.shutdown().await;
        return Ok(L7InspectionOutcome::BlockedDlpOrBudget {
            target: full_url_label,
            reason: format!("outbound DLP halted exfiltration ({dlp_hit})"),
        });
    }

    // 5. Dial verified upstream & establish real TLS 1.3 connection
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for extra in extra_upstream_roots {
        root_store
            .add(extra.clone())
            .context("add custom upstream root CA")?;
    }
    let mut client_cfg = ClientConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()
        .context("upstream rustls versions")?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

    let connector = TlsConnector::from(Arc::new(client_cfg));
    let server_name = ServerName::try_from(domain.to_string())
        .map_err(|_| anyhow::anyhow!("invalid DNS server name '{domain}'"))?;
    let tcp_up = TcpStream::connect(target_addr).await?;
    let mut tls_upstream = connector
        .connect(server_name, tcp_up)
        .await
        .context("upstream TLS handshake failed")?;

    // Match optional supervisor-held phantom credentials AFTER domain, L7 path/method, and DLP checks succeed.
    let matching_phantoms: Vec<&EgressPhantomCredential> = phantom_credentials
        .iter()
        .filter(|cred| {
            cred.domain.eq_ignore_ascii_case(domain)
                && path_and_query.starts_with(&cred.path_prefix)
        })
        .collect();

    // Forward sanitized HTTP/1.1 request (forcing `Connection: close` & `Accept-Encoding: identity` so response is inspectable)
    let mut out_wire = format!("{method} {path_and_query} HTTP/1.1\r\nHost: {domain}\r\nConnection: close\r\nAccept-Encoding: identity\r\n");
    for (k, v) in &req.headers {
        let overridden_by_phantom = matching_phantoms
            .iter()
            .any(|c| c.header_name.eq_ignore_ascii_case(k));
        if !overridden_by_phantom
            && !matches!(
                k.to_ascii_lowercase().as_str(),
                "host" | "connection" | "accept-encoding" | "transfer-encoding" | "content-length"
            )
        {
            out_wire.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    for cred in &matching_phantoms {
        out_wire.push_str(&format!("{}: {}\r\n", cred.header_name, cred.header_value));
    }
    if !req.body.is_empty() || matches!(method.as_str(), "POST" | "PUT" | "PATCH") {
        out_wire.push_str(&format!("Content-Length: {}\r\n", req.body.len()));
    }
    out_wire.push_str("\r\n");

    tls_upstream.write_all(out_wire.as_bytes()).await?;
    if !req.body.is_empty() {
        tls_upstream.write_all(&req.body).await?;
    }
    tls_upstream.flush().await?;

    // 6. Read & Sanitize Third-Party Upstream Response (`OWASP API10:2023` Defense!)
    let resp = match read_bounded_http1_response(&mut tls_upstream, limits.max_inbound_response_bytes).await {
        Ok(msg) => msg,
        Err(reason) => {
            let _ = tls_client
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nX-Adamant-Capsule: upstream-api10-blocked\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                .await;
            let _ = tls_client.shutdown().await;
            return Ok(L7InspectionOutcome::BlockedUpstreamApi10 {
                target: full_url_label,
                reason,
            });
        }
    };

    let status_code = resp
        .first_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(502);

    // Block 3xx third-party SSRF redirects (e.g. Location: http://169.254.169.254/...)
    if (300..400).contains(&status_code) {
        let _ = tls_client
            .write_all(b"HTTP/1.1 502 Bad Gateway\r\nX-Adamant-Capsule: upstream-redirect-blocked\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
            .await;
        let _ = tls_client.shutdown().await;
        return Ok(L7InspectionOutcome::BlockedUpstreamApi10 {
            target: full_url_label,
            reason: format!("blocked third-party HTTP {status_code} redirect response (OWASP API10)"),
        });
    }

    // Reject compressed zip-bomb responses when Accept-Encoding: identity was requested
    if resp
        .headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("content-encoding") && !v.trim().eq_ignore_ascii_case("identity"))
    {
        let _ = tls_client
            .write_all(b"HTTP/1.1 502 Bad Gateway\r\nX-Adamant-Capsule: upstream-compression-blocked\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
            .await;
        let _ = tls_client.shutdown().await;
        return Ok(L7InspectionOutcome::BlockedUpstreamApi10 {
            target: full_url_label,
            reason: "unsolicited compressed Content-Encoding from third-party API blocked".into(),
        });
    }

    // If upstream returned JSON, enforce strict RFC 8259 duplicate-key, __proto__, surrogate & BiDi checks.
    let is_json_ct = resp.headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("content-type") && v.to_ascii_lowercase().contains("json")
    });
    if is_json_ct && !resp.body.is_empty() {
        match parse_strict_json_bytes(&resp.body) {
            Ok(val) if !contains_control_chars(&val) => {}
            _ => {
                let _ = tls_client
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nX-Adamant-Capsule: upstream-api10-json-blocked\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                    .await;
                let _ = tls_client.shutdown().await;
                return Ok(L7InspectionOutcome::BlockedUpstreamApi10 {
                    target: full_url_label,
                    reason: "third-party JSON response failed strict RFC 8259 / prototype-pollution / control-char inspection".into(),
                });
            }
        }
    }

    // Relay clean, verified response back over the inner TLS stream
    let mut resp_wire = format!("{}\r\nConnection: close\r\nContent-Length: {}\r\n", resp.first_line, resp.body.len());
    for (k, v) in &resp.headers {
        if !matches!(
            k.to_ascii_lowercase().as_str(),
            "connection" | "transfer-encoding" | "content-length"
        ) {
            resp_wire.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    resp_wire.push_str("\r\n");
    tls_client.write_all(resp_wire.as_bytes()).await?;
    if !resp.body.is_empty() {
        tls_client.write_all(&resp.body).await?;
    }
    let _ = tls_client.shutdown().await;

    Ok(L7InspectionOutcome::Allowed {
        summary: format!("{full_url_label} -> {status_code}"),
        phantom_injected: !matching_phantoms.is_empty(),
    })
}

fn normalize_request_target(raw_target: &str, domain: &str) -> String {
    let prefix = format!("https://{domain}");
    if let Some(rest) = raw_target.strip_prefix(&prefix) {
        if rest.is_empty() {
            "/".into()
        } else {
            rest.to_string()
        }
    } else if raw_target.starts_with('/') {
        raw_target.to_string()
    } else {
        format!("/{raw_target}")
    }
}

fn detect_outbound_dlp_leak(text: &str) -> Option<&'static str> {
    let checks: [(&str, &str); 9] = [
        ("canary honeytoken", r"CANARY_SECRET_[A-Z0-9_]+"),
        ("live Stripe secret key", r"sk_live_[0-9a-zA-Z]{10,}"),
        ("AWS access key ID", r"AKIA[0-9A-Z]{16}"),
        ("GitHub personal/app token", r"gh[pousr]_[A-Za-z0-9_]{20,}"),
        ("Google API key", r"AIza[0-9A-Za-z\-_]{35}"),
        ("Slack token", r"xox[baprs]-[0-9A-Za-z\-]{10,}"),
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

async fn read_bounded_http1<R: AsyncRead + Unpin>(
    stream: &mut R,
    max_body_bytes: usize,
) -> Result<Option<ParsedHttp1Message>, String> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| format!("read error: {e}"))?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err("truncated HTTP headers before CRLFCRLF".into());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 16_384 {
            return Err("HTTP header block exceeded 16 KiB limit".into());
        }
    };

    let head_str = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| "non-UTF8 HTTP header bytes".to_string())?;
    let mut lines = head_str.split("\r\n");
    let first_line = lines.next().unwrap_or("").trim().to_string();

    let mut headers = Vec::new();
    let mut content_lengths: Vec<usize> = Vec::new();
    let mut has_te = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err("malformed HTTP header line".into());
        };
        if k.contains(['\r', '\n', ' ', '\t']) || v.contains(['\r', '\n']) {
            return Err("prohibited whitespace or CRLF in HTTP header".into());
        }
        let k_trim = k.trim().to_string();
        let v_trim = v.trim().to_string();
        if k_trim.eq_ignore_ascii_case("transfer-encoding") {
            has_te = true;
        }
        if k_trim.eq_ignore_ascii_case("content-length") {
            let len = v_trim
                .parse::<usize>()
                .map_err(|_| "invalid Content-Length integer".to_string())?;
            content_lengths.push(len);
        }
        headers.push((k_trim, v_trim));
    }

    // Block CL.TE and duplicate Content-Length smuggling on outbound traffic too.
    if has_te {
        return Err("Transfer-Encoding prohibited in L7 egress gate; use fixed Content-Length".into());
    }
    if content_lengths.len() > 1 {
        return Err("duplicate Content-Length headers prohibited".into());
    }
    let expected_body = content_lengths.first().copied().unwrap_or(0);
    if expected_body > max_body_bytes {
        return Err(format!(
            "outbound body ({expected_body} bytes) exceeded byte budget ({max_body_bytes} bytes)"
        ));
    }

    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < expected_body {
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| format!("body read error: {e}"))?;
        if n == 0 {
            return Err("truncated HTTP body".into());
        }
        body.extend_from_slice(&tmp[..n]);
        if body.len() > max_body_bytes {
            return Err("outbound body exceeded byte budget".into());
        }
    }
    body.truncate(expected_body);

    Ok(Some(ParsedHttp1Message {
        first_line,
        headers,
        body,
    }))
}

async fn read_bounded_http1_response<R: AsyncRead + Unpin>(
    stream: &mut R,
    max_body_bytes: usize,
) -> Result<ParsedHttp1Message, String> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| format!("upstream read error: {e}"))?;
        if n == 0 {
            return Err("upstream closed connection before sending HTTP headers".into());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 32_768 {
            return Err("upstream HTTP response headers exceeded 32 KiB".into());
        }
    };

    let head_str = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| "upstream returned non-UTF8 HTTP headers".to_string())?;
    let mut lines = head_str.split("\r\n");
    let first_line = lines.next().unwrap_or("").trim().to_string();

    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let k_trim = k.trim().to_string();
            let v_trim = v.trim().to_string();
            if k_trim.eq_ignore_ascii_case("content-length") {
                let len = v_trim
                    .parse::<usize>()
                    .map_err(|_| "invalid upstream Content-Length".to_string())?;
                if len > max_body_bytes {
                    return Err(format!(
                        "upstream response Content-Length ({len}) exceeded API10 budget ({max_body_bytes})"
                    ));
                }
                content_length = Some(len);
            }
            if k_trim.eq_ignore_ascii_case("transfer-encoding")
                && v_trim.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
            headers.push((k_trim, v_trim));
        }
    }

    let mut raw_body = buf[header_end + 4..].to_vec();
    if let Some(expected) = content_length {
        while raw_body.len() < expected {
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| format!("upstream body read error: {e}"))?;
            if n == 0 {
                break;
            }
            raw_body.extend_from_slice(&tmp[..n]);
            if raw_body.len() > max_body_bytes {
                return Err("upstream response body exceeded API10 byte budget".into());
            }
        }
        raw_body.truncate(expected.min(raw_body.len()));
    } else {
        loop {
            if raw_body.len() > max_body_bytes {
                return Err("upstream streaming response exceeded API10 byte budget".into());
            }
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| format!("upstream EOF read error: {e}"))?;
            if n == 0 {
                break;
            }
            raw_body.extend_from_slice(&tmp[..n]);
        }
        if is_chunked {
            raw_body = decode_chunked_body(&raw_body, max_body_bytes)?;
        }
    }

    Ok(ParsedHttp1Message {
        first_line,
        headers,
        body: raw_body,
    })
}

fn decode_chunked_body(raw: &[u8], max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(rel_crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = std::str::from_utf8(&raw[pos..pos + rel_crlf])
            .map_err(|_| "invalid chunk size header".to_string())?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| "invalid chunk hex length".to_string())?;
        pos += rel_crlf + 2;
        if chunk_len == 0 {
            break;
        }
        if out.len() + chunk_len > max_bytes || pos + chunk_len > raw.len() {
            return Err("chunked upstream response exceeded API10 byte budget or truncated".into());
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len + 2;
    }
    Ok(out)
}
