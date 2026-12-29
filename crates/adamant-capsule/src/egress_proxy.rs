use crate::l7_egress_dpi::{
    EgressPhantomCredential, EphemeralCapsuleCa, L7DpiLimits, L7InspectionOutcome, L7UrlContract,
    ParsedEgressRule, PrefixedStream, handle_l7_https_inspection,
};
use adamant_protocol::EgressPolicy;
use rustls_pki_types::CertificateDer;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream, UnixListener, lookup_host};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EgressTelemetry {
    pub allowed_connections: Vec<String>,
    pub blocked_connections: Vec<(String, String)>,
    pub l7_inspected_requests: Vec<String>,
    pub l7_url_or_method_blocks: Vec<(String, String)>,
    pub l7_dlp_blocks: Vec<(String, String)>,
    pub l7_api10_response_blocks: Vec<(String, String)>,
    pub l7_phantom_credential_injections: usize,
}

#[derive(Clone)]
pub struct DomainEgressProxy {
    policy: EgressPolicy,
    parsed_rules: Vec<ParsedEgressRule>,
    allow_private_upstream_ips: bool,
    pinned_endpoints: HashMap<String, SocketAddr>,
    ephemeral_ca: Arc<EphemeralCapsuleCa>,
    extra_upstream_roots: Vec<CertificateDer<'static>>,
    l7_limits: L7DpiLimits,
    phantom_credentials: Vec<EgressPhantomCredential>,
    pub telemetry: Arc<Mutex<EgressTelemetry>>,
}

impl DomainEgressProxy {
    pub fn new(policy: EgressPolicy, allow_private_upstream_ips: bool) -> Self {
        let parsed_rules = policy
            .allowed_domains
            .iter()
            .filter_map(|e| ParsedEgressRule::parse(e))
            .collect();
        let ephemeral_ca = Arc::new(
            EphemeralCapsuleCa::generate_in_memory()
                .expect("generate ephemeral in-memory capsule Root CA"),
        );
        Self {
            policy,
            parsed_rules,
            allow_private_upstream_ips,
            pinned_endpoints: HashMap::new(),
            ephemeral_ca,
            extra_upstream_roots: Vec::new(),
            l7_limits: L7DpiLimits::default(),
            phantom_credentials: Vec::new(),
            telemetry: Arc::new(Mutex::new(EgressTelemetry::default())),
        }
    }

    /// Configures supervisor-held third-party SaaS credentials injected during L7 HTTPS Break-and-Inspect
    /// so the jailed application never holds live API keys in memory or environment variables.
    pub fn with_phantom_credentials(mut self, creds: Vec<EgressPhantomCredential>) -> Self {
        self.phantom_credentials = creds;
        self
    }

    /// Returns the PEM-encoded public certificate of the ephemeral per-boot Root CA (private key stays in RAM).
    pub fn ephemeral_ca_cert_pem(&self) -> &str {
        self.ephemeral_ca.ca_cert_pem()
    }

    /// Adds a trusted upstream Root CA DER certificate (used in deterministic local TLS 1.3 tests).
    pub fn with_upstream_root_ca_der(mut self, cert_der: Vec<u8>) -> Self {
        self.extra_upstream_roots
            .push(CertificateDer::from(cert_der));
        self
    }

    /// Overrides the default L7 outbound request / inbound response byte budgets.
    pub fn with_l7_limits(mut self, limits: L7DpiLimits) -> Self {
        self.l7_limits = limits;
        self
    }

    /// Returns all L7 URL/method contracts configured for `(domain, port)`.
    /// When non-empty, `DomainEgressProxy` performs full Ephemeral-CA TLS Break-and-Inspect L7 DPI.
    pub fn l7_contracts_for(&self, domain: &str, port: u16) -> Vec<L7UrlContract> {
        let host = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        self.parsed_rules
            .iter()
            .filter(|r| r.matches_host_and_port(&host, port))
            .filter_map(|r| r.l7_contract.clone())
            .collect()
    }

    /// Pins an allowlisted domain directly to a verified upstream `SocketAddr` (eliminating DNS poisoning
    /// and enabling deterministic local mock-TLS verification without external network traffic).
    pub fn with_pinned_endpoint(mut self, domain: &str, addr: SocketAddr) -> Self {
        self.pinned_endpoints
            .insert(domain.trim().to_ascii_lowercase(), addr);
        self
    }

    /// Strictly checks whether a target hostname (on default HTTPS port 443) is permitted by `EgressPolicy`.
    /// Raw IP literals and plain `http://` URLs are always rejected.
    pub fn verify_domain(&self, raw_host: &str) -> Result<String, String> {
        self.verify_domain_and_port(raw_host, 443)
    }

    /// Strictly checks whether `(raw_host, port)` is permitted by `EgressPolicy`.
    /// Entries in `allowed_domains` may be domain names (`api.stripe.com`, `*.internal.corp` -> port 443 only),
    /// `domain:port` (`vault.internal.corp:8443`), or `https://domain[:port][/path]` URLs.
    /// Non-443 ports are blocked unless explicitly whitelisted for that domain, preventing SSH/C2 port-hopping.
    pub fn verify_domain_and_port(&self, raw_host: &str, port: u16) -> Result<String, String> {
        let trimmed = raw_host.trim();
        if trimmed.to_ascii_lowercase().starts_with("http://") {
            return Err("unencrypted http:// URLs are prohibited; TLS https:// required".into());
        }
        let host_candidate = if let Some(rest) = trimmed
            .strip_prefix("https://")
            .or_else(|| trimmed.strip_prefix("HTTPS://"))
        {
            rest.split('/').next().unwrap_or("")
        } else {
            trimmed.split('/').next().unwrap_or("")
        };
        let (parsed_host, effective_port) = parse_host_port(host_candidate, port);
        let host = parsed_host
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();

        if host.is_empty() {
            return Err("empty destination hostname".into());
        }

        let stripped_brackets = host.trim_start_matches('[').trim_end_matches(']');
        if stripped_brackets.parse::<IpAddr>().is_ok() {
            return Err(format!(
                "raw IP literal '{host}' prohibited; must use allowlisted domain name"
            ));
        }

        if !self.policy.default_deny {
            return Ok(host);
        }

        let matched = self
            .parsed_rules
            .iter()
            .any(|r| r.matches_host_and_port(&host, effective_port));

        if matched {
            Ok(host)
        } else {
            Err(format!(
                "destination '{host}:{effective_port}' is not allowlisted in adamant.toml egress_policy"
            ))
        }
    }

    pub async fn spawn(self, bind_addr: &str) -> anyhow::Result<SocketAddr> {
        let listener = TcpListener::bind(bind_addr).await?;
        let addr = listener.local_addr()?;

        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let proxy = self.clone();
                tokio::spawn(async move {
                    let _ = proxy.handle_client(stream).await;
                });
            }
        });

        Ok(addr)
    }

    /// Spawns the egress gate on an `AF_UNIX` domain socket (mode `0600`) so an application confined
    /// inside a zero-route `CLONE_NEWNET` namespace can submit outbound TLS requests ONLY through this gate.
    pub fn spawn_unix(self, socket_path: std::path::PathBuf) -> anyhow::Result<()> {
        let _ = std::fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))?;
        }

        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let proxy = self.clone();
                tokio::spawn(async move {
                    let _ = proxy.handle_client(stream).await;
                });
            }
        });

        Ok(())
    }

    async fn handle_client<S>(&self, mut client: S) -> anyhow::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let Some(initial) = read_initial_or_complete_tls_hello(&mut client).await? else {
            return Ok(());
        };

        // Case 1: Direct TLS Handshake Record (0x16) -> extract TLS ClientHello SNI
        if initial[0] == 0x16 {
            let Some(sni) = extract_tls_client_hello_sni(&initial) else {
                self.record_block("<missing-tls-sni>", "TLS ClientHello missing SNI extension");
                return Ok(());
            };

            let domain = match self.verify_domain(&sni) {
                Ok(d) => d,
                Err(reason) => {
                    self.record_block(&sni, &reason);
                    return Ok(());
                }
            };

            let target_addr = match self.resolve_safe_upstream(&domain, 443).await {
                Ok(a) => a,
                Err(reason) => {
                    self.record_block(&domain, &reason);
                    return Ok(());
                }
            };

            let l7_contracts = self.l7_contracts_for(&domain, 443);
            if !l7_contracts.is_empty() {
                let prefixed = PrefixedStream::new(initial, client);
                self.execute_l7_pipeline(prefixed, &domain, 443, target_addr, &l7_contracts)
                    .await?;
                return Ok(());
            }

            let mut upstream = TcpStream::connect(target_addr).await?;
            self.record_allow(&format!("{domain}:443"));
            upstream.write_all(&initial).await?;
            let _ = copy_bidirectional(&mut client, &mut upstream).await;
            return Ok(());
        }

        // Case 2: HTTP CONNECT host:port HTTP/1.1 proxy request
        let req_text = String::from_utf8_lossy(&initial);
        let first_line = req_text.lines().next().unwrap_or("");
        let parts: Vec<&str> = first_line.split_whitespace().collect();

        if parts.len() >= 2 && parts[0].eq_ignore_ascii_case("CONNECT") {
            let authority = parts[1];
            let (host_part, port) = parse_host_port(authority, 443);

            let domain = match self.verify_domain_and_port(host_part, port) {
                Ok(d) => d,
                Err(reason) => {
                    self.record_block(host_part, &reason);
                    let _ = client
                        .write_all(
                            b"HTTP/1.1 403 Forbidden\r\nX-Adamant-Capsule: egress-blocked\r\nContent-Length: 0\r\n\r\n",
                        )
                        .await;
                    return Ok(());
                }
            };

            let target_addr = match self.resolve_safe_upstream(&domain, port).await {
                Ok(a) => a,
                Err(reason) => {
                    self.record_block(&domain, &reason);
                    let _ = client
                        .write_all(
                            b"HTTP/1.1 403 Forbidden\r\nX-Adamant-Capsule: ssrf-ip-blocked\r\nContent-Length: 0\r\n\r\n",
                        )
                        .await;
                    return Ok(());
                }
            };

            client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await?;

            // Strict anti-domain-fronting & anti-raw-ciphertext-tunnel check:
            // After CONNECT 200, the very first inner frame MUST be a valid TLS ClientHello (0x16)
            // whose SNI matches the CONNECT authority (buffered across TCP chunks up to 16 KiB).
            let Some(inner_first) = read_initial_or_complete_tls_hello(&mut client).await? else {
                return Ok(());
            };

            if inner_first[0] != 0x16 {
                self.record_block(
                    &domain,
                    "opaque non-TLS binary/encrypted stream inside CONNECT tunnel prohibited",
                );
                return Ok(());
            }
            match extract_tls_client_hello_sni(&inner_first) {
                Some(inner_sni) if inner_sni.eq_ignore_ascii_case(&domain) => {}
                other => {
                    self.record_block(
                        &domain,
                        &format!(
                            "TLS SNI mismatch inside CONNECT tunnel (CONNECT={domain}, SNI={other:?})"
                        ),
                    );
                    return Ok(());
                }
            }

            let l7_contracts = self.l7_contracts_for(&domain, port);
            if !l7_contracts.is_empty() {
                let prefixed = PrefixedStream::new(inner_first, client);
                self.execute_l7_pipeline(prefixed, &domain, port, target_addr, &l7_contracts)
                    .await?;
                return Ok(());
            }

            let mut upstream = TcpStream::connect(target_addr).await?;
            self.record_allow(&format!("{domain}:{port}"));
            upstream.write_all(&inner_first).await?;
            let _ = copy_bidirectional(&mut client, &mut upstream).await;
            return Ok(());
        }

        // Any plain unencrypted HTTP / unknown protocol attempt is denied by default
        self.record_block(
            "<non-tls-egress>",
            "unencrypted non-CONNECT HTTP or unknown protocol denied",
        );
        let _ = client
            .write_all(b"HTTP/1.1 403 Forbidden\r\nX-Adamant-Capsule: tls-required\r\nContent-Length: 0\r\n\r\n")
            .await;
        Ok(())
    }

    async fn resolve_safe_upstream(&self, domain: &str, port: u16) -> Result<SocketAddr, String> {
        if let Some(&pinned) = self.pinned_endpoints.get(&domain.to_ascii_lowercase()) {
            return Ok(pinned);
        }

        let addrs: Vec<SocketAddr> = lookup_host((domain, port))
            .await
            .map_err(|e| format!("DNS lookup failed for {domain}:{port}: {e}"))?
            .collect();

        for addr in addrs {
            if self.is_ip_permitted(addr.ip()) {
                return Ok(addr);
            }
        }

        Err(format!(
            "DNS resolution for '{domain}' resolved exclusively to blocked loopback/private/metadata SSRF IPs"
        ))
    }

    pub fn is_ip_permitted(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                if v4.is_loopback()
                    || v4.is_unspecified()
                    || v4.is_link_local() // Blocks 169.254.169.254 cloud metadata SSRF
                    || v4.is_broadcast()
                    || v4.is_multicast()
                {
                    return false;
                }
                self.allow_private_upstream_ips || !v4.is_private()
            }
            IpAddr::V6(v6) => {
                if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
                    return false;
                }
                let seg0 = v6.segments()[0];
                let is_link_local = (seg0 & 0xffc0) == 0xfe80;
                let is_unique_local = (seg0 & 0xfe00) == 0xfc00;
                !(is_link_local || (!self.allow_private_upstream_ips && is_unique_local))
            }
        }
    }

    fn record_allow(&self, dest: &str) {
        self.telemetry
            .lock()
            .expect("lock")
            .allowed_connections
            .push(dest.to_string());
    }

    fn record_block(&self, dest: &str, reason: &str) {
        self.telemetry
            .lock()
            .expect("lock")
            .blocked_connections
            .push((dest.to_string(), reason.to_string()));
    }

    async fn execute_l7_pipeline<S>(
        &self,
        prefixed: PrefixedStream<S>,
        domain: &str,
        port: u16,
        target_addr: SocketAddr,
        contracts: &[L7UrlContract],
    ) -> anyhow::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let outcome = handle_l7_https_inspection(
            prefixed,
            domain,
            port,
            target_addr,
            &self.ephemeral_ca,
            contracts,
            &self.extra_upstream_roots,
            &self.l7_limits,
            &self.phantom_credentials,
        )
        .await?;

        let mut t = self.telemetry.lock().expect("lock");
        match outcome {
            L7InspectionOutcome::Allowed {
                summary,
                phantom_injected,
            } => {
                t.allowed_connections.push(format!("{domain}:{port}"));
                t.l7_inspected_requests.push(summary);
                if phantom_injected {
                    t.l7_phantom_credential_injections += 1;
                }
            }
            L7InspectionOutcome::BlockedMethodOrUrl { target, reason } => {
                t.blocked_connections.push((target.clone(), reason.clone()));
                t.l7_url_or_method_blocks.push((target, reason));
            }
            L7InspectionOutcome::BlockedDlpOrBudget { target, reason } => {
                t.blocked_connections.push((target.clone(), reason.clone()));
                t.l7_dlp_blocks.push((target, reason));
            }
            L7InspectionOutcome::BlockedUpstreamApi10 { target, reason } => {
                t.blocked_connections.push((target.clone(), reason.clone()));
                t.l7_api10_response_blocks.push((target, reason));
            }
        }
        Ok(())
    }
}

fn parse_host_port(authority: &str, default_port: u16) -> (&str, u16) {
    if let Some((h, p)) = authority.rsplit_once(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return (h, port);
    }
    (authority, default_port)
}

/// Reads the initial frame (or reassembles a multi-chunk / large post-quantum TLS `ClientHello` record
/// up to `16 KiB` under a `3s` timeout) so fragmented handshakes never truncate and stalled sockets abort.
async fn read_initial_or_complete_tls_hello<S>(stream: &mut S) -> anyhow::Result<Option<Vec<u8>>>
where
    S: AsyncRead + Unpin,
{
    const MAX_INITIAL_FRAME: usize = 16_384;
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 4096];

    let first_n = match tokio::time::timeout(
        std::time::Duration::from_secs(3),
        stream.read(&mut tmp),
    )
    .await
    {
        Ok(Ok(0)) | Err(_) => return Ok(None),
        Ok(Ok(n)) => n,
        Ok(Err(e)) => return Err(e.into()),
    };
    buf.extend_from_slice(&tmp[..first_n]);

    // If this is a TLS Handshake record (0x16), keep reading until we have the full 5-byte header + record body
    if buf[0] == 0x16 {
        while buf.len() < 5 {
            let n = tokio::time::timeout(std::time::Duration::from_secs(2), stream.read(&mut tmp))
                .await
                .map_err(|_| anyhow::anyhow!("TLS header read timeout"))??;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        if buf.len() >= 5 {
            let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
            let needed = (5 + rec_len).min(MAX_INITIAL_FRAME);
            while buf.len() < needed {
                let n =
                    tokio::time::timeout(std::time::Duration::from_secs(2), stream.read(&mut tmp))
                        .await
                        .map_err(|_| anyhow::anyhow!("TLS ClientHello read timeout"))??;
                if n == 0 {
                    break;
                }
                let take = n.min(MAX_INITIAL_FRAME.saturating_sub(buf.len()));
                buf.extend_from_slice(&tmp[..take]);
                if buf.len() >= MAX_INITIAL_FRAME {
                    break;
                }
            }
        }
    }

    Ok(Some(buf))
}

/// Bounds-checked, zero-unsafe parser extracting the `server_name` (SNI) from a TLS `ClientHello` record.
pub fn extract_tls_client_hello_sni(buf: &[u8]) -> Option<String> {
    // TLS Record Header: [ContentType=0x16][VerMajor=0x03][VerMinor][LenHi][LenLo]
    if buf.len() < 5 || buf[0] != 0x16 {
        return None;
    }
    let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let record = buf.get(5..5 + record_len.min(buf.len() - 5))?;

    // Handshake Header: [HandshakeType=0x01 ClientHello][Len24 (3 bytes)]
    if record.len() < 4 || record[0] != 0x01 {
        return None;
    }
    let hs_len = ((record[1] as usize) << 16) | ((record[2] as usize) << 8) | (record[3] as usize);
    let body = record.get(4..4 + hs_len.min(record.len() - 4))?;

    // ClientVersion (2) + Random (32) = 34 bytes
    let mut pos = 34;
    if body.len() < pos + 1 {
        return None;
    }

    // Session ID
    let sid_len = *body.get(pos)? as usize;
    pos += 1 + sid_len;

    // Cipher Suites
    let cs_bytes = body.get(pos..pos + 2)?;
    let cs_len = u16::from_be_bytes([cs_bytes[0], cs_bytes[1]]) as usize;
    pos += 2 + cs_len;

    // Compression Methods
    let comp_len = *body.get(pos)? as usize;
    pos += 1 + comp_len;

    // Extensions Length
    let ext_hdr = body.get(pos..pos + 2)?;
    let ext_total_len = u16::from_be_bytes([ext_hdr[0], ext_hdr[1]]) as usize;
    pos += 2;
    let mut ext_slice = body.get(pos..pos + ext_total_len.min(body.len().saturating_sub(pos)))?;

    while ext_slice.len() >= 4 {
        let ext_type = u16::from_be_bytes([ext_slice[0], ext_slice[1]]);
        let ext_len = u16::from_be_bytes([ext_slice[2], ext_slice[3]]) as usize;
        let ext_data = ext_slice.get(4..4 + ext_len)?;
        ext_slice = ext_slice.get(4 + ext_len..)?;

        // Extension 0x0000 = server_name (SNI)
        if ext_type == 0x0000 && ext_data.len() >= 5 {
            let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
            let mut list = ext_data.get(2..2 + list_len.min(ext_data.len() - 2))?;
            while list.len() >= 3 {
                let name_type = list[0];
                let name_len = u16::from_be_bytes([list[1], list[2]]) as usize;
                let name_bytes = list.get(3..3 + name_len)?;
                if name_type == 0x00 {
                    return std::str::from_utf8(name_bytes).ok().map(ToString::to_string);
                }
                list = list.get(3 + name_len..)?;
            }
        }
    }

    None
}
