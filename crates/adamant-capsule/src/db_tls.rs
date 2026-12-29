use anyhow::Context;
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
    ServerName,
};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

/// TLS 1.3 + Mutual TLS (`mTLS`) upstream DBMS wire configuration for PostgreSQL (`SSLRequest`),
/// MariaDB / MySQL (`CLIENT_SSL`), and RethinkDB (`V1_0` over TLS 1.3).
///
/// Enforces `TLS 1.3` exclusively (zero `TLS 1.2` or cleartext downgrade) and zeroizes any
/// in-memory mTLS client private key material on drop.
#[derive(Clone, Debug)]
pub struct DbUpstreamTlsConfig {
    pub server_name: String,
    pub extra_root_ca_ders: Vec<Vec<u8>>,
    pub mtls_client_cert_chain_ders: Vec<Vec<u8>>,
    mtls_client_key_tag: Option<MtlsKeyFormat>,
    mtls_client_key_der: Option<Zeroizing<Vec<u8>>>,
}

#[derive(Clone, Copy, Debug)]
enum MtlsKeyFormat {
    Pkcs8,
    Pkcs1,
    Sec1,
}

impl DbUpstreamTlsConfig {
    pub fn new(server_name: impl Into<String>) -> Self {
        Self {
            server_name: server_name.into(),
            extra_root_ca_ders: Vec::new(),
            mtls_client_cert_chain_ders: Vec::new(),
            mtls_client_key_tag: None,
            mtls_client_key_der: None,
        }
    }

    pub fn has_mtls_client_identity(&self) -> bool {
        !self.mtls_client_cert_chain_ders.is_empty() && self.mtls_client_key_der.is_some()
    }

    pub fn with_root_ca_der(mut self, cert_der: Vec<u8>) -> Self {
        self.extra_root_ca_ders.push(cert_der);
        self
    }

    pub fn with_root_ca_pem(mut self, pem_bytes: &[u8]) -> anyhow::Result<Self> {
        let certs = parse_pem_blocks(pem_bytes, "CERTIFICATE")?;
        if certs.is_empty() {
            anyhow::bail!("no CERTIFICATE PEM blocks found in DBMS root CA bundle");
        }
        self.extra_root_ca_ders.extend(certs);
        Ok(self)
    }

    pub fn with_mtls_client_der(
        mut self,
        cert_chain_ders: Vec<Vec<u8>>,
        pkcs8_key_der: Vec<u8>,
    ) -> Self {
        self.mtls_client_cert_chain_ders = cert_chain_ders;
        self.mtls_client_key_tag = Some(MtlsKeyFormat::Pkcs8);
        self.mtls_client_key_der = Some(Zeroizing::new(pkcs8_key_der));
        self
    }

    pub fn with_mtls_client_pem(
        mut self,
        cert_pem: &[u8],
        key_pem: &[u8],
    ) -> anyhow::Result<Self> {
        let certs = parse_pem_blocks(cert_pem, "CERTIFICATE")?;
        if certs.is_empty() {
            anyhow::bail!("no CERTIFICATE PEM blocks found in DBMS mTLS client certificate");
        }
        let (tag, key_bytes) = parse_private_key_pem(key_pem)?;
        self.mtls_client_cert_chain_ders = certs;
        self.mtls_client_key_tag = Some(tag);
        self.mtls_client_key_der = Some(Zeroizing::new(key_bytes));
        Ok(self)
    }

    pub fn build_tls13_connector(&self) -> anyhow::Result<TlsConnector> {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for der in &self.extra_root_ca_ders {
            roots
                .add(CertificateDer::from(der.clone()))
                .context("failed adding custom DBMS Root CA DER certificate")?;
        }

        let provider = ring_crypto_provider();
        let builder = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .context("failed pinning TLS 1.3 protocol version for DBMS wire")?
            .with_root_certificates(roots);

        let cfg = if let (Some(tag), Some(key_z)) =
            (self.mtls_client_key_tag, &self.mtls_client_key_der)
        {
            if self.mtls_client_cert_chain_ders.is_empty() {
                anyhow::bail!("DBMS mTLS private key configured without client certificate chain");
            }
            let chain: Vec<CertificateDer<'static>> = self
                .mtls_client_cert_chain_ders
                .iter()
                .cloned()
                .map(CertificateDer::from)
                .collect();
            let key_der = match tag {
                MtlsKeyFormat::Pkcs8 => {
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_z.as_slice().to_vec()))
                }
                MtlsKeyFormat::Pkcs1 => {
                    PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(key_z.as_slice().to_vec()))
                }
                MtlsKeyFormat::Sec1 => {
                    PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(key_z.as_slice().to_vec()))
                }
            };
            builder
                .with_client_auth_cert(chain, key_der)
                .context("invalid DBMS mTLS client certificate or private key")?
        } else {
            builder.with_no_client_auth()
        };

        Ok(TlsConnector::from(Arc::new(cfg)))
    }

    pub async fn upgrade_tcp(
        &self,
        tcp: TcpStream,
    ) -> anyhow::Result<tokio_rustls::client::TlsStream<TcpStream>> {
        let connector = self.build_tls13_connector()?;
        let sni = ServerName::try_from(self.server_name.clone())
            .map_err(|_| anyhow::anyhow!("invalid DBMS TLS server name '{}'", self.server_name))?;
        connector
            .connect(sni, tcp)
            .await
            .context("DBMS TLS 1.3 / mTLS handshake failed")
    }
}

/// Unified stream wrapper supporting both loopback/airgap cleartext and TLS 1.3 + mTLS DBMS streams.
pub enum MaybeTlsDbStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for MaybeTlsDbStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for MaybeTlsDbStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

#[allow(deprecated)]
fn ring_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn parse_pem_blocks(pem_bytes: &[u8], expected_label: &str) -> anyhow::Result<Vec<Vec<u8>>> {
    let text = std::str::from_utf8(pem_bytes).context("PEM file is not valid UTF-8")?;
    let begin_marker = format!("-----BEGIN {expected_label}-----");
    let end_marker = format!("-----END {expected_label}-----");
    let mut blocks = Vec::new();
    let mut rest = text;
    while let Some(start_idx) = rest.find(&begin_marker) {
        let after_begin = &rest[start_idx + begin_marker.len()..];
        let Some(end_idx) = after_begin.find(&end_marker) else {
            anyhow::bail!("unterminated PEM block for {expected_label}");
        };
        let b64_clean: String = after_begin[..end_idx]
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let der = B64
            .decode(b64_clean)
            .with_context(|| format!("invalid Base64 in {expected_label} PEM block"))?;
        blocks.push(der);
        rest = &after_begin[end_idx + end_marker.len()..];
    }
    Ok(blocks)
}

fn parse_private_key_pem(pem_bytes: &[u8]) -> anyhow::Result<(MtlsKeyFormat, Vec<u8>)> {
    for (label, fmt) in [
        ("PRIVATE KEY", MtlsKeyFormat::Pkcs8),
        ("RSA PRIVATE KEY", MtlsKeyFormat::Pkcs1),
        ("EC PRIVATE KEY", MtlsKeyFormat::Sec1),
    ] {
        let mut blocks = parse_pem_blocks(pem_bytes, label)?;
        if let Some(first) = blocks.drain(..).next() {
            return Ok((fmt, first));
        }
    }
    anyhow::bail!("no PRIVATE KEY, RSA PRIVATE KEY, or EC PRIVATE KEY PEM block found")
}
