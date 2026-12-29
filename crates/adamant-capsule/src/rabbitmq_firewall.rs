use adamant_protocol::RabbitMqPolicy;
use anyhow::Context;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::{CertificateDer, ServerName};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener};
use tokio_rustls::TlsConnector;

pub const AMQP_0_9_1_HEADER: [u8; 8] = *b"AMQP\x00\x00\x09\x01";
const AMQP_FRAME_METHOD: u8 = 1;
const AMQP_FRAME_HEADER: u8 = 2;
const AMQP_FRAME_BODY: u8 = 3;
const AMQP_FRAME_END: u8 = 0xCE;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AmqpFirewallTelemetry {
    pub allowed_frames: usize,
    pub blocked_protocol_or_vhost: usize,
    pub blocked_exchange_or_queue: usize,
    pub blocked_wildcard_or_admin: usize,
    pub canary_or_budget_blocks: usize,
}

#[derive(Clone)]
pub struct AmqpFirewallConfig {
    pub policy: RabbitMqPolicy,
    pub sasl_username: Option<String>,
    pub sasl_password: Option<String>,
    pub canary_tokens: Vec<String>,
    pub use_upstream_tls: bool,
    pub upstream_tls_server_name: Option<String>,
    pub extra_upstream_roots: Vec<CertificateDer<'static>>,
}

#[derive(Clone)]
pub struct AmqpWireFirewall {
    cfg: Arc<AmqpFirewallConfig>,
    upstream_addr: String,
    pub telemetry: Arc<Mutex<AmqpFirewallTelemetry>>,
}

impl AmqpWireFirewall {
    pub fn new(cfg: AmqpFirewallConfig, upstream_addr: impl Into<String>) -> Self {
        Self {
            cfg: Arc::new(cfg),
            upstream_addr: upstream_addr.into(),
            telemetry: Arc::new(Mutex::new(AmqpFirewallTelemetry::default())),
        }
    }

    pub async fn spawn(self, bind_addr: &str) -> anyhow::Result<SocketAddr> {
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        tokio::spawn(async move {
            loop {
                let Ok((client, _)) = listener.accept().await else {
                    break;
                };
                let fw = self.clone();
                tokio::spawn(async move {
                    let _ = fw.proxy_session(client).await;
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
                let Ok((client, _)) = listener.accept().await else {
                    break;
                };
                let fw = self.clone();
                tokio::spawn(async move {
                    let _ = fw.proxy_session(client).await;
                });
            }
        });
        Ok(())
    }

    async fn connect_upstream(&self) -> anyhow::Result<Box<dyn AsyncReadWriteUnpin>> {
        let tcp = TcpStream::connect(&self.upstream_addr).await?;
        if self.cfg.use_upstream_tls {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            for extra in &self.cfg.extra_upstream_roots {
                roots.add(extra.clone()).context("add RabbitMQ root CA")?;
            }
            let provider = crate::l7_egress_dpi::ring_provider();
            let client_cfg = ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .context("AMQP TLS versions")?
                .with_root_certificates(roots)
                .with_no_client_auth();
            let connector = TlsConnector::from(Arc::new(client_cfg));
            let host = self
                .cfg
                .upstream_tls_server_name
                .clone()
                .unwrap_or_else(|| {
                    self.upstream_addr
                        .split(':')
                        .next()
                        .unwrap_or("localhost")
                        .to_string()
                });
            let sni = ServerName::try_from(host)
                .map_err(|_| anyhow::anyhow!("invalid RabbitMQ TLS server name"))?;
            Ok(Box::new(connector.connect(sni, tcp).await?))
        } else {
            Ok(Box::new(tcp))
        }
    }

    async fn proxy_session<C>(&self, mut client: C) -> anyhow::Result<()>
    where
        C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        // 1. Verify AMQP 0-9-1 8-byte magic header before dialing upstream
        let mut magic = [0u8; 8];
        if client.read_exact(&mut magic).await.is_err() || magic != AMQP_0_9_1_HEADER {
            if let Ok(mut t) = self.telemetry.lock() {
                t.blocked_protocol_or_vhost += 1;
            }
            let _ = client.write_all(&AMQP_0_9_1_HEADER).await;
            let _ = client.shutdown().await;
            return Ok(());
        }

        let upstream = self.connect_upstream().await?;
        let (mut u_rd, mut u_wr) = tokio::io::split(upstream);
        u_wr.write_all(&AMQP_0_9_1_HEADER).await?;
        u_wr.flush().await?;

        let (mut c_rd, mut c_wr) = tokio::io::split(client);
        let cfg_c2u = Arc::clone(&self.cfg);
        let tel_c2u = Arc::clone(&self.telemetry);
        let cfg_u2c = Arc::clone(&self.cfg);
        let tel_u2c = Arc::clone(&self.telemetry);

        let c2u = async move {
            let max_frame = cfg_c2u.policy.max_message_bytes.max(65_536);
            loop {
                let Some((ftype, channel, mut payload)) =
                    read_amqp_frame(&mut c_rd, max_frame).await?
                else {
                    break;
                };

                match inspect_and_rewrite_client_amqp_frame(ftype, &mut payload, &cfg_c2u) {
                    Ok(()) => {
                        if let Ok(mut t) = tel_c2u.lock() {
                            t.allowed_frames += 1;
                        }
                        write_amqp_frame(&mut u_wr, ftype, channel, &payload).await?;
                        u_wr.flush().await?;
                    }
                    Err(block) => {
                        if let Ok(mut t) = tel_c2u.lock() {
                            match block.category {
                                AmqpBlockCategory::VhostOrProtocol => {
                                    t.blocked_protocol_or_vhost += 1;
                                }
                                AmqpBlockCategory::ExchangeOrQueue => {
                                    t.blocked_exchange_or_queue += 1;
                                }
                                AmqpBlockCategory::WildcardOrAdmin => {
                                    t.blocked_wildcard_or_admin += 1;
                                }
                                AmqpBlockCategory::CanaryOrBudget => {
                                    t.canary_or_budget_blocks += 1;
                                }
                            }
                        }
                        return Err(block);
                    }
                }
            }
            Ok::<(), AmqpBlock>(())
        };

        let u2c = async move {
            let max_frame = cfg_u2c.policy.max_message_bytes.max(65_536);
            loop {
                let Some((ftype, channel, payload)) =
                    read_amqp_frame(&mut u_rd, max_frame).await?
                else {
                    break;
                };

                if ftype == AMQP_FRAME_BODY {
                    let text = String::from_utf8_lossy(&payload);
                    if cfg_u2c
                        .canary_tokens
                        .iter()
                        .any(|tok| !tok.is_empty() && text.contains(tok))
                    {
                        if let Ok(mut t) = tel_u2c.lock() {
                            t.canary_or_budget_blocks += 1;
                        }
                        let close_frame =
                            build_amqp_connection_close(541, "ADAMANT AMQP canary DLP block", 60, 60);
                        let _ = write_amqp_frame(&mut c_wr, AMQP_FRAME_METHOD, 0, &close_frame).await;
                        let _ = c_wr.flush().await;
                        break;
                    }
                }

                write_amqp_frame(&mut c_wr, ftype, channel, &payload).await?;
                c_wr.flush().await?;
            }
            Ok::<(), AmqpBlock>(())
        };

        tokio::select! {
            res = c2u => {
                if let Err(_blk) = res {
                    // Notice: c_wr is owned by u2c inside select, so dropping closes the socket fail-closed.
                }
            }
            _ = u2c => {}
        }

        Ok(())
    }
}

trait AsyncReadWriteUnpin: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncReadWriteUnpin for T {}

enum AmqpBlockCategory {
    VhostOrProtocol,
    ExchangeOrQueue,
    WildcardOrAdmin,
    CanaryOrBudget,
}

struct AmqpBlock {
    category: AmqpBlockCategory,
}

impl From<std::io::Error> for AmqpBlock {
    fn from(_: std::io::Error) -> Self {
        Self {
            category: AmqpBlockCategory::VhostOrProtocol,
        }
    }
}

fn inspect_and_rewrite_client_amqp_frame(
    ftype: u8,
    payload: &mut Vec<u8>,
    cfg: &AmqpFirewallConfig,
) -> Result<(), AmqpBlock> {
    match ftype {
        AMQP_FRAME_METHOD => {
            if payload.len() < 4 {
                return Err(AmqpBlock {
                    category: AmqpBlockCategory::VhostOrProtocol,
                });
            }
            let class_id = u16::from_be_bytes([payload[0], payload[1]]);
            let method_id = u16::from_be_bytes([payload[2], payload[3]]);
            let args = &payload[4..];

            match (class_id, method_id) {
                // Connection.StartOk (10, 11): optionally rewrite SASL PLAIN credentials from supervisor secrets
                (10, 11) => {
                    if let (Some(user), Some(pass)) = (&cfg.sasl_username, &cfg.sasl_password) {
                        let rewritten = rewrite_connection_start_ok_plain(args, user, pass)?;
                        let mut new_payload = Vec::with_capacity(4 + rewritten.len());
                        new_payload.extend_from_slice(&10u16.to_be_bytes());
                        new_payload.extend_from_slice(&11u16.to_be_bytes());
                        new_payload.extend_from_slice(&rewritten);
                        *payload = new_payload;
                    }
                    Ok(())
                }
                // Connection.Open (10, 40): verify virtual-host == allowed_vhost
                (10, 40) => {
                    let (vhost, _) = read_shortstr(args, 0).ok_or(AmqpBlock {
                        category: AmqpBlockCategory::VhostOrProtocol,
                    })?;
                    if vhost != cfg.policy.allowed_vhost {
                        return Err(AmqpBlock {
                            category: AmqpBlockCategory::VhostOrProtocol,
                        });
                    }
                    Ok(())
                }
                // Exchange.Declare (40, 10)
                (40, 10) => {
                    let (exch, _) = read_shortstr(args, 2).ok_or(AmqpBlock {
                        category: AmqpBlockCategory::ExchangeOrQueue,
                    })?;
                    if !cfg.policy.allowed_publish_exchanges.iter().any(|e| e == &exch) {
                        return Err(AmqpBlock {
                            category: AmqpBlockCategory::ExchangeOrQueue,
                        });
                    }
                    Ok(())
                }
                // Exchange.Delete (40, 20), Bind (40, 30), Unbind (40, 40) -> prohibited
                (40, 20) | (40, 30) | (40, 40) => Err(AmqpBlock {
                    category: AmqpBlockCategory::WildcardOrAdmin,
                }),
                // Queue.Declare (50, 10)
                (50, 10) => {
                    let (queue, _) = read_shortstr(args, 2).ok_or(AmqpBlock {
                        category: AmqpBlockCategory::ExchangeOrQueue,
                    })?;
                    if queue.is_empty()
                        || !cfg.policy.allowed_consume_queues.iter().any(|q| q == &queue)
                    {
                        return Err(AmqpBlock {
                            category: AmqpBlockCategory::ExchangeOrQueue,
                        });
                    }
                    Ok(())
                }
                // Queue.Bind (50, 20) & Queue.Unbind (50, 50)
                (50, 20) | (50, 50) => {
                    let (queue, off1) = read_shortstr(args, 2).ok_or(AmqpBlock {
                        category: AmqpBlockCategory::ExchangeOrQueue,
                    })?;
                    let (exch, off2) = read_shortstr(args, off1).ok_or(AmqpBlock {
                        category: AmqpBlockCategory::ExchangeOrQueue,
                    })?;
                    let (rk, _) = read_shortstr(args, off2).ok_or(AmqpBlock {
                        category: AmqpBlockCategory::WildcardOrAdmin,
                    })?;
                    if !cfg.policy.allowed_consume_queues.iter().any(|q| q == &queue)
                        || !cfg.policy.allowed_publish_exchanges.iter().any(|e| e == &exch)
                    {
                        return Err(AmqpBlock {
                            category: AmqpBlockCategory::ExchangeOrQueue,
                        });
                    }
                    if !cfg.policy.allow_wildcard_bindings && (rk.contains('#') || rk.contains('*'))
                    {
                        return Err(AmqpBlock {
                            category: AmqpBlockCategory::WildcardOrAdmin,
                        });
                    }
                    Ok(())
                }
                // Queue.Purge (50, 30) & Queue.Delete (50, 40) -> prohibited
                (50, 30) | (50, 40) => Err(AmqpBlock {
                    category: AmqpBlockCategory::WildcardOrAdmin,
                }),
                // Basic.Consume (60, 20) & Basic.Get (60, 70)
                (60, 20) | (60, 70) => {
                    let (queue, _) = read_shortstr(args, 2).ok_or(AmqpBlock {
                        category: AmqpBlockCategory::ExchangeOrQueue,
                    })?;
                    if !cfg.policy.allowed_consume_queues.iter().any(|q| q == &queue) {
                        return Err(AmqpBlock {
                            category: AmqpBlockCategory::ExchangeOrQueue,
                        });
                    }
                    Ok(())
                }
                // Basic.Publish (60, 40)
                (60, 40) => {
                    let (exch, _) = read_shortstr(args, 2).ok_or(AmqpBlock {
                        category: AmqpBlockCategory::ExchangeOrQueue,
                    })?;
                    if exch.is_empty()
                        || !cfg.policy.allowed_publish_exchanges.iter().any(|e| e == &exch)
                    {
                        return Err(AmqpBlock {
                            category: AmqpBlockCategory::ExchangeOrQueue,
                        });
                    }
                    Ok(())
                }
                _ => Ok(()),
            }
        }
        AMQP_FRAME_HEADER => {
            if payload.len() < 12 {
                return Err(AmqpBlock {
                    category: AmqpBlockCategory::VhostOrProtocol,
                });
            }
            let mut sz_bytes = [0u8; 8];
            sz_bytes.copy_from_slice(&payload[4..12]);
            let body_size = u64::from_be_bytes(sz_bytes);
            if body_size > cfg.policy.max_message_bytes as u64 {
                return Err(AmqpBlock {
                    category: AmqpBlockCategory::CanaryOrBudget,
                });
            }
            Ok(())
        }
        AMQP_FRAME_BODY => {
            if payload.len() > cfg.policy.max_message_bytes {
                return Err(AmqpBlock {
                    category: AmqpBlockCategory::CanaryOrBudget,
                });
            }
            let text = String::from_utf8_lossy(payload);
            if cfg
                .canary_tokens
                .iter()
                .any(|tok| !tok.is_empty() && text.contains(tok))
            {
                return Err(AmqpBlock {
                    category: AmqpBlockCategory::CanaryOrBudget,
                });
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn read_shortstr(buf: &[u8], offset: usize) -> Option<(String, usize)> {
    if offset >= buf.len() {
        return None;
    }
    let len = buf[offset] as usize;
    let end = offset + 1 + len;
    if end > buf.len() {
        return None;
    }
    let s = String::from_utf8_lossy(&buf[offset + 1..end]).into_owned();
    Some((s, end))
}

fn rewrite_connection_start_ok_plain(
    args: &[u8],
    user: &str,
    pass: &str,
) -> Result<Vec<u8>, AmqpBlock> {
    if args.len() < 4 {
        return Err(AmqpBlock {
            category: AmqpBlockCategory::VhostOrProtocol,
        });
    }
    let table_len = u32::from_be_bytes([args[0], args[1], args[2], args[3]]) as usize;
    let after_table = 4usize.saturating_add(table_len);
    if after_table >= args.len() {
        return Err(AmqpBlock {
            category: AmqpBlockCategory::VhostOrProtocol,
        });
    }
    let (_mech, after_mech) = read_shortstr(args, after_table).ok_or(AmqpBlock {
        category: AmqpBlockCategory::VhostOrProtocol,
    })?;
    if after_mech + 4 > args.len() {
        return Err(AmqpBlock {
            category: AmqpBlockCategory::VhostOrProtocol,
        });
    }
    let resp_len = u32::from_be_bytes([
        args[after_mech],
        args[after_mech + 1],
        args[after_mech + 2],
        args[after_mech + 3],
    ]) as usize;
    let after_resp = after_mech + 4 + resp_len;
    let (locale, _) = read_shortstr(args, after_resp).unwrap_or_else(|| ("en_US".into(), after_resp));

    let mut out = Vec::with_capacity(args.len() + user.len() + pass.len() + 16);
    out.extend_from_slice(&args[..after_table]); // preserve client-properties field-table
    out.push(5);
    out.extend_from_slice(b"PLAIN");
    let mut sasl = Vec::with_capacity(2 + user.len() + pass.len());
    sasl.push(0);
    sasl.extend_from_slice(user.as_bytes());
    sasl.push(0);
    sasl.extend_from_slice(pass.as_bytes());
    out.extend_from_slice(&(sasl.len() as u32).to_be_bytes());
    out.extend_from_slice(&sasl);
    let loc_bytes = locale.as_bytes();
    out.push(loc_bytes.len().min(255) as u8);
    out.extend_from_slice(&loc_bytes[..loc_bytes.len().min(255)]);
    Ok(out)
}

pub fn build_amqp_connection_close(
    reply_code: u16,
    reply_text: &str,
    class_id: u16,
    method_id: u16,
) -> Vec<u8> {
    let mut p = Vec::with_capacity(16 + reply_text.len());
    p.extend_from_slice(&10u16.to_be_bytes());
    p.extend_from_slice(&50u16.to_be_bytes());
    p.extend_from_slice(&reply_code.to_be_bytes());
    let tb = reply_text.as_bytes();
    let tlen = tb.len().min(255);
    p.push(tlen as u8);
    p.extend_from_slice(&tb[..tlen]);
    p.extend_from_slice(&class_id.to_be_bytes());
    p.extend_from_slice(&method_id.to_be_bytes());
    p
}

async fn read_amqp_frame<R: AsyncRead + Unpin>(
    rd: &mut R,
    max_payload: usize,
) -> Result<Option<(u8, u16, Vec<u8>)>, AmqpBlock> {
    let mut hdr = [0u8; 7];
    match rd.read_exact(&mut hdr).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let ftype = hdr[0];
    let channel = u16::from_be_bytes([hdr[1], hdr[2]]);
    let size = u32::from_be_bytes([hdr[3], hdr[4], hdr[5], hdr[6]]) as usize;
    if size > max_payload {
        return Err(AmqpBlock {
            category: AmqpBlockCategory::CanaryOrBudget,
        });
    }
    let mut payload = vec![0u8; size];
    rd.read_exact(&mut payload).await?;
    let mut end = [0u8; 1];
    rd.read_exact(&mut end).await?;
    if end[0] != AMQP_FRAME_END {
        return Err(AmqpBlock {
            category: AmqpBlockCategory::VhostOrProtocol,
        });
    }
    Ok(Some((ftype, channel, payload)))
}

async fn write_amqp_frame<W: AsyncWrite + Unpin>(
    wr: &mut W,
    ftype: u8,
    channel: u16,
    payload: &[u8],
) -> std::io::Result<()> {
    let mut hdr = [0u8; 7];
    hdr[0] = ftype;
    hdr[1..3].copy_from_slice(&channel.to_be_bytes());
    hdr[3..7].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    wr.write_all(&hdr).await?;
    wr.write_all(payload).await?;
    wr.write_all(&[AMQP_FRAME_END]).await
}
