use adamant_protocol::RedisPolicy;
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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RedisFirewallTelemetry {
    pub allowed_commands: usize,
    pub blocked_commands: usize,
    pub blocked_key_prefix_violations: usize,
    pub blocked_inline_or_protocol: usize,
    pub canary_tripwire_blocks: usize,
}

#[derive(Clone)]
pub struct RedisFirewallConfig {
    pub policy: RedisPolicy,
    pub auth_username: Option<String>,
    pub auth_password: Option<String>,
    pub canary_tokens: Vec<String>,
    pub use_upstream_tls: bool,
    pub upstream_tls_server_name: Option<String>,
    pub extra_upstream_roots: Vec<CertificateDer<'static>>,
}

#[derive(Clone)]
pub struct RedisWireFirewall {
    cfg: Arc<RedisFirewallConfig>,
    upstream_addr: String,
    pub telemetry: Arc<Mutex<RedisFirewallTelemetry>>,
}

impl RedisWireFirewall {
    pub fn new(cfg: RedisFirewallConfig, upstream_addr: impl Into<String>) -> Self {
        Self {
            cfg: Arc::new(cfg),
            upstream_addr: upstream_addr.into(),
            telemetry: Arc::new(Mutex::new(RedisFirewallTelemetry::default())),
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

    async fn connect_authenticated_upstream(
        &self,
    ) -> anyhow::Result<Box<dyn AsyncReadWriteUnpin>> {
        let tcp = TcpStream::connect(&self.upstream_addr).await?;
        let mut stream: Box<dyn AsyncReadWriteUnpin> = if self.cfg.use_upstream_tls {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            for extra in &self.cfg.extra_upstream_roots {
                roots.add(extra.clone()).context("add Redis root CA")?;
            }
            let provider = crate::l7_egress_dpi::ring_provider();
            let client_cfg = ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .context("Redis TLS versions")?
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
                .map_err(|_| anyhow::anyhow!("invalid Redis TLS server name"))?;
            Box::new(connector.connect(sni, tcp).await?)
        } else {
            Box::new(tcp)
        };

        if let Some(pw) = &self.cfg.auth_password {
            let auth_frame = if let Some(user) = &self.cfg.auth_username {
                encode_resp_command(&[b"AUTH", user.as_bytes(), pw.as_bytes()])
            } else {
                encode_resp_command(&[b"AUTH", pw.as_bytes()])
            };
            stream.write_all(&auth_frame).await?;
            stream.flush().await?;
            let reply = read_resp_server_frame(&mut stream, 4096)
                .await
                .map_err(|e| anyhow::anyhow!("Redis supervisor AUTH failed: {e}"))?;
            if reply.starts_with(b"-") {
                anyhow::bail!(
                    "Redis upstream rejected supervisor AUTH: {}",
                    String::from_utf8_lossy(&reply).trim()
                );
            }
        }
        Ok(stream)
    }

    async fn proxy_session<C>(&self, client: C) -> anyhow::Result<()>
    where
        C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut c_rd, mut c_wr) = tokio::io::split(client);
        let mut upstream: Option<Box<dyn AsyncReadWriteUnpin>> = None;
        let max_bytes = self.cfg.policy.max_frame_bytes;

        loop {
            let parsed = match read_resp_client_command(&mut c_rd, max_bytes).await {
                Ok(Some(args)) => args,
                Ok(None) => break,
                Err(proto_err) => {
                    if let Ok(mut t) = self.telemetry.lock() {
                        t.blocked_inline_or_protocol += 1;
                    }
                    let msg = format!("-ERR ADAMANT Redis protocol block: {proto_err}\r\n");
                    c_wr.write_all(msg.as_bytes()).await?;
                    break;
                }
            };

            if let Err(verdict) = validate_redis_command(&parsed, &self.cfg.policy) {
                match verdict {
                    RedisDenyReason::ForbiddenCommand(reason) => {
                        if let Ok(mut t) = self.telemetry.lock() {
                            t.blocked_commands += 1;
                        }
                        let msg = format!("-ERR ADAMANT Redis policy denied command: {reason}\r\n");
                        c_wr.write_all(msg.as_bytes()).await?;
                        continue;
                    }
                    RedisDenyReason::KeyPrefixViolation(reason) => {
                        if let Ok(mut t) = self.telemetry.lock() {
                            t.blocked_key_prefix_violations += 1;
                        }
                        let msg = format!("-ERR ADAMANT Redis key namespace violation: {reason}\r\n");
                        c_wr.write_all(msg.as_bytes()).await?;
                        continue;
                    }
                }
            }

            // Outbound canary tripwire scan across all arguments
            if contains_canary(&parsed, &self.cfg.canary_tokens) {
                if let Ok(mut t) = self.telemetry.lock() {
                    t.canary_tripwire_blocks += 1;
                }
                c_wr.write_all(b"-ERR ADAMANT Redis DLP blocked canary exfiltration\r\n")
                    .await?;
                break;
            }

            if upstream.is_none() {
                upstream = Some(self.connect_authenticated_upstream().await?);
            }
            let up = upstream.as_mut().context("Redis upstream socket")?;

            let arg_refs: Vec<&[u8]> = parsed.iter().map(Vec::as_slice).collect();
            let raw_cmd = encode_resp_command(&arg_refs);
            up.write_all(&raw_cmd).await?;
            up.flush().await?;

            if let Ok(mut t) = self.telemetry.lock() {
                t.allowed_commands += 1;
            }

            let reply = match read_resp_server_frame(up, max_bytes).await {
                Ok(r) => r,
                Err(_) => {
                    c_wr.write_all(b"-ERR ADAMANT Redis response exceeded byte budget or malformed\r\n")
                        .await?;
                    break;
                }
            };

            let reply_text = String::from_utf8_lossy(&reply);
            if self
                .cfg
                .canary_tokens
                .iter()
                .any(|tok| !tok.is_empty() && reply_text.contains(tok))
            {
                if let Ok(mut t) = self.telemetry.lock() {
                    t.canary_tripwire_blocks += 1;
                }
                c_wr.write_all(b"-ERR ADAMANT Redis canary tripwire severed response\r\n")
                    .await?;
                break;
            }

            c_wr.write_all(&reply).await?;
            c_wr.flush().await?;
        }

        Ok(())
    }

    /// Trusted supervisor-internal helper used by multi-replica `RedisClusterState` (`SET key val NX EX ttl`).
    pub async fn cluster_set_nx_ex(&self, full_key: &str, val: &str, ttl_secs: u64) -> anyhow::Result<bool> {
        let mut up = self.connect_authenticated_upstream().await?;
        let ttl_s = ttl_secs.to_string();
        let cmd = encode_resp_command(&[
            b"SET",
            full_key.as_bytes(),
            val.as_bytes(),
            b"NX",
            b"EX",
            ttl_s.as_bytes(),
        ]);
        up.write_all(&cmd).await?;
        up.flush().await?;
        let reply = read_resp_server_frame(&mut up, 4096)
            .await
            .map_err(|e| anyhow::anyhow!(e))?;
        Ok(reply.starts_with(b"+OK"))
    }

    pub async fn cluster_set_ex(&self, full_key: &str, val: &str, ttl_secs: u64) -> anyhow::Result<()> {
        let mut up = self.connect_authenticated_upstream().await?;
        let ttl_s = ttl_secs.to_string();
        let cmd = encode_resp_command(&[
            b"SET",
            full_key.as_bytes(),
            val.as_bytes(),
            b"EX",
            ttl_s.as_bytes(),
        ]);
        up.write_all(&cmd).await?;
        up.flush().await?;
        let _ = read_resp_server_frame(&mut up, 4096)
            .await
            .map_err(|e| anyhow::anyhow!(e))?;
        Ok(())
    }

    pub async fn cluster_get(&self, full_key: &str) -> anyhow::Result<Option<String>> {
        let mut up = self.connect_authenticated_upstream().await?;
        let cmd = encode_resp_command(&[b"GET", full_key.as_bytes()]);
        up.write_all(&cmd).await?;
        up.flush().await?;
        let reply = read_resp_server_frame(&mut up, 65_536)
            .await
            .map_err(|e| anyhow::anyhow!(e))?;
        if reply.starts_with(b"$-1\r\n") || reply.starts_with(b"_\r\n") {
            return Ok(None);
        }
        if reply.starts_with(b"$")
            && let Some(crlf) = reply.windows(2).position(|w| w == b"\r\n")
        {
            let len_str = std::str::from_utf8(&reply[1..crlf]).unwrap_or("0");
            if let Ok(len) = len_str.parse::<usize>()
                && reply.len() >= crlf + 2 + len
            {
                return Ok(Some(
                    String::from_utf8_lossy(&reply[crlf + 2..crlf + 2 + len]).into_owned(),
                ));
            }
        }
        Ok(None)
    }
}

trait AsyncReadWriteUnpin: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncReadWriteUnpin for T {}

pub enum RedisDenyReason {
    ForbiddenCommand(String),
    KeyPrefixViolation(String),
}

pub fn validate_redis_command(
    args: &[Vec<u8>],
    policy: &RedisPolicy,
) -> Result<(), RedisDenyReason> {
    if args.is_empty() {
        return Err(RedisDenyReason::ForbiddenCommand("empty command".into()));
    }
    let cmd = String::from_utf8_lossy(&args[0]).to_ascii_uppercase();
    let prefix = policy.required_key_prefix.as_bytes();

    let check_key = |k: &[u8]| -> Result<(), RedisDenyReason> {
        if !prefix.is_empty() && !k.starts_with(prefix) {
            Err(RedisDenyReason::KeyPrefixViolation(format!(
                "key '{}' must start with required_key_prefix '{}'",
                String::from_utf8_lossy(k),
                policy.required_key_prefix
            )))
        } else {
            Ok(())
        }
    };

    match cmd.as_str() {
        "PING" | "ECHO" => Ok(()),
        // Single-key commands at args[1]
        "GET" | "SET" | "SETEX" | "PSETEX" | "SETNX" | "GETDEL" | "GETEX" | "APPEND"
        | "STRLEN" | "INCR" | "INCRBY" | "DECR" | "DECRBY" | "TTL" | "PTTL" | "EXPIRE"
        | "PEXPIRE" | "PERSIST" | "TYPE" | "HGET" | "HSET" | "HSETNX" | "HMGET" | "HMSET"
        | "HDEL" | "HEXISTS" | "HGETALL" | "HLEN" | "HINCRBY" | "LPUSH" | "RPUSH" | "LPOP"
        | "RPOP" | "LLEN" | "LRANGE" | "LINDEX" | "LSET" | "LREM" | "SADD" | "SREM"
        | "SMEMBERS" | "SISMEMBER" | "SCARD" | "ZADD" | "ZREM" | "ZRANGE" | "ZSCORE"
        | "ZCARD" | "ZINCRBY" => {
            if args.len() < 2 {
                return Err(RedisDenyReason::ForbiddenCommand(format!(
                    "{cmd} missing key argument"
                )));
            }
            check_key(&args[1])
        }
        // Multi-key commands at args[1..]
        "DEL" | "UNLINK" | "EXISTS" | "MGET" => {
            if args.len() < 2 {
                return Err(RedisDenyReason::ForbiddenCommand(format!(
                    "{cmd} missing key arguments"
                )));
            }
            for k in &args[1..] {
                check_key(k)?;
            }
            Ok(())
        }
        // Key-value pair commands at odd indices
        "MSET" | "MSETNX" => {
            if args.len() < 3 || (args.len() - 1) % 2 != 0 {
                return Err(RedisDenyReason::ForbiddenCommand(format!(
                    "{cmd} requires key/value pairs"
                )));
            }
            for pair in args[1..].as_chunks::<2>().0 {
                check_key(&pair[0])?;
            }
            Ok(())
        }
        // Redis Streams
        "XADD" | "XLEN" | "XRANGE" | "XREVRANGE" | "XACK" | "XTRIM" => {
            if !policy.allow_streams {
                return Err(RedisDenyReason::ForbiddenCommand(
                    "Redis Streams disabled in [redis_policy]".into(),
                ));
            }
            if args.len() < 2 {
                return Err(RedisDenyReason::ForbiddenCommand(format!(
                    "{cmd} missing stream key"
                )));
            }
            check_key(&args[1])
        }
        "XREAD" | "XREADGROUP" => {
            if !policy.allow_streams {
                return Err(RedisDenyReason::ForbiddenCommand(
                    "Redis Streams disabled in [redis_policy]".into(),
                ));
            }
            let Some(streams_idx) = args
                .iter()
                .position(|a| a.eq_ignore_ascii_case(b"STREAMS"))
            else {
                return Err(RedisDenyReason::ForbiddenCommand(format!(
                    "{cmd} missing STREAMS clause"
                )));
            };
            let tail = &args[streams_idx + 1..];
            if tail.is_empty() || tail.len() % 2 != 0 {
                return Err(RedisDenyReason::ForbiddenCommand(format!(
                    "{cmd} unbalanced STREAMS keys/IDs"
                )));
            }
            let key_count = tail.len() / 2;
            for k in &tail[..key_count] {
                check_key(k)?;
            }
            Ok(())
        }
        // Redis Pub/Sub (exact channel prefix required; wildcard PSUBSCRIBE always blocked)
        "PUBLISH" => {
            if !policy.allow_pubsub {
                return Err(RedisDenyReason::ForbiddenCommand(
                    "Redis Pub/Sub disabled in [redis_policy]".into(),
                ));
            }
            if args.len() != 3 {
                return Err(RedisDenyReason::ForbiddenCommand(
                    "PUBLISH requires channel and message".into(),
                ));
            }
            check_key(&args[1])
        }
        "SUBSCRIBE" | "UNSUBSCRIBE" => {
            if !policy.allow_pubsub {
                return Err(RedisDenyReason::ForbiddenCommand(
                    "Redis Pub/Sub disabled in [redis_policy]".into(),
                ));
            }
            if args.len() < 2 {
                return Err(RedisDenyReason::ForbiddenCommand(format!(
                    "{cmd} requires channel"
                )));
            }
            for ch in &args[1..] {
                check_key(ch)?;
            }
            Ok(())
        }
        _ => Err(RedisDenyReason::ForbiddenCommand(format!(
            "command '{cmd}' is prohibited (EVAL/CONFIG/REPLICAOF/KEYS/admin commands banned)"
        ))),
    }
}

fn contains_canary(args: &[Vec<u8>], canaries: &[String]) -> bool {
    for arg in args {
        let s = String::from_utf8_lossy(arg);
        if canaries.iter().any(|tok| !tok.is_empty() && s.contains(tok)) {
            return true;
        }
    }
    false
}

pub fn encode_resp_command(args: &[&[u8]]) -> Vec<u8> {
    let mut out = format!("*{}\r\n", args.len()).into_bytes();
    for a in args {
        out.extend_from_slice(format!("${}\r\n", a.len()).as_bytes());
        out.extend_from_slice(a);
        out.extend_from_slice(b"\r\n");
    }
    out
}

async fn read_crlf_line<R: AsyncRead + Unpin>(
    rd: &mut R,
    max_len: usize,
) -> Result<Option<Vec<u8>>, String> {
    let mut line = Vec::with_capacity(64);
    let mut b = [0u8; 1];
    loop {
        let n = rd.read(&mut b).await.map_err(|e| format!("io: {e}"))?;
        if n == 0 {
            if line.is_empty() {
                return Ok(None);
            }
            return Err("unexpected EOF in RESP line".into());
        }
        line.push(b[0]);
        if line.len() >= 2 && line[line.len() - 2..] == *b"\r\n" {
            return Ok(Some(line));
        }
        if line.len() > max_len {
            return Err("RESP line exceeded length cap".into());
        }
    }
}

async fn read_resp_client_command<R: AsyncRead + Unpin>(
    rd: &mut R,
    max_frame_bytes: usize,
) -> Result<Option<Vec<Vec<u8>>>, String> {
    let Some(first_line) = read_crlf_line(rd, 1024).await? else {
        return Ok(None);
    };
    if first_line.first() != Some(&b'*') {
        return Err("inline non-RESP-array Redis commands are prohibited".into());
    }
    let argc_str = std::str::from_utf8(&first_line[1..first_line.len() - 2])
        .map_err(|_| "invalid RESP array count".to_string())?;
    let argc: usize = argc_str
        .parse()
        .map_err(|_| "malformed RESP array count".to_string())?;
    if argc == 0 || argc > 256 {
        return Err(format!("RESP array argument count {argc} outside 1..=256"));
    }

    let mut total_bytes = first_line.len();
    let mut args = Vec::with_capacity(argc);
    for _ in 0..argc {
        let Some(hdr) = read_crlf_line(rd, 1024).await? else {
            return Err("truncated RESP bulk string header".into());
        };
        if hdr.first() != Some(&b'$') {
            return Err("client RESP array elements must be bulk strings ($)".into());
        }
        let len_str = std::str::from_utf8(&hdr[1..hdr.len() - 2])
            .map_err(|_| "invalid bulk length".to_string())?;
        let bulk_len: usize = len_str
            .parse()
            .map_err(|_| "negative or invalid bulk length".to_string())?;
        total_bytes = total_bytes.saturating_add(hdr.len()).saturating_add(bulk_len + 2);
        if total_bytes > max_frame_bytes {
            return Err("RESP command exceeded max_frame_bytes".into());
        }
        let mut payload = vec![0u8; bulk_len];
        rd.read_exact(&mut payload)
            .await
            .map_err(|_| "truncated RESP bulk payload".to_string())?;
        let mut crlf = [0u8; 2];
        rd.read_exact(&mut crlf)
            .await
            .map_err(|_| "missing RESP bulk CRLF".to_string())?;
        if crlf != *b"\r\n" {
            return Err("invalid RESP bulk terminator".into());
        }
        args.push(payload);
    }
    Ok(Some(args))
}

async fn read_resp_server_frame<R: AsyncRead + Unpin + Send>(
    rd: &mut R,
    max_frame_bytes: usize,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(128);
    read_resp_value_into(rd, &mut out, max_frame_bytes, 0).await?;
    Ok(out)
}

fn read_resp_value_into<'a, R: AsyncRead + Unpin + Send>(
    rd: &'a mut R,
    out: &'a mut Vec<u8>,
    max_bytes: usize,
    depth: usize,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
    Box::pin(async move {
        if depth > 8 {
            return Err("RESP nesting depth exceeded".into());
        }
        let Some(line) = read_crlf_line(rd, 4096).await? else {
            return Err("EOF reading Redis response".into());
        };
        if out.len() + line.len() > max_bytes {
            return Err("Redis response exceeded max_frame_bytes".into());
        }
        let prefix = line[0];
        let body_str = std::str::from_utf8(&line[1..line.len() - 2])
            .map_err(|_| "non-UTF8 RESP header".to_string())?
            .to_string();
        out.extend_from_slice(&line);

        match prefix {
            b'+' | b'-' | b':' | b'_' | b'#' | b',' | b'(' => Ok(()),
            b'$' | b'=' | b'!' => {
                let len: isize = body_str
                    .parse()
                    .map_err(|_| "invalid RESP bulk len".to_string())?;
                if len < 0 {
                    return Ok(());
                }
                let ulen = len as usize;
                if out.len() + ulen + 2 > max_bytes {
                    return Err("Redis bulk response exceeded max_frame_bytes".into());
                }
                let start = out.len();
                out.resize(start + ulen + 2, 0);
                rd.read_exact(&mut out[start..start + ulen + 2])
                    .await
                    .map_err(|_| "EOF in Redis bulk response".to_string())?;
                Ok(())
            }
            b'*' | b'~' | b'>' => {
                let count: isize = body_str
                    .parse()
                    .map_err(|_| "invalid RESP array count".to_string())?;
                if count <= 0 {
                    return Ok(());
                }
                for _ in 0..(count as usize) {
                    read_resp_value_into(rd, out, max_bytes, depth + 1).await?;
                }
                Ok(())
            }
            b'%' => {
                let count: isize = body_str
                    .parse()
                    .map_err(|_| "invalid RESP map count".to_string())?;
                if count <= 0 {
                    return Ok(());
                }
                for _ in 0..(count as usize * 2) {
                    read_resp_value_into(rd, out, max_bytes, depth + 1).await?;
                }
                Ok(())
            }
            _ => Err(format!("unsupported RESP type byte 0x{prefix:02x}")),
        }
    })
}
