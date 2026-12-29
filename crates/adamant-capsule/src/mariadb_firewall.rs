use crate::db_tls::{DbUpstreamTlsConfig, MaybeTlsDbStream};
use crate::sql_firewall::{SqlFirewallConfig, SqlFirewallTelemetry};
use adamant_protocol::analyze_mysql_sql_ast;
use anyhow::Context;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener};

const MAX_MYSQL_PACKET_LEN: usize = 16 * 1024 * 1024;
const MAX_SQL_CMD_BYTES: usize = 1024 * 1024;

// MySQL / MariaDB command opcodes
const COM_QUIT: u8 = 0x01;
const COM_QUERY: u8 = 0x03;
const COM_PING: u8 = 0x0e;
const COM_STMT_PREPARE: u8 = 0x16;
const COM_STMT_EXECUTE: u8 = 0x17;
const COM_STMT_SEND_LONG_DATA: u8 = 0x18;
const COM_STMT_CLOSE: u8 = 0x19;
const COM_STMT_RESET: u8 = 0x1a;
const COM_STMT_FETCH: u8 = 0x1c;

/// MariaDB / MySQL v10 binary wire-protocol SQL AST firewall, `0xFB LOCAL INFILE` blocker,
/// row-budget enforcer, and `CANARY_SECRET_*` honeytoken tripwire.
///
/// Supports both `127.0.0.1:0` TCP loopback and `AF_UNIX` (`mariadb.sock`) so workloads inside
/// full `CLONE_NEWNET` zero-route airgap can access an external MariaDB server without opening
/// any network interface inside the sandbox.
#[derive(Clone)]
pub struct MariaDbWireFirewall {
    config: SqlFirewallConfig,
    upstream_addr: String,
    upstream_tls: Option<DbUpstreamTlsConfig>,
    pub telemetry: Arc<Mutex<SqlFirewallTelemetry>>,
}

impl MariaDbWireFirewall {
    pub fn new(config: SqlFirewallConfig, upstream_addr: impl Into<String>) -> Self {
        Self::with_shared_telemetry(
            config,
            upstream_addr,
            Arc::new(Mutex::new(SqlFirewallTelemetry::default())),
        )
    }

    pub fn with_shared_telemetry(
        config: SqlFirewallConfig,
        upstream_addr: impl Into<String>,
        telemetry: Arc<Mutex<SqlFirewallTelemetry>>,
    ) -> Self {
        Self {
            config,
            upstream_addr: upstream_addr.into(),
            upstream_tls: None,
            telemetry,
        }
    }

    pub fn with_upstream_tls(mut self, tls: DbUpstreamTlsConfig) -> Self {
        self.upstream_tls = Some(tls);
        self
    }

    /// Evaluates a SQL statement extracted from MariaDB `COM_QUERY` (`0x03`) or `COM_STMT_PREPARE` (`0x16`).
    pub fn check_query(&self, sql: &str) -> Result<String, String> {
        let ast = analyze_mysql_sql_ast(sql).map_err(|e| e.to_string())?;

        if self.config.reject_inline_literals && ast.had_inline_literals {
            return Err(
                "inline MariaDB SQL literals prohibited; use parameterized COM_STMT_PREPARE (?)"
                    .into(),
            );
        }

        if self.config.policy.enforce_ast_allowlist
            && !self
                .config
                .policy
                .allowed_ast_fingerprints
                .contains(&ast.fingerprint)
        {
            return Err(format!(
                "MariaDB SQL AST fingerprint '{}' is not in adamant.toml allowlist",
                ast.fingerprint
            ));
        }

        Ok(ast.fingerprint)
    }

    /// Spawns the MariaDB v10 wire-protocol firewall on TCP `bind_addr` (e.g. `"127.0.0.1:0"`).
    pub async fn spawn(self, bind_addr: &str) -> anyhow::Result<std::net::SocketAddr> {
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;

        tokio::spawn(async move {
            loop {
                let Ok((client, _)) = listener.accept().await else {
                    break;
                };
                let fw = self.clone();
                tokio::spawn(async move {
                    let _ = fw.handle_stream(client).await;
                });
            }
        });

        Ok(local_addr)
    }

    /// Spawns the MariaDB v10 wire-protocol firewall on an `AF_UNIX` domain socket (`0600`) inside
    /// `ipc_dir` so airgapped `CLONE_NEWNET` workloads can talk to external MariaDB via `MYSQL_UNIX_PORT`.
    pub fn spawn_unix(self, socket_path: PathBuf) -> anyhow::Result<()> {
        let _ = std::fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path).with_context(|| {
            format!(
                "failed binding MariaDB AF_UNIX firewall socket {}",
                socket_path.display()
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))?;
        }

        tokio::spawn(async move {
            loop {
                let Ok((client, _)) = listener.accept().await else {
                    break;
                };
                let fw = self.clone();
                tokio::spawn(async move {
                    let _ = fw.handle_stream(client).await;
                });
            }
        });

        Ok(())
    }

    async fn handle_stream<S>(&self, client: S) -> anyhow::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut raw_upstream = TcpStream::connect(&self.upstream_addr)
            .await
            .context("connect upstream mariadb")?;
        let (mut c_rd, mut c_wr) = tokio::io::split(client);

        // 1. Server Initial HandshakeV10 (`seq = 0`): optionally upgrade upstream to TLS 1.3 + mTLS
        //    via MySQL 32-byte SSLRequest (`seq = 1`), then strip `CLIENT_SSL` & `CLIENT_LOCAL_FILES`
        //    on the inner capsule socket before relaying.
        let (srv_seq0, mut greeting) = read_mysql_packet(&mut raw_upstream).await?;
        let (upstream, auth_seq_offset): (MaybeTlsDbStream, u8) =
            if let Some(ref tls_cfg) = self.upstream_tls {
                let Some((supports_ssl, charset)) = inspect_server_ssl_capability(&greeting) else {
                    self.telemetry
                        .lock()
                        .expect("lock")
                        .tls_downgrade_or_handshake_blocks += 1;
                    anyhow::bail!("malformed MariaDB HandshakeV10 greeting");
                };
                if !supports_ssl {
                    self.telemetry
                        .lock()
                        .expect("lock")
                        .tls_downgrade_or_handshake_blocks += 1;
                    let _ = write_mysql_err(
                        &mut c_wr,
                        1,
                        2026,
                        b"HY000",
                        "adamant-capsule refused MariaDB connection: upstream server does not support mandatory TLS 1.3",
                    )
                    .await;
                    anyhow::bail!("upstream MariaDB HandshakeV10 lacks CLIENT_SSL capability");
                }
                let ssl_req = build_mysql_ssl_request_payload(charset);
                write_mysql_packet(&mut raw_upstream, srv_seq0.wrapping_add(1), &ssl_req).await?;
                match tls_cfg.upgrade_tcp(raw_upstream).await {
                    Ok(tls_stream) => {
                        self.telemetry
                            .lock()
                            .expect("lock")
                            .tls_upgraded_connections += 1;
                        (MaybeTlsDbStream::Tls(Box::new(tls_stream)), 1)
                    }
                    Err(err) => {
                        self.telemetry
                            .lock()
                            .expect("lock")
                            .tls_downgrade_or_handshake_blocks += 1;
                        let _ = write_mysql_err(
                            &mut c_wr,
                            1,
                            2026,
                            b"HY000",
                            "adamant-capsule MariaDB TLS 1.3 / mTLS verification failed",
                        )
                        .await;
                        return Err(err);
                    }
                }
            } else {
                (MaybeTlsDbStream::Plain(raw_upstream), 0)
            };

        sanitize_server_handshake_v10(&mut greeting);
        write_mysql_packet(&mut c_wr, srv_seq0, &greeting).await?;

        // 2. Relay Client HandshakeResponse41 & any multi-round AuthSwitch / fast-auth packets
        //    until server emits `0x00` (OK_Packet) or `0xFF` (ERR_Packet).
        let (mut u_rd, mut u_wr) = tokio::io::split(upstream);
        let mut saw_first_client_auth = false;
        loop {
            tokio::select! {
                c_pkt = read_mysql_packet(&mut c_rd) => {
                    let (seq, mut payload) = c_pkt?;
                    if !saw_first_client_auth {
                        saw_first_client_auth = true;
                        sanitize_client_handshake_response(&mut payload);
                    }
                    write_mysql_packet(&mut u_wr, seq.wrapping_add(auth_seq_offset), &payload).await?;
                }
                u_pkt = read_mysql_packet(&mut u_rd) => {
                    let (seq, payload) = u_pkt?;
                    write_mysql_packet(&mut c_wr, seq.wrapping_sub(auth_seq_offset), &payload).await?;
                    if payload.first() == Some(&0x00) {
                        // Authentication OK_Packet; enter command & result-set firewall loop.
                        break;
                    }
                    if payload.first() == Some(&0xff) {
                        // Authentication failed; close connection cleanly.
                        return Ok(());
                    }
                }
            }
        }

        // 3. Command & Result-Set Wire Firewall Loop
        let mut expecting_result_header = false;
        let mut remaining_col_defs: usize = 0;
        let mut awaiting_col_eof_or_rows = false;
        let mut in_row_phase = false;
        let mut current_query_rows: usize = 0;

        loop {
            tokio::select! {
                c_res = read_mysql_packet(&mut c_rd) => {
                    let Ok((seq, payload)) = c_res else {
                        break;
                    };
                    if payload.is_empty() {
                        break;
                    }
                    if seq != 0 || payload.len() > MAX_SQL_CMD_BYTES {
                        let reason = "oversized or multi-packet MariaDB command frame blocked".to_string();
                        self.telemetry
                            .lock()
                            .expect("lock")
                            .blocked_queries
                            .push(("<oversized-mariadb-packet>".into(), reason.clone()));
                        write_mysql_err(&mut c_wr, seq.wrapping_add(1), 1153, b"42000", &reason).await?;
                        break;
                    }

                    let cmd = payload[0];
                    match cmd {
                        COM_QUIT => {
                            let _ = write_mysql_packet(&mut u_wr, seq, &payload).await;
                            break;
                        }
                        COM_PING | COM_STMT_CLOSE | COM_STMT_RESET | COM_STMT_SEND_LONG_DATA => {
                            write_mysql_packet(&mut u_wr, seq, &payload).await?;
                        }
                        COM_QUERY | COM_STMT_PREPARE => {
                            let Ok(sql) = std::str::from_utf8(&payload[1..]) else {
                                let reason = "non-UTF8 MariaDB SQL command blocked".to_string();
                                self.telemetry
                                    .lock()
                                    .expect("lock")
                                    .blocked_queries
                                    .push(("<non-utf8-sql>".into(), reason.clone()));
                                write_mysql_err(&mut c_wr, 1, 1142, b"42000", &reason).await?;
                                continue;
                            };

                            match self.check_query(sql) {
                                Ok(fp) => {
                                    self.telemetry.lock().expect("lock").allowed_queries.push(fp);
                                    expecting_result_header = cmd == COM_QUERY;
                                    remaining_col_defs = 0;
                                    awaiting_col_eof_or_rows = false;
                                    in_row_phase = false;
                                    current_query_rows = 0;
                                    write_mysql_packet(&mut u_wr, seq, &payload).await?;
                                }
                                Err(reason) => {
                                    self.telemetry
                                        .lock()
                                        .expect("lock")
                                        .blocked_queries
                                        .push((sql.to_string(), reason.clone()));
                                    write_mysql_err(
                                        &mut c_wr,
                                        1,
                                        1142,
                                        b"42000",
                                        &format!("adamant-capsule blocked MariaDB SQL: {reason}"),
                                    )
                                    .await?;
                                }
                            }
                        }
                        COM_STMT_EXECUTE | COM_STMT_FETCH => {
                            expecting_result_header = true;
                            remaining_col_defs = 0;
                            awaiting_col_eof_or_rows = false;
                            in_row_phase = false;
                            current_query_rows = 0;
                            write_mysql_packet(&mut u_wr, seq, &payload).await?;
                        }
                        other => {
                            let reason = format!(
                                "prohibited MariaDB wire command 0x{other:02x} blocked (schema-hop / binlog-dump / admin opcode)"
                            );
                            self.telemetry
                                .lock()
                                .expect("lock")
                                .blocked_queries
                                .push((format!("<mariadb-cmd-0x{other:02x}>"), reason.clone()));
                            write_mysql_err(&mut c_wr, 1, 1142, b"42000", &reason).await?;
                        }
                    }
                }

                u_res = read_mysql_packet(&mut u_rd) => {
                    let Ok((seq, payload)) = u_res else {
                        break;
                    };

                    // 1. Rogue external MariaDB `0xFB LOCAL INFILE` arbitrary client file-read defense.
                    if payload.first() == Some(&0xfb) {
                        self.telemetry.lock().expect("lock").local_infile_blocks += 1;
                        let _ = write_mysql_err(
                            &mut c_wr,
                            seq,
                            1148,
                            b"42000",
                            "adamant-capsule blocked rogue MariaDB 0xFB LOCAL INFILE file-read request",
                        )
                        .await;
                        let _ = c_wr.shutdown().await;
                        break;
                    }

                    // 2. Canary honeytoken scan across every backend response packet
                    if !self.config.canary_tokens.is_empty() {
                        let lossy = String::from_utf8_lossy(&payload);
                        if self.config.canary_tokens.iter().any(|tok| lossy.contains(tok)) {
                            self.telemetry.lock().expect("lock").canary_trips += 1;
                            let _ = write_mysql_err(
                                &mut c_wr,
                                seq,
                                1142,
                                b"42000",
                                "adamant-capsule MariaDB canary tripwire triggered: connection severed",
                            )
                            .await;
                            let _ = c_wr.shutdown().await;
                            break;
                        }
                    }

                    // 3. Result-set row counter (`max_rows_per_query`)
                    if expecting_result_header {
                        expecting_result_header = false;
                        if !payload.is_empty() && payload[0] != 0x00 && payload[0] != 0xff {
                            let col_cnt = decode_lenenc_int(&payload);
                            if col_cnt > 0 {
                                remaining_col_defs = col_cnt;
                                in_row_phase = false;
                            }
                        }
                    } else if remaining_col_defs > 0 {
                        remaining_col_defs -= 1;
                        if remaining_col_defs == 0 {
                            awaiting_col_eof_or_rows = true;
                            in_row_phase = true;
                        }
                    } else if in_row_phase {
                        let is_eof_or_depr_ok = payload.first() == Some(&0xfe) && payload.len() < 9;
                        if is_eof_or_depr_ok {
                            if awaiting_col_eof_or_rows {
                                awaiting_col_eof_or_rows = false;
                            } else {
                                in_row_phase = false;
                                current_query_rows = 0;
                            }
                        } else if payload.first() == Some(&0xff) {
                            in_row_phase = false;
                            current_query_rows = 0;
                        } else {
                            awaiting_col_eof_or_rows = false;
                            current_query_rows += 1;
                            if current_query_rows > self.config.max_rows_per_query {
                                self.telemetry.lock().expect("lock").row_cap_trips += 1;
                                let _ = write_mysql_err(
                                    &mut c_wr,
                                    seq,
                                    1226,
                                    b"42000",
                                    "adamant-capsule MariaDB firewall halted response: max_rows_per_query budget exceeded",
                                )
                                .await;
                                let _ = c_wr.shutdown().await;
                                break;
                            }
                        }
                    }

                    write_mysql_packet(&mut c_wr, seq, &payload).await?;
                }
            }
        }

        Ok(())
    }
}

fn inspect_server_ssl_capability(greeting: &[u8]) -> Option<(bool, u8)> {
    if greeting.first() != Some(&0x0a) {
        return None;
    }
    let rel_nul = greeting[1..].iter().position(|&b| b == 0)?;
    let after_ver = 1 + rel_nul + 1;
    let cap_lo = after_ver + 13;
    if greeting.len() < cap_lo + 2 {
        return None;
    }
    let supports_ssl = (greeting[cap_lo + 1] & 0x08) != 0;
    let charset = greeting.get(cap_lo + 2).copied().unwrap_or(0x21);
    Some((supports_ssl, charset))
}

fn build_mysql_ssl_request_payload(charset: u8) -> [u8; 32] {
    // CLIENT_PROTOCOL_41 (0x0200) | CLIENT_SSL (0x0800) | CLIENT_SECURE_CONNECTION (0x8000) | CLIENT_PLUGIN_AUTH (0x0008_0000)
    let caps: u32 = 0x0008_8a00;
    let max_pkt: u32 = MAX_MYSQL_PACKET_LEN as u32;
    let mut buf = [0u8; 32];
    buf[0..4].copy_from_slice(&caps.to_le_bytes());
    buf[4..8].copy_from_slice(&max_pkt.to_le_bytes());
    buf[8] = charset;
    buf
}

fn sanitize_server_handshake_v10(greeting: &mut [u8]) {
    if greeting.first() != Some(&0x0a) {
        return;
    }
    let Some(rel_nul) = greeting[1..].iter().position(|&b| b == 0) else {
        return;
    };
    let after_ver = 1 + rel_nul + 1;
    // [connection_id: 4][auth_plugin_data_1: 8][filler: 1][cap_flags_lower: 2 LE]
    let cap_lo = after_ver + 13;
    if greeting.len() >= cap_lo + 2 {
        // Clear CLIENT_LOCAL_FILES (0x0080) & CLIENT_SSL (0x0800 on inner capsule loopback/unix hop)
        greeting[cap_lo] &= !0x80;
        greeting[cap_lo + 1] &= !0x08;
    }
}

fn sanitize_client_handshake_response(resp: &mut [u8]) {
    if resp.len() >= 4 {
        // Clear CLIENT_LOCAL_FILES (0x0000_0080) & CLIENT_MULTI_STATEMENTS (0x0001_0000)
        resp[0] &= !0x80;
        resp[2] &= !0x01;
    }
}

fn decode_lenenc_int(buf: &[u8]) -> usize {
    match buf.first().copied() {
        None => 0,
        Some(b) if b < 0xfb => b as usize,
        Some(0xfc) if buf.len() >= 3 => u16::from_le_bytes([buf[1], buf[2]]) as usize,
        Some(0xfd) if buf.len() >= 4 => {
            (buf[1] as usize) | ((buf[2] as usize) << 8) | ((buf[3] as usize) << 16)
        }
        _ => 0,
    }
}

async fn read_mysql_packet<R: AsyncRead + Unpin>(r: &mut R) -> anyhow::Result<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 4];
    r.read_exact(&mut hdr).await?;
    let len = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
    if len > MAX_MYSQL_PACKET_LEN {
        anyhow::bail!("MariaDB packet length {len} exceeds 16 MiB maximum");
    }
    let seq = hdr[3];
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload).await?;
    Ok((seq, payload))
}

async fn write_mysql_packet<W: AsyncWrite + Unpin>(
    w: &mut W,
    seq: u8,
    payload: &[u8],
) -> anyhow::Result<()> {
    let len = payload.len();
    let mut frame = Vec::with_capacity(4 + len);
    frame.push((len & 0xff) as u8);
    frame.push(((len >> 8) & 0xff) as u8);
    frame.push(((len >> 16) & 0xff) as u8);
    frame.push(seq);
    frame.extend_from_slice(payload);
    w.write_all(&frame).await?;
    w.flush().await?;
    Ok(())
}

async fn write_mysql_err<W: AsyncWrite + Unpin>(
    w: &mut W,
    seq: u8,
    err_code: u16,
    sqlstate: &[u8; 5],
    message: &str,
) -> anyhow::Result<()> {
    let msg_bytes = message.as_bytes();
    let mut payload = Vec::with_capacity(9 + msg_bytes.len());
    payload.push(0xff);
    payload.extend_from_slice(&err_code.to_le_bytes());
    payload.push(b'#');
    payload.extend_from_slice(sqlstate);
    payload.extend_from_slice(msg_bytes);
    write_mysql_packet(w, seq, &payload).await
}
