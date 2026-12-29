use crate::db_tls::{DbUpstreamTlsConfig, MaybeTlsDbStream};
use anyhow::Context;
use adamant_protocol::{SqlPolicy, analyze_sql_ast};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const PG_SSL_REQUEST_CODE: u32 = 80_877_103;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SqlFirewallConfig {
    pub policy: SqlPolicy,
    /// Rejects any query containing inline string/number literals (enforces $1/$2 bind parameters).
    pub reject_inline_literals: bool,
    /// Maximum DataRow packets allowed in a single query result before severing bulk dumps.
    pub max_rows_per_query: usize,
    /// Seeded canary tokens; if any DataRow contains one, connection is severed immediately.
    pub canary_tokens: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SqlFirewallTelemetry {
    pub allowed_queries: Vec<String>,
    pub blocked_queries: Vec<(String, String)>,
    pub canary_trips: usize,
    pub row_cap_trips: usize,
    #[serde(default)]
    pub local_infile_blocks: usize,
    #[serde(default)]
    pub tls_upgraded_connections: usize,
    #[serde(default)]
    pub tls_downgrade_or_handshake_blocks: usize,
}

#[derive(Clone)]
pub struct PgWireFirewall {
    config: SqlFirewallConfig,
    upstream_addr: String,
    upstream_tls: Option<DbUpstreamTlsConfig>,
    pub telemetry: Arc<Mutex<SqlFirewallTelemetry>>,
}

impl PgWireFirewall {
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

    /// Evaluates a raw SQL string extracted from a Postgres 'Q' (SimpleQuery) or 'P' (Parse) frame.
    pub fn check_query(&self, sql: &str) -> Result<String, String> {
        let ast = analyze_sql_ast(sql).map_err(|e| e.to_string())?;

        if self.config.reject_inline_literals && ast.had_inline_literals {
            return Err("inline SQL literals prohibited; use parameterized Parse/Bind ($1)".into());
        }

        if self.config.policy.enforce_ast_allowlist
            && !self
                .config
                .policy
                .allowed_ast_fingerprints
                .contains(&ast.fingerprint)
        {
            return Err(format!(
                "SQL AST fingerprint '{}' is not in adamant.toml allowlist",
                ast.fingerprint
            ));
        }

        Ok(ast.fingerprint)
    }

    /// Spawns the PostgreSQL v3 wire-protocol firewall proxy on `bind_addr` (e.g. "127.0.0.1:0").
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
                    let _ = fw.handle_connection(client).await;
                });
            }
        });

        Ok(local_addr)
    }

    async fn handle_connection(&self, mut client: TcpStream) -> anyhow::Result<()> {
        // 1. Handle initial StartupMessage (and optional SSLRequest pre-packet on local hop)
        let first_len = client.read_u32().await?;
        if !(8..=65_536).contains(&first_len) {
            anyhow::bail!("invalid postgres startup packet length: {first_len}");
        }
        let mut first_payload = vec![0u8; (first_len - 4) as usize];
        client.read_exact(&mut first_payload).await?;

        let code = u32::from_be_bytes([
            first_payload[0],
            first_payload[1],
            first_payload[2],
            first_payload[3],
        ]);

        let startup_buf = if code == PG_SSL_REQUEST_CODE {
            // Decline SSL upgrade on local capsule loopback and read actual StartupMessage
            client.write_all(b"N").await?;
            let startup_len = client.read_u32().await?;
            if !(8..=65_536).contains(&startup_len) {
                anyhow::bail!("invalid startup length after SSLRequest");
            }
            let mut startup_payload = vec![0u8; (startup_len - 4) as usize];
            client.read_exact(&mut startup_payload).await?;
            let mut buf = Vec::with_capacity(startup_len as usize);
            buf.extend_from_slice(&startup_len.to_be_bytes());
            buf.extend_from_slice(&startup_payload);
            buf
        } else {
            let mut buf = Vec::with_capacity(first_len as usize);
            buf.extend_from_slice(&first_len.to_be_bytes());
            buf.extend_from_slice(&first_payload);
            buf
        };

        let mut raw_upstream = TcpStream::connect(&self.upstream_addr)
            .await
            .context("connect upstream postgres")?;

        let mut upstream = if let Some(ref tls_cfg) = self.upstream_tls {
            // Negotiate mandatory PostgreSQL SSLRequest (80877103) -> TLS 1.3 + mTLS
            let mut ssl_req = [0u8; 8];
            ssl_req[..4].copy_from_slice(&8u32.to_be_bytes());
            ssl_req[4..].copy_from_slice(&PG_SSL_REQUEST_CODE.to_be_bytes());
            raw_upstream.write_all(&ssl_req).await?;
            raw_upstream.flush().await?;
            let reply = raw_upstream.read_u8().await.unwrap_or(b'N');
            if reply != b'S' {
                self.telemetry
                    .lock()
                    .expect("lock")
                    .tls_downgrade_or_handshake_blocks += 1;
                let _ = write_pg_error_only(
                    &mut client,
                    "08006",
                    "adamant-capsule refused PostgreSQL connection: upstream rejected mandatory TLS 1.3 upgrade",
                )
                .await;
                anyhow::bail!("upstream PostgreSQL declined mandatory SSLRequest (byte 0x{reply:02x})");
            }
            match tls_cfg.upgrade_tcp(raw_upstream).await {
                Ok(tls_stream) => {
                    self.telemetry
                        .lock()
                        .expect("lock")
                        .tls_upgraded_connections += 1;
                    MaybeTlsDbStream::Tls(Box::new(tls_stream))
                }
                Err(err) => {
                    self.telemetry
                        .lock()
                        .expect("lock")
                        .tls_downgrade_or_handshake_blocks += 1;
                    let _ = write_pg_error_only(
                        &mut client,
                        "08006",
                        "adamant-capsule PostgreSQL TLS 1.3 / mTLS verification failed",
                    )
                    .await;
                    return Err(err);
                }
            }
        } else {
            MaybeTlsDbStream::Plain(raw_upstream)
        };

        upstream.write_all(&startup_buf).await?;
        upstream.flush().await?;

        // 2. Relay startup authentication handshake until backend emits first ReadyForQuery ('Z')
        loop {
            let msg_type = upstream.read_u8().await?;
            let len = upstream.read_u32().await?;
            if !(4..=16_777_216).contains(&len) {
                anyhow::bail!("invalid backend startup frame length");
            }
            let mut payload = vec![0u8; (len - 4) as usize];
            upstream.read_exact(&mut payload).await?;

            client.write_u8(msg_type).await?;
            client.write_u32(len).await?;
            client.write_all(&payload).await?;

            if msg_type == b'Z' {
                break;
            }
        }

        // 3. Bidirectional framed Postgres v3 command & DataRow inspection loop
        let (mut c_rd, mut c_wr) = client.split();
        let (mut u_rd, mut u_wr) = tokio::io::split(upstream);

        let mut discarding_extended_pipeline = false;
        let mut current_query_rows: usize = 0;
        let mut c_type_buf = [0u8; 1];
        let mut u_type_buf = [0u8; 1];

        loop {
            tokio::select! {
                res = c_rd.read_exact(&mut c_type_buf) => {
                    if res.is_err() {
                        break;
                    }
                    let msg_type = c_type_buf[0];
                    let len = c_rd.read_u32().await?;
                    if !(4..=16_777_216).contains(&len) {
                        break;
                    }
                    let mut payload = vec![0u8; (len - 4) as usize];
                    c_rd.read_exact(&mut payload).await?;

                    if msg_type == b'X' {
                        // Terminate
                        let _ = u_wr.write_u8(msg_type).await;
                        let _ = u_wr.write_u32(len).await;
                        let _ = u_wr.write_all(&payload).await;
                        break;
                    }

                    if discarding_extended_pipeline {
                        // Drain Bind/Describe/Execute frames until Sync ('S') or Flush ('H')
                        if msg_type == b'S' {
                            discarding_extended_pipeline = false;
                            write_pg_error_and_ready(&mut c_wr, "42501", "adamant-capsule SQL AST firewall blocked statement").await?;
                        }
                        continue;
                    }

                    match msg_type {
                        b'Q' => {
                            // SimpleQuery: payload is null-terminated SQL string
                            let sql = extract_cstr(&payload).unwrap_or("");
                            match self.check_query(sql) {
                                Ok(fp) => {
                                    self.telemetry.lock().expect("lock").allowed_queries.push(fp);
                                    current_query_rows = 0;
                                    u_wr.write_u8(msg_type).await?;
                                    u_wr.write_u32(len).await?;
                                    u_wr.write_all(&payload).await?;
                                    u_wr.flush().await?;
                                }
                                Err(reason) => {
                                    self.telemetry.lock().expect("lock").blocked_queries.push((sql.to_string(), reason.clone()));
                                    write_pg_error_and_ready(&mut c_wr, "42501", &format!("adamant-capsule blocked SQL: {reason}")).await?;
                                }
                            }
                        }
                        b'P' => {
                            // Extended Query Parse: [stmt_name\0][query_sql\0][num_params: i16]...
                            let sql = extract_second_cstr(&payload).unwrap_or("");
                            match self.check_query(sql) {
                                Ok(fp) => {
                                    self.telemetry.lock().expect("lock").allowed_queries.push(fp);
                                    current_query_rows = 0;
                                    u_wr.write_u8(msg_type).await?;
                                    u_wr.write_u32(len).await?;
                                    u_wr.write_all(&payload).await?;
                                    u_wr.flush().await?;
                                }
                                Err(reason) => {
                                    self.telemetry.lock().expect("lock").blocked_queries.push((sql.to_string(), reason));
                                    discarding_extended_pipeline = true;
                                }
                            }
                        }
                        b'B' | b'D' | b'E' | b'C' | b'H' | b'S' => {
                            // Approved Extended Query pipeline frames operating strictly on an already-parsed statement
                            if msg_type == b'E' {
                                current_query_rows = 0;
                            }
                            u_wr.write_u8(msg_type).await?;
                            u_wr.write_u32(len).await?;
                            u_wr.write_all(&payload).await?;
                            u_wr.flush().await?;
                        }
                        other => {
                            // Block legacy Postgres fast-path FunctionCall ('F'), raw COPY ('d'/'c'/'f'), and unknown wire frames.
                            let reason = format!(
                                "prohibited Postgres v3 frontend frame 0x{other:02x} ('{}') blocked (FunctionCall / COPY / unknown wire smuggling)",
                                char::from(other).escape_default()
                            );
                            self.telemetry
                                .lock()
                                .expect("lock")
                                .blocked_queries
                                .push((format!("<wire-frame-0x{other:02x}>"), reason.clone()));
                            let _ = write_pg_error_only(&mut c_wr, "42501", &reason).await;
                            let _ = c_wr.flush().await;
                            let _ = c_wr.shutdown().await;
                            break;
                        }
                    }
                }

                res = u_rd.read_exact(&mut u_type_buf) => {
                    if res.is_err() {
                        break;
                    }
                    let msg_type = u_type_buf[0];
                    let len = u_rd.read_u32().await?;
                    if !(4..=33_554_432).contains(&len) {
                        break;
                    }
                    let mut payload = vec![0u8; (len - 4) as usize];
                    u_rd.read_exact(&mut payload).await?;

                    if msg_type == b'D' {
                        current_query_rows += 1;
                        if current_query_rows > self.config.max_rows_per_query {
                            self.telemetry.lock().expect("lock").row_cap_trips += 1;
                            // Sever connection immediately to halt bulk table exfiltration
                            let _ = write_pg_error_only(&mut c_wr, "54000", "adamant-capsule halted response: max_rows_per_query budget exceeded").await;
                            break;
                        }

                        // Canary honeytoken scan across DataRow bytes
                        if !self.config.canary_tokens.is_empty() {
                            let lossy = String::from_utf8_lossy(&payload);
                            if self.config.canary_tokens.iter().any(|tok| lossy.contains(tok)) {
                                self.telemetry.lock().expect("lock").canary_trips += 1;
                                let _ = write_pg_error_only(&mut c_wr, "42501", "adamant-capsule canary tripwire triggered: connection severed").await;
                                break;
                            }
                        }
                    } else if msg_type == b'C' || msg_type == b'Z' {
                        current_query_rows = 0;
                    }

                    c_wr.write_u8(msg_type).await?;
                    c_wr.write_u32(len).await?;
                    c_wr.write_all(&payload).await?;
                }
            }
        }

        Ok(())
    }
}

fn extract_cstr(buf: &[u8]) -> Option<&str> {
    let nul_pos = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    std::str::from_utf8(&buf[..nul_pos]).ok()
}

fn extract_second_cstr(buf: &[u8]) -> Option<&str> {
    let first_nul = buf.iter().position(|&b| b == 0)?;
    let rest = &buf[first_nul + 1..];
    extract_cstr(rest)
}

async fn write_pg_error_only<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    sqlstate: &str,
    message: &str,
) -> anyhow::Result<()> {
    let mut body = Vec::new();
    body.push(b'S');
    body.extend_from_slice(b"ERROR\0");
    body.push(b'V');
    body.extend_from_slice(b"ERROR\0");
    body.push(b'C');
    body.extend_from_slice(sqlstate.as_bytes());
    body.push(0);
    body.push(b'M');
    body.extend_from_slice(message.as_bytes());
    body.push(0);
    body.push(0); // Terminator

    writer.write_u8(b'E').await?;
    writer.write_u32((body.len() + 4) as u32).await?;
    writer.write_all(&body).await?;
    Ok(())
}

async fn write_pg_error_and_ready<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    sqlstate: &str,
    message: &str,
) -> anyhow::Result<()> {
    write_pg_error_only(writer, sqlstate, message).await?;
    // ReadyForQuery ('Z'): len=5, status='I' (idle)
    writer.write_u8(b'Z').await?;
    writer.write_u32(5).await?;
    writer.write_u8(b'I').await?;
    writer.flush().await?;
    Ok(())
}
