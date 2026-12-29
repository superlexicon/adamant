use crate::db_tls::{DbUpstreamTlsConfig, MaybeTlsDbStream};
use adamant_protocol::{RethinkDbPolicy, json_nesting_depth, parse_strict_json_bytes};
use anyhow::Context;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener};

/// RethinkDB `V1_0` (`VersionDummy::Version::V1_0`) SCRAM-SHA-256 wire protocol magic.
pub const RETHINKDB_V1_0_MAGIC: u32 = 0x34c2_bdc3;

const MAX_HANDSHAKE_JSON_BYTES: usize = 8 * 1024;
const MAX_REQL_FRAME_BYTES: usize = 4 * 1024 * 1024;

// RethinkDB Query::QueryType constants
const REQL_QUERY_START: u64 = 1;
const REQL_QUERY_CONTINUE: u64 = 2;
const REQL_QUERY_STOP: u64 = 3;
const REQL_QUERY_NOREPLY_WAIT: u64 = 4;
const REQL_QUERY_SERVER_INFO: u64 = 5;

// RethinkDB Response::ResponseType constants
const REQL_RESP_SUCCESS_ATOM: u64 = 1;
const REQL_RESP_SUCCESS_SEQUENCE: u64 = 2;
const REQL_RESP_SUCCESS_PARTIAL: u64 = 3;
const REQL_RESP_RUNTIME_ERROR: u64 = 18;

// RethinkDB Term::TermType AST opcodes (`ql2.proto`)
const TERM_JAVASCRIPT: u64 = 11; // r.js(...) - server-side V8 JavaScript execution (RCE)
const TERM_DB: u64 = 14; // r.db(...)
const TERM_TABLE: u64 = 15; // r.table(...)
const TERM_DB_CREATE: u64 = 57;
const TERM_DB_DROP: u64 = 58;
const TERM_DB_LIST: u64 = 59;
const TERM_TABLE_CREATE: u64 = 60;
const TERM_TABLE_DROP: u64 = 61;
const TERM_TABLE_LIST: u64 = 62;
const TERM_INDEX_CREATE: u64 = 75;
const TERM_INDEX_DROP: u64 = 76;
const TERM_CHANGES: u64 = 152; // .changes() reactive stream
const TERM_HTTP: u64 = 153; // r.http(...) - database-side outbound HTTP / SSRF
const TERM_CONFIG: u64 = 174;
const TERM_STATUS: u64 = 175;
const TERM_RECONFIGURE: u64 = 176;
const TERM_REBALANCE: u64 = 177;
const TERM_GRANT: u64 = 188;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RethinkDbFirewallConfig {
    pub policy: RethinkDbPolicy,
    pub max_rows_per_query: usize,
    pub max_json_depth: usize,
    pub canary_tokens: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RethinkDbFirewallTelemetry {
    pub allowed_queries: Vec<String>,
    pub blocked_queries: Vec<(String, String)>,
    pub handshake_downgrade_blocks: usize,
    pub canary_trips: usize,
    pub row_cap_trips: usize,
    #[serde(default)]
    pub tls_upgraded_connections: usize,
}

/// RethinkDB `V1_0` (`0x34c2bdc3`) ReQL JSON AST wire firewall, reactive `.changes()` policy
/// gate, `r.js()` / `r.http()` / `r.db("rethinkdb")` / DDL blocker, and `CANARY_SECRET_*` tripwire.
#[derive(Clone)]
pub struct RethinkDbWireFirewall {
    config: RethinkDbFirewallConfig,
    upstream_addr: String,
    upstream_tls: Option<DbUpstreamTlsConfig>,
    pub telemetry: Arc<Mutex<RethinkDbFirewallTelemetry>>,
}

impl RethinkDbWireFirewall {
    pub fn new(config: RethinkDbFirewallConfig, upstream_addr: impl Into<String>) -> Self {
        Self {
            config,
            upstream_addr: upstream_addr.into(),
            upstream_tls: None,
            telemetry: Arc::new(Mutex::new(RethinkDbFirewallTelemetry::default())),
        }
    }

    pub fn with_upstream_tls(mut self, tls: DbUpstreamTlsConfig) -> Self {
        self.upstream_tls = Some(tls);
        self
    }

    /// Validates a serialized ReQL client JSON payload (`[query_type, term, optargs]`) strictly
    /// before forwarding to RethinkDB. Returns a normalized structural fingerprint on `START`.
    pub fn inspect_client_query(
        &self,
        raw_json: &[u8],
        token: u64,
        approved_tokens: &HashSet<u64>,
    ) -> Result<(u64, String), String> {
        let val = parse_strict_json_bytes(raw_json).map_err(|_| {
            "ReQL payload failed strict RFC 8259 / duplicate-key / __proto__ JSON validation"
                .to_string()
        })?;
        if json_nesting_depth(&val) > self.config.max_json_depth {
            return Err(format!(
                "ReQL AST nesting depth exceeds max_json_depth ({})",
                self.config.max_json_depth
            ));
        }

        let Some(arr) = val.as_array() else {
            return Err("ReQL wire frame must be a JSON array".into());
        };
        let Some(qtype) = arr.first().and_then(Value::as_u64) else {
            return Err("ReQL wire frame missing integer QueryType".into());
        };

        match qtype {
            REQL_QUERY_START => {
                let Some(term) = arr.get(1) else {
                    return Err("ReQL START query missing AST term".into());
                };
                let mut tables = Vec::new();
                let mut saw_changes = false;
                inspect_reql_node(
                    term,
                    &self.config.policy,
                    &mut tables,
                    &mut saw_changes,
                )?;
                if let Some(optargs) = arr.get(2) {
                    inspect_reql_node(
                        optargs,
                        &self.config.policy,
                        &mut tables,
                        &mut saw_changes,
                    )?;
                }
                if self.config.policy.enforce_table_allowlist && tables.is_empty() {
                    return Err(
                        "ReQL query does not reference any allowlisted r.table(...) target".into(),
                    );
                }
                let kind = if saw_changes { "CHANGES" } else { "QUERY" };
                let fp = format!("REQL:{kind}:[{}]", tables.join(","));
                Ok((qtype, fp))
            }
            REQL_QUERY_CONTINUE | REQL_QUERY_STOP => {
                if !approved_tokens.contains(&token) {
                    return Err(format!(
                        "ReQL CONTINUE/STOP on unapproved cursor token {token} blocked"
                    ));
                }
                Ok((qtype, format!("REQL:CURSOR_OP:{qtype}")))
            }
            REQL_QUERY_NOREPLY_WAIT | REQL_QUERY_SERVER_INFO => {
                Ok((qtype, format!("REQL:META:{qtype}")))
            }
            other => Err(format!("unknown RethinkDB QueryType {other} blocked")),
        }
    }

    /// Spawns the RethinkDB `V1_0` wire-protocol firewall on TCP `bind_addr` (e.g. `"127.0.0.1:0"`).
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

    /// Spawns the RethinkDB `V1_0` wire-protocol firewall on an `AF_UNIX` domain socket (`0600`)
    /// inside `ipc_dir` so airgapped `CLONE_NEWNET` workloads can query RethinkDB & subscribe to
    /// `.changes()` reactive streams with zero network interfaces inside the sandbox.
    pub fn spawn_unix(self, socket_path: PathBuf) -> anyhow::Result<()> {
        let _ = std::fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path).with_context(|| {
            format!(
                "failed binding RethinkDB AF_UNIX firewall socket {}",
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
        let (mut c_rd, mut c_wr) = tokio::io::split(client);

        // 1. Verify RethinkDB V1_0 (0x34c2bdc3 SCRAM-SHA-256) magic before dialing or relaying.
        let mut magic_buf = [0u8; 4];
        c_rd.read_exact(&mut magic_buf).await?;
        let magic = u32::from_le_bytes(magic_buf);
        if magic != RETHINKDB_V1_0_MAGIC {
            self.telemetry.lock().expect("lock").handshake_downgrade_blocks += 1;
            let _ = c_wr
                .write_all(
                    b"ERROR: adamant-capsule requires RethinkDB V1_0 (0x34c2bdc3 SCRAM-SHA-256) protocol\0",
                )
                .await;
            let _ = c_wr.shutdown().await;
            return Ok(());
        }

        let raw_upstream = TcpStream::connect(&self.upstream_addr)
            .await
            .context("connect upstream rethinkdb")?;
        let mut upstream = if let Some(ref tls_cfg) = self.upstream_tls {
            match tls_cfg.upgrade_tcp(raw_upstream).await {
                Ok(tls_stream) => {
                    self.telemetry
                        .lock()
                        .expect("lock")
                        .tls_upgraded_connections += 1;
                    MaybeTlsDbStream::Tls(Box::new(tls_stream))
                }
                Err(err) => {
                    self.telemetry.lock().expect("lock").handshake_downgrade_blocks += 1;
                    let _ = c_wr
                        .write_all(
                            b"ERROR: adamant-capsule RethinkDB TLS 1.3 / mTLS handshake failed\0",
                        )
                        .await;
                    let _ = c_wr.shutdown().await;
                    return Err(err);
                }
            }
        } else {
            MaybeTlsDbStream::Plain(raw_upstream)
        };
        upstream.write_all(&magic_buf).await?;
        upstream.flush().await?;

        // 2. Relay V1_0 5-step NUL-terminated JSON SCRAM-SHA-256 handshake:
        //    S1 (server info) -> C1 (client first) -> S2 (server challenge) -> C2 (client proof) -> S3 (server final)
        if !relay_handshake_server_msg(&mut upstream, &mut c_wr).await? {
            return Ok(());
        }
        relay_handshake_client_msg(&mut c_rd, &mut upstream).await?;
        if !relay_handshake_server_msg(&mut upstream, &mut c_wr).await? {
            return Ok(());
        }
        relay_handshake_client_msg(&mut c_rd, &mut upstream).await?;
        if !relay_handshake_server_msg(&mut upstream, &mut c_wr).await? {
            return Ok(());
        }

        // 3. Framed `[token: u64 LE][len: u32 LE][json_bytes]` ReQL AST & Response/Changefeed Firewall Loop
        let (mut u_rd, mut u_wr) = tokio::io::split(upstream);
        let mut approved_tokens: HashSet<u64> = HashSet::new();

        loop {
            tokio::select! {
                c_frame = read_reql_frame(&mut c_rd) => {
                    let Ok((token, payload)) = c_frame else {
                        break;
                    };
                    match self.inspect_client_query(&payload, token, &approved_tokens) {
                        Ok((qtype, fp)) => {
                            if qtype == REQL_QUERY_START {
                                approved_tokens.insert(token);
                                self.telemetry.lock().expect("lock").allowed_queries.push(fp);
                            } else if qtype == REQL_QUERY_STOP {
                                approved_tokens.remove(&token);
                            }
                            write_reql_frame(&mut u_wr, token, &payload).await?;
                        }
                        Err(reason) => {
                            let preview = String::from_utf8_lossy(&payload)
                                .chars()
                                .take(160)
                                .collect::<String>();
                            self.telemetry
                                .lock()
                                .expect("lock")
                                .blocked_queries
                                .push((preview, reason.clone()));
                            write_reql_error_frame(
                                &mut c_wr,
                                token,
                                &format!("adamant-capsule RethinkDB ReQL firewall blocked query: {reason}"),
                            )
                            .await?;
                        }
                    }
                }

                u_frame = read_reql_frame(&mut u_rd) => {
                    let Ok((token, payload)) = u_frame else {
                        break;
                    };

                    // 1. Canary honeytoken scan across documents & live `.changes()` changefeed frames
                    if !self.config.canary_tokens.is_empty() {
                        let lossy = String::from_utf8_lossy(&payload);
                        if self.config.canary_tokens.iter().any(|tok| lossy.contains(tok)) {
                            self.telemetry.lock().expect("lock").canary_trips += 1;
                            let _ = write_reql_error_frame(
                                &mut c_wr,
                                token,
                                "adamant-capsule RethinkDB canary tripwire triggered: connection severed",
                            )
                            .await;
                            let _ = c_wr.shutdown().await;
                            break;
                        }
                    }

                    // 2. Batch row-count cap & cursor lifecycle tracking
                    if let Ok(resp_json) = serde_json::from_slice::<Value>(&payload) {
                        let rtype = resp_json.get("t").and_then(Value::as_u64).unwrap_or(0);
                        if let Some(rows) = resp_json.get("r").and_then(Value::as_array)
                            && rows.len() > self.config.max_rows_per_query
                        {
                            self.telemetry.lock().expect("lock").row_cap_trips += 1;
                            let _ = write_reql_error_frame(
                                &mut c_wr,
                                token,
                                "adamant-capsule RethinkDB firewall halted response: max_rows_per_query budget exceeded",
                            )
                            .await;
                            let _ = c_wr.shutdown().await;
                            break;
                        }
                        if rtype != REQL_RESP_SUCCESS_PARTIAL {
                            approved_tokens.remove(&token);
                        }
                        if rtype == REQL_RESP_SUCCESS_ATOM || rtype == REQL_RESP_SUCCESS_SEQUENCE {
                            // Completed single/sequence response cleanly
                        }
                    }

                    write_reql_frame(&mut c_wr, token, &payload).await?;
                }
            }
        }

        Ok(())
    }
}

fn inspect_reql_node(
    node: &Value,
    policy: &RethinkDbPolicy,
    tables_out: &mut Vec<String>,
    saw_changes: &mut bool,
) -> Result<(), String> {
    match node {
        Value::Array(arr) => {
            // In ReQL JSON serialization, an AST term is `[term_type_int, [args...], {optargs...}]`
            // while literal arrays inside ReQL are `[2, [elem1, elem2, ...]]` (`MAKE_ARRAY = 2`).
            if let Some(term_id) = arr.first().and_then(Value::as_u64)
                && (arr.len() == 1
                    || arr.get(1).is_some_and(Value::is_array)
                    || arr.get(2).is_some_and(Value::is_object))
            {
                check_reql_term(term_id, arr.get(1), arr.get(2), policy, tables_out, saw_changes)?;
            } else {
                for item in arr {
                    inspect_reql_node(item, policy, tables_out, saw_changes)?;
                }
            }
        }
        Value::Object(map) => {
            for val in map.values() {
                inspect_reql_node(val, policy, tables_out, saw_changes)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn check_reql_term(
    term_id: u64,
    args_val: Option<&Value>,
    optargs_val: Option<&Value>,
    policy: &RethinkDbPolicy,
    tables_out: &mut Vec<String>,
    saw_changes: &mut bool,
) -> Result<(), String> {
    match term_id {
        TERM_JAVASCRIPT => {
            return Err("r.js() server-side JavaScript execution (TermType 11) is prohibited".into());
        }
        TERM_HTTP => {
            return Err("r.http() database-side outbound HTTP/SSRF (TermType 153) is prohibited".into());
        }
        TERM_DB_CREATE
        | TERM_DB_DROP
        | TERM_DB_LIST
        | TERM_TABLE_CREATE
        | TERM_TABLE_DROP
        | TERM_TABLE_LIST
        | TERM_INDEX_CREATE
        | TERM_INDEX_DROP
        | TERM_CONFIG
        | TERM_STATUS
        | TERM_RECONFIGURE
        | TERM_REBALANCE
        | TERM_GRANT => {
            return Err(format!(
                "destructive or administrative RethinkDB DDL/cluster TermType {term_id} is prohibited"
            ));
        }
        TERM_DB => {
            let db_name = args_val
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_str)
                .ok_or_else(|| "r.db(...) requires a static string database name".to_string())?;
            if db_name.eq_ignore_ascii_case("rethinkdb") {
                return Err(
                    "access to RethinkDB internal 'rethinkdb' system catalog database is prohibited"
                        .into(),
                );
            }
        }
        TERM_TABLE => {
            let args = args_val
                .and_then(Value::as_array)
                .ok_or_else(|| "r.table(...) missing argument array".to_string())?;
            // `r.table("t")` -> args = ["t"]; `r.db("d").table("t")` -> args = [[14, ["d"]], "t"]
            let tbl_name = match args.as_slice() {
                [Value::String(t), ..] => t.as_str(),
                [db_expr, Value::String(t), ..] => {
                    inspect_reql_node(db_expr, policy, tables_out, saw_changes)?;
                    t.as_str()
                }
                _ => {
                    return Err(
                        "r.table(...) requires a static string table name (dynamic table injection blocked)"
                            .into(),
                    );
                }
            };
            if policy.enforce_table_allowlist
                && !policy.allowed_tables.iter().any(|allowed| allowed == tbl_name)
            {
                return Err(format!(
                    "RethinkDB table '{tbl_name}' is not in adamant.toml [rethinkdb_policy.allowed_tables]"
                ));
            }
            if !tables_out.iter().any(|t| t == tbl_name) {
                tables_out.push(tbl_name.to_string());
            }
        }
        TERM_CHANGES => {
            if !policy.allow_changefeeds {
                return Err(
                    "RethinkDB .changes() reactive stream blocked by [rethinkdb_policy.allow_changefeeds = false]"
                        .into(),
                );
            }
            *saw_changes = true;
        }
        _ => {}
    }

    if let Some(args) = args_val.and_then(Value::as_array) {
        for arg in args {
            inspect_reql_node(arg, policy, tables_out, saw_changes)?;
        }
    }
    if let Some(opts) = optargs_val {
        inspect_reql_node(opts, policy, tables_out, saw_changes)?;
    }
    Ok(())
}

async fn read_nul_json<R: AsyncRead + Unpin>(r: &mut R) -> anyhow::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        r.read_exact(&mut byte).await?;
        if byte[0] == 0 {
            break;
        }
        buf.push(byte[0]);
        if buf.len() > MAX_HANDSHAKE_JSON_BYTES {
            anyhow::bail!("RethinkDB handshake JSON exceeded 8 KiB ceiling");
        }
    }
    Ok(buf)
}

async fn relay_handshake_server_msg<R, W>(u_rd: &mut R, c_wr: &mut W) -> anyhow::Result<bool>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let raw = read_nul_json(u_rd).await?;
    let mut out = Vec::with_capacity(raw.len() + 1);
    out.extend_from_slice(&raw);
    out.push(0);
    c_wr.write_all(&out).await?;
    c_wr.flush().await?;
    let ok = serde_json::from_slice::<Value>(&raw)
        .ok()
        .and_then(|v| v.get("success").and_then(Value::as_bool))
        .unwrap_or(false);
    Ok(ok)
}

async fn relay_handshake_client_msg<R, W>(c_rd: &mut R, u_wr: &mut W) -> anyhow::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let raw = read_nul_json(c_rd).await?;
    let mut out = Vec::with_capacity(raw.len() + 1);
    out.extend_from_slice(&raw);
    out.push(0);
    u_wr.write_all(&out).await?;
    u_wr.flush().await?;
    Ok(())
}

async fn read_reql_frame<R: AsyncRead + Unpin>(r: &mut R) -> anyhow::Result<(u64, Vec<u8>)> {
    let mut hdr = [0u8; 12];
    r.read_exact(&mut hdr).await?;
    let token = u64::from_le_bytes([
        hdr[0], hdr[1], hdr[2], hdr[3], hdr[4], hdr[5], hdr[6], hdr[7],
    ]);
    let len = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
    if len > MAX_REQL_FRAME_BYTES {
        anyhow::bail!("ReQL frame size {len} exceeds 4 MiB maximum");
    }
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload).await?;
    Ok((token, payload))
}

async fn write_reql_frame<W: AsyncWrite + Unpin>(
    w: &mut W,
    token: u64,
    payload: &[u8],
) -> anyhow::Result<()> {
    let mut frame = Vec::with_capacity(12 + payload.len());
    frame.extend_from_slice(&token.to_le_bytes());
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(payload);
    w.write_all(&frame).await?;
    w.flush().await?;
    Ok(())
}

async fn write_reql_error_frame<W: AsyncWrite + Unpin>(
    w: &mut W,
    token: u64,
    message: &str,
) -> anyhow::Result<()> {
    let err_json = serde_json::to_vec(&json!({
        "t": REQL_RESP_RUNTIME_ERROR,
        "r": [message],
        "b": []
    }))?;
    write_reql_frame(w, token, &err_json).await
}
