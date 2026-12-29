#![forbid(unsafe_code)]

use anyhow::Context;
use clap::{Parser, Subcommand};
use adamant_capsule::{
    AllOrNothingStackCheck, AmqpFirewallConfig, AmqpWireFirewall, CagePolicy, CapsuleGateConfig,
    CapsuleOpsMetrics, CapsuleRuntimeExtensions, DbUpstreamTlsConfig, DomainEgressProxy,
    DynamicCallerTrustStore, EgressPhantomCredential, EncryptedVaultMountSpec,
    EncryptedVaultSupervisorHandle, MariaDbWireFirewall, PgWireFirewall, RedisFirewallConfig,
    RedisWireFirewall, RethinkDbFirewallConfig, RethinkDbWireFirewall, S3GatewayConfig,
    S3WireGateway, SqlFirewallConfig, SqlFirewallTelemetry, acquire_exclusive_capsule_dir_lock,
    apply_current_process_kernel_cage_with_vault, build_hardened_env, derive_vault_master_key,
    harden_process_memory_and_umask, prepare_vault_handshake_listener,
    run_capsule_preflight_self_audit, scrub_log_line, spawn_capsule_http_gate_with_extensions,
    spawn_ops_metrics_listener, verify_all_or_nothing_stack_invariants, wait_for_upstream_ready,
    write_combined_egress_ca_bundle,
};
use adamant_protocol::{
    OpenApiSpec, RabbitMqPolicy, RedisPolicy, RethinkDbPolicy, S3Policy, SecurityManifest,
    ZeroizedSecretKey32, decode_32_hex, derive_dbms_column_key, generate_nonce_hex,
};
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Command, Stdio};

#[derive(Debug, Parser)]
#[command(
    name = "adamant-capsule",
    about = "Zero-trust Linux application sandbox, SQL AST wire firewall, domain egress proxy & PKI/AEAD HTTP gate"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Wrap and supervise an application under adamant.toml
    Run(Box<RunArgs>),

    /// Internal single-threaded entry point that enters CLONE_NEWUSER|CLONE_NEWNET|CLONE_NEWNS + Landlock before spawning target
    #[command(hide = true)]
    JailExec {
        #[arg(long)]
        policy_json: String,
        #[arg(long)]
        env_json: String,
        #[arg(long)]
        vault_spec_json: Option<String>,
        #[arg(last = true, required = true)]
        app_cmd: Vec<String>,
    },
}

#[derive(Debug, clap::Args)]
struct RunArgs {
    #[arg(short, long)]
    manifest: PathBuf,
    #[arg(long, default_value = "127.0.0.1:8443")]
    listen: String,
    #[arg(long)]
    upstream_url: String,
    #[arg(long)]
    upstream_postgres: Option<String>,
    /// External MariaDB / MySQL upstream (`host:3306`) inspected via MariaDbWireFirewall (`MySqlDialect` AST allowlist + `0xFB LOCAL INFILE` block + canary tripwire)
    #[arg(long)]
    upstream_mariadb: Option<String>,
    /// External RethinkDB / NoSQL upstream (`host:28015`) inspected via RethinkDbWireFirewall (`V1_0` ReQL AST allowlist + `r.js()`/`r.http()`/DDL block + changefeed DLP)
    #[arg(long)]
    upstream_rethinkdb: Option<String>,
    /// External Redis / Valkey upstream (`host:6379` or `rediss://host:6379`) inspected via RedisWireFirewall (RESP allowlist + key_prefix lock + supervisor AUTH)
    #[arg(long)]
    upstream_redis: Option<String>,
    /// External RabbitMQ upstream (`host:5672` or `amqps://host:5671`) inspected via AmqpWireFirewall (vhost/exchange/queue lock + wildcard block + supervisor SASL)
    #[arg(long)]
    upstream_rabbitmq: Option<String>,
    /// External S3-compatible object storage endpoint (`https://s3.us-east-1.amazonaws.com` or R2/MinIO URL) proxied via S3WireGateway (supervisor SigV4 + client-side AEAD)
    #[arg(long)]
    upstream_s3: Option<String>,
    /// Share nonce anti-replay, Idempotency-Key, and BOLA state across horizontal multi-replica clusters via --upstream-redis
    #[arg(long, default_value_t = false)]
    cluster_state_redis: bool,
    /// Optional hot-reloadable TOML file of dynamic caller Ed25519 identities and revoked_key_ids (reloaded automatically on SIGHUP)
    #[arg(long)]
    trusted_callers_file: Option<PathBuf>,
    /// Optional local-only Prometheus metrics listener address (e.g. 127.0.0.1:9464) isolated from the public API port
    #[arg(long)]
    ops_metrics_listen: Option<String>,
    /// Path to 0600 TOML secrets file (`server_ed25519_signing_key_hex`, `server_x25519_secret_key_hex`)
    /// so private keys NEVER appear in `/proc/<pid>/cmdline` (`ps aux`).
    #[arg(long)]
    secrets_file: Option<PathBuf>,
    #[arg(long)]
    server_signing_key_hex: Option<String>,
    #[arg(long)]
    server_x25519_secret_hex: Option<String>,
    #[arg(long)]
    read_only_dir: Vec<PathBuf>,
    #[arg(long)]
    read_write_dir: Vec<PathBuf>,
    /// Disable CLONE_NEWNET when app binds host loopback directly in local dev mode
    #[arg(long, default_value_t = false)]
    share_host_loopback: bool,
    /// Optional fail-to-start live 127-check pre-flight self-audit threshold (0..=100, e.g. --self-audit-min-score 100).
    /// Disabled by default so production boots shield the workload at runtime without writing synthetic test probes;
    /// when set, adamant-capsule audits the jailed workload on an ephemeral gate BEFORE opening --listen and aborts startup if below threshold.
    #[arg(long)]
    self_audit_min_score: Option<u32>,
    /// Optional directory to write the 7-artifact pre-flight self-audit report bundle when --self-audit-min-score is used
    #[arg(long)]
    self_audit_report_dir: Option<PathBuf>,
    /// Optional brownfield in-process SQL metacharacter shield for unpatched apps with embedded DBs (e.g. SQLite) lacking a TCP DB wire
    #[arg(long, default_value_t = false)]
    shield_inprocess_sql: bool,
    /// Optional ChaCha20-Poly1305 encrypted state vault file on disk (e.g. /var/lib/app/state.vault.enc).
    /// Mounts a private CLONE_NEWNS RAM tmpfs over --read-write-dir (invisible to host processes) and atomically seals state to disk.
    #[arg(long)]
    encrypted_state_vault: Option<PathBuf>,
    /// RAM quota in MiB for the private CLONE_NEWNS tmpfs when --encrypted-state-vault is enabled
    #[arg(long, default_value_t = 64)]
    encrypted_vault_size_mb: usize,
    /// Upstream DBMS TLS 1.3 SNI server name (enables mandatory TLS 1.3 on PostgreSQL, MariaDB, and RethinkDB wire firewalls)
    #[arg(long)]
    upstream_db_tls_server_name: Option<String>,
    /// Optional custom PEM Root CA certificate bundle verifying upstream PostgreSQL / MariaDB / RethinkDB TLS 1.3 server certificates
    #[arg(long)]
    upstream_db_ca_cert: Option<PathBuf>,
    /// Optional PEM client certificate chain for Mutual TLS (mTLS) authentication to upstream PostgreSQL / MariaDB / RethinkDB
    #[arg(long)]
    upstream_db_mtls_cert: Option<PathBuf>,
    /// Optional PEM client private key for Mutual TLS (mTLS) authentication to upstream PostgreSQL / MariaDB / RethinkDB
    #[arg(long)]
    upstream_db_mtls_key: Option<PathBuf>,
    /// Fail-closed full-stack invariant gate requiring Hybrid PQ (ML-KEM-768 + ML-DSA-65), OpenAPI SHA-256, 0600 --secrets-file, DBMS TLS 1.3 + mTLS, DBMS column AEAD, and encrypted local disk vault
    #[arg(long, default_value_t = false)]
    all_or_nothing: bool,
    #[arg(last = true, required = true)]
    app_cmd: Vec<String>,
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::JailExec {
            policy_json,
            env_json,
            vault_spec_json,
            app_cmd,
        } => {
            // Invariant: Must remain single-threaded before unshare(CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWNS).
            let policy: CagePolicy = serde_json::from_str(&policy_json)?;
            let env_map: std::collections::BTreeMap<String, String> =
                serde_json::from_str(&env_json)?;
            let vault_spec: Option<EncryptedVaultMountSpec> = vault_spec_json
                .as_deref()
                .map(serde_json::from_str)
                .transpose()?;

            apply_current_process_kernel_cage_with_vault(&policy, vault_spec.as_ref())?;

            let (program, args) = app_cmd
                .split_first()
                .context("app_cmd must contain executable path")?;
            use std::os::unix::process::CommandExt;
            let err = Command::new(program)
                .args(args)
                .env_clear()
                .envs(&env_map)
                .exec();
            Err(err).with_context(|| format!("failed to exec caged command '{program}'"))
        }

        Commands::Run(run_args) => {
            harden_process_memory_and_umask()?;
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            rt.block_on(run_supervisor(*run_args))
        }
    }
}

async fn run_supervisor(args: RunArgs) -> anyhow::Result<()> {
    #[derive(Default, serde::Deserialize)]
    struct DiskServerSecrets {
        server_ed25519_signing_key_hex: String,
        server_x25519_secret_key_hex: String,
        #[serde(default)]
        previous_server_x25519_secret_key_hex: Option<String>,
        #[serde(default)]
        server_mlkem768_secret_key_b64: Option<String>,
        #[serde(default)]
        server_mldsa65_signing_key_b64: Option<String>,
        #[serde(default)]
        dbms_column_key_hex: Option<String>,
        #[serde(default)]
        storage_vault_key_hex: Option<String>,
        #[serde(default)]
        cluster_handle_secret_hex: Option<String>,
        #[serde(default)]
        redis_username: Option<String>,
        #[serde(default)]
        redis_password: Option<String>,
        #[serde(default)]
        rabbitmq_username: Option<String>,
        #[serde(default)]
        rabbitmq_password: Option<String>,
        #[serde(default)]
        s3_access_key_id: Option<String>,
        #[serde(default)]
        s3_secret_access_key: Option<String>,
        #[serde(default)]
        s3_session_token: Option<String>,
        #[serde(default)]
        webhook_secrets: std::collections::BTreeMap<String, String>,
        #[serde(default)]
        egress_phantom_credentials: Vec<EgressPhantomCredential>,
    }

    let RunArgs {
        manifest: manifest_path,
        listen,
        upstream_url,
        upstream_postgres,
        upstream_mariadb,
        upstream_rethinkdb,
        upstream_redis,
        upstream_rabbitmq,
        upstream_s3,
        cluster_state_redis,
        trusted_callers_file,
        ops_metrics_listen,
        secrets_file,
        server_signing_key_hex,
        server_x25519_secret_hex,
        read_only_dir,
        read_write_dir,
        share_host_loopback,
        self_audit_min_score,
        self_audit_report_dir,
        shield_inprocess_sql,
        encrypted_state_vault,
        encrypted_vault_size_mb,
        upstream_db_tls_server_name,
        upstream_db_ca_cert,
        upstream_db_mtls_cert,
        upstream_db_mtls_key,
        all_or_nothing,
        app_cmd,
    } = args;

    let loaded_from_secrets_file = secrets_file.is_some();

    let disk_secrets = if let Some(sf) = secrets_file {
        let raw = std::fs::read_to_string(&sf)
            .with_context(|| format!("failed reading --secrets-file {}", sf.display()))?;
        toml::from_str::<DiskServerSecrets>(&raw)
            .with_context(|| format!("invalid TOML in --secrets-file {}", sf.display()))?
    } else {
        DiskServerSecrets {
            server_ed25519_signing_key_hex: server_signing_key_hex.context(
                "pass --secrets-file <server-secrets.toml> (recommended) or --server-signing-key-hex",
            )?,
            server_x25519_secret_key_hex: server_x25519_secret_hex.context(
                "pass --secrets-file <server-secrets.toml> (recommended) or --server-x25519-secret-hex",
            )?,
            ..Default::default()
        }
    };
    let resolved_signing_hex = disk_secrets.server_ed25519_signing_key_hex.clone();
    let resolved_x25519_hex = disk_secrets.server_x25519_secret_key_hex.clone();
    let explicit_vault_key_hex = disk_secrets.storage_vault_key_hex.clone();

    let mut manifest = SecurityManifest::from_file(&manifest_path)?;
    if shield_inprocess_sql {
        manifest.sql_policy.shield_inprocess_sql = true;
    }
    let manifest_dir = manifest_path
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."));
    let openapi = OpenApiSpec::from_file(manifest_dir.join(&manifest.app.openapi_path))?;

    let db_upstream_tls = if let Some(ref sni) = upstream_db_tls_server_name {
        let mut tls = DbUpstreamTlsConfig::new(sni.clone());
        if let Some(ref ca_path) = upstream_db_ca_cert {
            let ca_pem = std::fs::read(ca_path).with_context(|| {
                format!("failed reading --upstream-db-ca-cert {}", ca_path.display())
            })?;
            tls = tls.with_root_ca_pem(&ca_pem)?;
        }
        match (&upstream_db_mtls_cert, &upstream_db_mtls_key) {
            (Some(cert_p), Some(key_p)) => {
                let cert_pem = std::fs::read(cert_p).with_context(|| {
                    format!("failed reading --upstream-db-mtls-cert {}", cert_p.display())
                })?;
                let key_pem = std::fs::read(key_p).with_context(|| {
                    format!("failed reading --upstream-db-mtls-key {}", key_p.display())
                })?;
                tls = tls.with_mtls_client_pem(&cert_pem, &key_pem)?;
            }
            (None, None) => {}
            _ => anyhow::bail!(
                "both --upstream-db-mtls-cert and --upstream-db-mtls-key must be provided together"
            ),
        }
        let _ = tls.build_tls13_connector()?;
        Some(tls)
    } else {
        None
    };

    let dbms_column_key = if let Some(ref hex_str) = disk_secrets.dbms_column_key_hex {
        Some(
            ZeroizedSecretKey32::from_hex(hex_str)
                .context("invalid 32-byte hex in dbms_column_key_hex")?,
        )
    } else if manifest.storage_encryption.is_some() {
        let seed_hex = explicit_vault_key_hex
            .as_deref()
            .unwrap_or(&resolved_x25519_hex);
        let seed = ZeroizedSecretKey32::from_hex(seed_hex)
            .context("invalid 32-byte hex seed for DBMS column key derivation")?;
        Some(derive_dbms_column_key(seed.as_bytes(), &manifest.app.name)?)
    } else {
        None
    };

    if all_or_nothing {
        verify_all_or_nothing_stack_invariants(&AllOrNothingStackCheck {
            manifest: &manifest,
            loaded_from_secrets_file,
            has_server_mlkem768_secret: disk_secrets.server_mlkem768_secret_key_b64.is_some(),
            has_server_mldsa65_signing: disk_secrets.server_mldsa65_signing_key_b64.is_some(),
            has_dbms_column_key: dbms_column_key.is_some(),
            has_external_sql_or_nosql_db: upstream_postgres.is_some()
                || upstream_mariadb.is_some()
                || upstream_rethinkdb.is_some(),
            has_upstream_rethinkdb: upstream_rethinkdb.is_some(),
            db_upstream_tls: db_upstream_tls.as_ref(),
            has_read_write_dirs: !read_write_dir.is_empty(),
            has_encrypted_state_vault: encrypted_state_vault.is_some(),
        })?;
    }

    let ipc_dir = std::env::temp_dir().join(format!("adamant-capsule-ipc-{}", std::process::id()));
    let _ipc_lock = acquire_exclusive_capsule_dir_lock(&ipc_dir)?;
    let egress_unix_sock = ipc_dir.join("egress.sock");
    let egress_ca_bundle = ipc_dir.join("egress-ca-bundle.pem");

    let egress_proxy = DomainEgressProxy::new(manifest.egress_policy.clone(), false)
        .with_phantom_credentials(disk_secrets.egress_phantom_credentials.clone());
    let egress_ca_pem = egress_proxy.ephemeral_ca_cert_pem().to_string();
    let egress_addr = egress_proxy.clone().spawn("127.0.0.1:0").await?;
    egress_proxy.clone().spawn_unix(egress_unix_sock.clone())?;

    let shared_sql_telemetry = std::sync::Arc::new(std::sync::Mutex::new(SqlFirewallTelemetry::default()));
    let base_sql_fw_cfg = SqlFirewallConfig {
        policy: manifest.sql_policy.clone(),
        reject_inline_literals: true,
        max_rows_per_query: manifest.budgets.max_page_limit,
        canary_tokens: vec!["CANARY_SECRET_".into()],
    };

    let (mut sql_fw, pg_port) = if let Some(pg_up) = upstream_postgres {
        let mut fw = PgWireFirewall::with_shared_telemetry(
            base_sql_fw_cfg.clone(),
            pg_up,
            std::sync::Arc::clone(&shared_sql_telemetry),
        );
        if let Some(ref tls) = db_upstream_tls {
            fw = fw.with_upstream_tls(tls.clone());
        }
        let addr = fw.clone().spawn("127.0.0.1:0").await?;
        (Some(fw), Some(addr.port()))
    } else {
        (None, None)
    };

    let mariadb_endpoints = if let Some(mdb_up) = upstream_mariadb {
        let mdb_sock = ipc_dir.join("mariadb.sock");
        let mut mdb_fw = MariaDbWireFirewall::with_shared_telemetry(
            base_sql_fw_cfg.clone(),
            mdb_up,
            std::sync::Arc::clone(&shared_sql_telemetry),
        );
        if let Some(ref tls) = db_upstream_tls {
            mdb_fw = mdb_fw.with_upstream_tls(tls.clone());
        }
        let addr = mdb_fw.clone().spawn("127.0.0.1:0").await?;
        mdb_fw.spawn_unix(mdb_sock.clone())?;
        if sql_fw.is_none() {
            sql_fw = Some(PgWireFirewall::with_shared_telemetry(
                base_sql_fw_cfg,
                "127.0.0.1:9",
                std::sync::Arc::clone(&shared_sql_telemetry),
            ));
        }
        Some((addr.port(), mdb_sock))
    } else {
        None
    };

    let (rethinkdb_endpoints, rethinkdb_fw_opt) = if let Some(rdb_up) = upstream_rethinkdb {
        let rdb_sock = ipc_dir.join("rethinkdb.sock");
        let rdb_policy = manifest.rethinkdb_policy.clone().unwrap_or(RethinkDbPolicy {
            enforce_table_allowlist: false,
            allowed_tables: Vec::new(),
            allow_changefeeds: true,
        });
        let mut rdb_fw = RethinkDbWireFirewall::new(
            RethinkDbFirewallConfig {
                policy: rdb_policy,
                max_rows_per_query: manifest.budgets.max_page_limit,
                max_json_depth: manifest.budgets.max_json_depth,
                canary_tokens: vec!["CANARY_SECRET_".into()],
            },
            rdb_up,
        );
        if let Some(ref tls) = db_upstream_tls {
            rdb_fw = rdb_fw.with_upstream_tls(tls.clone());
        }
        let addr = rdb_fw.clone().spawn("127.0.0.1:0").await?;
        rdb_fw.clone().spawn_unix(rdb_sock.clone())?;
        (Some((addr.port(), rdb_sock)), Some(rdb_fw))
    } else {
        (None, None)
    };

    let (redis_endpoints, redis_fw_opt) = if let Some(raw_redis) = upstream_redis {
        let redis_sock = ipc_dir.join("redis.sock");
        let (use_tls, clean_addr) = if let Some(rest) = raw_redis.strip_prefix("rediss://") {
            (true, rest.to_string())
        } else if let Some(rest) = raw_redis.strip_prefix("redis://") {
            (false, rest.to_string())
        } else {
            (false, raw_redis)
        };
        let r_policy = manifest.redis_policy.clone().unwrap_or(RedisPolicy {
            required_key_prefix: format!("{}:", manifest.app.name),
            allow_streams: true,
            allow_pubsub: true,
            max_frame_bytes: 262_144,
        });
        let r_fw = RedisWireFirewall::new(
            RedisFirewallConfig {
                policy: r_policy,
                auth_username: disk_secrets.redis_username.clone(),
                auth_password: disk_secrets.redis_password.clone(),
                canary_tokens: vec!["CANARY_SECRET_".into()],
                use_upstream_tls: use_tls,
                upstream_tls_server_name: None,
                extra_upstream_roots: Vec::new(),
            },
            clean_addr,
        );
        let addr = r_fw.clone().spawn("127.0.0.1:0").await?;
        r_fw.clone().spawn_unix(redis_sock.clone())?;
        (Some((addr.port(), redis_sock)), Some(r_fw))
    } else {
        (None, None)
    };

    let (rabbitmq_endpoints, rabbitmq_fw_opt) = if let Some(raw_amqp) = upstream_rabbitmq {
        let amqp_sock = ipc_dir.join("rabbitmq.sock");
        let (use_tls, clean_addr) = if let Some(rest) = raw_amqp.strip_prefix("amqps://") {
            (true, rest.to_string())
        } else if let Some(rest) = raw_amqp.strip_prefix("amqp://") {
            (false, rest.to_string())
        } else {
            (false, raw_amqp)
        };
        let mq_policy = manifest.rabbitmq_policy.clone().unwrap_or(RabbitMqPolicy {
            allowed_vhost: "/".into(),
            allowed_publish_exchanges: vec![format!("{}.events", manifest.app.name)],
            allowed_consume_queues: vec![format!("{}.jobs", manifest.app.name)],
            allow_wildcard_bindings: false,
            max_message_bytes: 262_144,
        });
        let mq_fw = AmqpWireFirewall::new(
            AmqpFirewallConfig {
                policy: mq_policy,
                sasl_username: disk_secrets.rabbitmq_username.clone(),
                sasl_password: disk_secrets.rabbitmq_password.clone(),
                canary_tokens: vec!["CANARY_SECRET_".into()],
                use_upstream_tls: use_tls,
                upstream_tls_server_name: None,
                extra_upstream_roots: Vec::new(),
            },
            clean_addr,
        );
        let addr = mq_fw.clone().spawn("127.0.0.1:0").await?;
        mq_fw.clone().spawn_unix(amqp_sock.clone())?;
        (Some((addr.port(), amqp_sock)), Some(mq_fw))
    } else {
        (None, None)
    };

    let (s3_endpoints, s3_gw_opt) = if let Some(s3_ep) = upstream_s3 {
        let s3_sock = ipc_dir.join("s3.sock");
        let s3_pol = manifest.s3_policy.clone().unwrap_or(S3Policy {
            region: "us-east-1".into(),
            allowed_bucket: format!("{}-bucket", manifest.app.name),
            allowed_prefixes: Vec::new(),
            encrypt_objects: true,
            max_object_bytes: 16 * 1024 * 1024,
        });
        let ak = disk_secrets
            .s3_access_key_id
            .clone()
            .context("--upstream-s3 requires s3_access_key_id in --secrets-file")?;
        let sk = disk_secrets
            .s3_secret_access_key
            .clone()
            .context("--upstream-s3 requires s3_secret_access_key in --secrets-file")?;
        let seed_hex = explicit_vault_key_hex
            .as_deref()
            .unwrap_or(&resolved_x25519_hex);
        let obj_key = S3GatewayConfig::derive_object_key_from_hex(seed_hex)?;
        let gw = S3WireGateway::new(S3GatewayConfig {
            policy: s3_pol,
            upstream_endpoint: s3_ep,
            access_key_id: ak,
            secret_access_key: sk,
            session_token: disk_secrets.s3_session_token.clone(),
            object_encryption_key: obj_key,
            allow_plaintext_loopback_upstream: manifest.app.allow_loopback_http_in_dev,
            pinned_upstream_addr: None,
            extra_upstream_roots: Vec::new(),
        });
        let addr = gw.clone().spawn("127.0.0.1:0").await?;
        gw.clone().spawn_unix(s3_sock.clone())?;
        (Some((addr.port(), s3_sock)), Some(gw))
    } else {
        (None, None)
    };

    let allowed_fs_prefixes: Vec<String> = read_write_dir
        .iter()
        .chain(read_only_dir.iter())
        .map(|p| p.to_string_lossy().to_string())
        .collect();

    let internal_token = format!("{}{}", generate_nonce_hex(), generate_nonce_hex());
    let upstream_unix_socket = upstream_url
        .strip_prefix("unix://")
        .map(PathBuf::from);

    let mut gate_cfg = CapsuleGateConfig {
        manifest: manifest.clone(),
        openapi,
        server_ed25519_signing_hex: resolved_signing_hex,
        server_x25519_secret_hex: resolved_x25519_secret_alias(&resolved_x25519_hex),
        upstream_base_url: upstream_url,
        upstream_unix_socket,
        internal_capability_token: Some(internal_token.clone()),
        allowed_fs_prefixes,
        egress_proxy: Some(egress_proxy),
        sql_firewall: sql_fw,
    };

    let executable = PathBuf::from(&app_cmd[0]);
    if let Some(expected_bin_sha) = &manifest.app.binary_sha256 {
        let bin_bytes = std::fs::read(&executable)
            .with_context(|| format!("failed reading binary {} for SHA-256 provenance verification", executable.display()))?;
        let actual_bin_sha = adamant_protocol::sha256_hex(&bin_bytes);
        if !actual_bin_sha.eq_ignore_ascii_case(expected_bin_sha) {
            anyhow::bail!(
                "Workload binary SHA-256 provenance mismatch on {}: expected {expected_bin_sha}, got {actual_bin_sha}",
                executable.display()
            );
        }
    }
    // Grant `ipc_dir` strictly READ-ONLY in Landlock so the jailed workload can read `egress-ca-bundle.pem`
    // and `connect()` to `egress.sock`, while Landlock blocks `unlink(egress.sock)` or overwriting the CA bundle.
    let mut ro_paths = read_only_dir;
    ro_paths.push(ipc_dir.clone());
    let policy = CagePolicy {
        runtime: manifest.app.runtime,
        allowed_executable: executable,
        read_only_paths: ro_paths,
        read_write_paths: read_write_dir,
        isolate_network_namespace: !share_host_loopback,
    };
    let mut env_map = build_hardened_env(
        manifest.app.runtime,
        Some(&egress_addr.to_string()),
        pg_port,
    );
    write_combined_egress_ca_bundle(&egress_ca_bundle, &egress_ca_pem, &mut env_map)?;
    env_map.insert(
        "ADAMANT_EGRESS_UNIX_SOCKET".into(),
        egress_unix_sock.to_string_lossy().into(),
    );
    if let Some((mdb_port, mdb_sock)) = mariadb_endpoints {
        let sock_str = mdb_sock.to_string_lossy().to_string();
        env_map.insert("MARIADB_HOST".into(), "127.0.0.1".into());
        env_map.insert("MARIADB_PORT".into(), mdb_port.to_string());
        env_map.insert("MYSQL_HOST".into(), "127.0.0.1".into());
        env_map.insert("MYSQL_TCP_PORT".into(), mdb_port.to_string());
        env_map.insert("MYSQL_UNIX_PORT".into(), sock_str.clone());
        env_map.insert("ADAMANT_MARIADB_UNIX_SOCKET".into(), sock_str);
    }
    if let Some((rdb_port, rdb_sock)) = rethinkdb_endpoints {
        env_map.insert("RETHINKDB_HOST".into(), "127.0.0.1".into());
        env_map.insert("RETHINKDB_PORT".into(), rdb_port.to_string());
        env_map.insert(
            "ADAMANT_RETHINKDB_UNIX_SOCKET".into(),
            rdb_sock.to_string_lossy().into(),
        );
    }
    if let Some((redis_port, redis_sock)) = redis_endpoints {
        env_map.insert("REDIS_HOST".into(), "127.0.0.1".into());
        env_map.insert("REDIS_PORT".into(), redis_port.to_string());
        env_map.insert(
            "REDIS_URL".into(),
            format!("redis://127.0.0.1:{redis_port}"),
        );
        env_map.insert(
            "ADAMANT_REDIS_UNIX_SOCKET".into(),
            redis_sock.to_string_lossy().into(),
        );
    }
    if let Some((mq_port, mq_sock)) = rabbitmq_endpoints {
        env_map.insert("RABBITMQ_HOST".into(), "127.0.0.1".into());
        env_map.insert("RABBITMQ_PORT".into(), mq_port.to_string());
        env_map.insert(
            "AMQP_URL".into(),
            format!("amqp://127.0.0.1:{mq_port}"),
        );
        env_map.insert(
            "ADAMANT_RABBITMQ_UNIX_SOCKET".into(),
            mq_sock.to_string_lossy().into(),
        );
    }
    if let Some((s3_port, s3_sock)) = s3_endpoints {
        env_map.insert(
            "AWS_ENDPOINT_URL_S3".into(),
            format!("http://127.0.0.1:{s3_port}"),
        );
        env_map.insert(
            "S3_ENDPOINT_URL".into(),
            format!("http://127.0.0.1:{s3_port}"),
        );
        env_map.insert(
            "ADAMANT_S3_UNIX_SOCKET".into(),
            s3_sock.to_string_lossy().into(),
        );
    }
    env_map.insert("ADAMANT_INTERNAL_TOKEN".into(), internal_token);
    env_map.insert(
        "ADAMANT_SUPERVISOR_PID".into(),
        std::process::id().to_string(),
    );

    let vault_setup = if let Some(vault_file) = encrypted_state_vault {
        let mount_dir = policy
            .read_write_paths
            .first()
            .cloned()
            .context("--encrypted-state-vault requires at least one --read-write-dir <DIR>")?;
        std::fs::create_dir_all(&mount_dir)?;
        let canon_mount = std::fs::canonicalize(&mount_dir)?;
        let vault_parent = vault_file
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        std::fs::create_dir_all(vault_parent)?;
        let canon_vault_parent = std::fs::canonicalize(vault_parent)?;
        anyhow::ensure!(
            !canon_vault_parent.starts_with(&canon_mount),
            "--encrypted-state-vault ({}) must reside outside --read-write-dir ({}) because --read-write-dir is over-mounted by a private RAM tmpfs",
            vault_file.display(),
            mount_dir.display()
        );
        let vault_key = derive_vault_master_key(
            explicit_vault_key_hex.as_deref(),
            &resolved_x25519_hex,
            &manifest.app.name,
        )?;
        let handshake_sock = ipc_dir.join("vault-handshake.sock");
        let listener = prepare_vault_handshake_listener(&handshake_sock)?;
        let spec = EncryptedVaultMountSpec {
            mount_dir,
            vault_file,
            app_name: manifest.app.name.clone(),
            tmpfs_size_mb: encrypted_vault_size_mb,
            handshake_unix_socket: handshake_sock,
        };
        Some((listener, vault_key, spec))
    } else {
        None
    };

    let self_exe = std::env::current_exe()?;
    let mut cmd = Command::new(self_exe);
    cmd.arg("jail-exec")
        .arg("--policy-json")
        .arg(serde_json::to_string(&policy)?)
        .arg("--env-json")
        .arg(serde_json::to_string(&env_map)?);
    if let Some((_, _, ref spec)) = vault_setup {
        cmd.arg("--vault-spec-json")
            .arg(serde_json::to_string(spec)?);
    }
    let mut child = cmd
        .arg("--")
        .args(&app_cmd)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("failed spawning adamant-capsule jail-exec child")?;

    if let Some(stdout) = child.stdout.take() {
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                println!("[app] {}", scrub_log_line(&line));
            }
        });
    }
    if let Some(stderr) = child.stderr.take() {
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                eprintln!("[app-err] {}", scrub_log_line(&line));
            }
        });
    }

    let vault_handle = if let Some((listener, vault_key, spec)) = vault_setup {
        match EncryptedVaultSupervisorHandle::complete_handshake(
            listener,
            &spec.handshake_unix_socket,
            vault_key,
            spec.mount_dir,
            spec.vault_file,
            spec.app_name,
        ) {
            Ok(vh) => {
                if let Some(ref mut sock) = gate_cfg.upstream_unix_socket {
                    *sock = vh.remap_path_if_inside_vault(sock);
                }
                Some(std::sync::Arc::new(vh))
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                drop(_ipc_lock);
                let _ = std::fs::remove_dir_all(&ipc_dir);
                return Err(err);
            }
        }
    } else {
        None
    };

    let periodic_vault_task = vault_handle.as_ref().map(|vh| {
        let vh_clone = std::sync::Arc::clone(vh);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(std::time::Duration::from_secs(2));
            loop {
                ticker.tick().await;
                let _ = vh_clone.seal_checkpoint();
            }
        })
    });

    if let Some(min_score) = self_audit_min_score {
        let preflight_res = async {
            wait_for_upstream_ready(&gate_cfg, std::time::Duration::from_secs(5)).await?;
            run_capsule_preflight_self_audit(
                gate_cfg.clone(),
                manifest_dir,
                min_score,
                self_audit_report_dir.as_deref(),
            )
            .await
        }
        .await;

        match preflight_res {
            Ok(report) => {
                println!(
                    "adamant-capsule pre-flight self-audit PASSED: {}/100 ({}) | {}/{} checks | Evidence SHA-256: {}",
                    report.final_score,
                    report.grade.label(),
                    report.passed_checks,
                    report.total_checks,
                    report.evidence_sha256
                );
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                drop(_ipc_lock);
                let _ = std::fs::remove_dir_all(&ipc_dir);
                return Err(err);
            }
        }
    }

    let cluster_handle_secret = disk_secrets
        .cluster_handle_secret_hex
        .as_deref()
        .map(decode_32_hex)
        .transpose()
        .context("invalid 32-byte hex in cluster_handle_secret_hex")?;
    let dynamic_trust_store = match trusted_callers_file {
        Some(ref p) => Some(DynamicCallerTrustStore::from_file(p)?),
        None => None,
    };
    let ops_metrics = std::sync::Arc::new(CapsuleOpsMetrics::default());
    let cluster_redis_prefix = manifest
        .redis_policy
        .as_ref()
        .map(|p| p.required_key_prefix.clone())
        .unwrap_or_else(|| format!("{}:", manifest.app.name));
    let runtime_ext = CapsuleRuntimeExtensions {
        previous_server_x25519_secret_hex: disk_secrets.previous_server_x25519_secret_key_hex,
        server_mlkem768_secret_b64: disk_secrets
            .server_mlkem768_secret_key_b64
            .map(zeroize::Zeroizing::new),
        server_mldsa65_signing_b64: disk_secrets
            .server_mldsa65_signing_key_b64
            .map(zeroize::Zeroizing::new),
        dbms_column_key,
        cluster_handle_secret,
        cluster_redis: if cluster_state_redis {
            redis_fw_opt.clone()
        } else {
            None
        },
        cluster_redis_prefix,
        webhook_secrets: disk_secrets.webhook_secrets,
        dynamic_trust_store: dynamic_trust_store.clone(),
        ops_metrics: std::sync::Arc::clone(&ops_metrics),
        redis_firewall: redis_fw_opt,
        rabbitmq_firewall: rabbitmq_fw_opt,
        s3_gateway: s3_gw_opt,
        rethinkdb_firewall: rethinkdb_fw_opt,
    };

    if let Some(ref metrics_addr) = ops_metrics_listen {
        let m_addr = spawn_ops_metrics_listener(metrics_addr, runtime_ext.clone()).await?;
        println!("adamant-capsule Prometheus ops metrics listening on http://{m_addr}/metrics");
    }

    if let Some(store) = dynamic_trust_store {
        let metrics_cl = std::sync::Arc::clone(&ops_metrics);
        tokio::spawn(async move {
            if let Ok(mut sighup) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
            {
                while sighup.recv().await.is_some() {
                    if let Ok(true) = store.reload_from_disk() {
                        metrics_cl
                            .trust_store_reloads_total
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        println!("adamant-capsule reloaded --trusted-callers-file on SIGHUP");
                    }
                }
            }
        });
    }

    let gate_addr =
        match spawn_capsule_http_gate_with_extensions(gate_cfg, runtime_ext, &listen).await {
        Ok(addr) => addr,
        Err(err) => {
            let _ = child.kill();
            let _ = child.wait();
            drop(_ipc_lock);
            let _ = std::fs::remove_dir_all(&ipc_dir);
            return Err(err);
        }
    };
    println!("adamant-capsule HTTP PKI/AEAD/DLP gate listening on http://{gate_addr}");

    let child_pid = child.id();
    let mut wait_task = tokio::task::spawn_blocking(move || child.wait());
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let (exit_status, terminated_by_signal) = tokio::select! {
        res = &mut wait_task => (Some(res??), false),
        _ = tokio::signal::ctrl_c() => (None, true),
        _ = sigterm.recv() => (None, true),
    };

    let final_status = if terminated_by_signal {
        let _ = nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(child_pid as i32),
            nix::sys::signal::Signal::SIGTERM,
        );
        match tokio::time::timeout(std::time::Duration::from_secs(3), &mut wait_task).await {
            Ok(joined) => Some(joined??),
            Err(_) => {
                let _ = nix::sys::signal::kill(
                    nix::unistd::Pid::from_raw(child_pid as i32),
                    nix::sys::signal::Signal::SIGKILL,
                );
                Some(wait_task.await??)
            }
        }
    } else {
        exit_status
    };

    if let Some(task) = periodic_vault_task {
        task.abort();
    }
    if let Some(ref vh) = vault_handle {
        vh.seal_checkpoint()
            .context("failed final encrypted state vault seal on capsule shutdown")?;
    }
    drop(vault_handle);
    drop(_ipc_lock);
    let _ = std::fs::remove_dir_all(&ipc_dir);
    if !terminated_by_signal
        && let Some(st) = final_status
        && !st.success()
    {
        anyhow::bail!("wrapped process exited with status {st}");
    }
    Ok(())
}

#[inline]
fn resolved_x25519_secret_alias(s: &str) -> String {
    s.to_string()
}
