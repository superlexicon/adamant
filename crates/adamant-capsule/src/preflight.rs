use crate::db_tls::DbUpstreamTlsConfig;
use crate::http_gate::{CapsuleGateConfig, spawn_ephemeral_capsule_http_gate};
use adamant_api_audit::{AuditReport, run_full_audit};
use adamant_protocol::SecurityManifest;
use anyhow::Context;
use std::path::Path;
use std::time::{Duration, Instant};

/// Full-stack configuration snapshot evaluated by `verify_all_or_nothing_stack_invariants`
/// when `adamant-capsule run --all-or-nothing` is enabled.
pub struct AllOrNothingStackCheck<'a> {
    pub manifest: &'a SecurityManifest,
    pub loaded_from_secrets_file: bool,
    pub has_server_mlkem768_secret: bool,
    pub has_server_mldsa65_signing: bool,
    pub has_dbms_column_key: bool,
    pub has_external_sql_or_nosql_db: bool,
    pub has_upstream_rethinkdb: bool,
    pub db_upstream_tls: Option<&'a DbUpstreamTlsConfig>,
    pub has_read_write_dirs: bool,
    pub has_encrypted_state_vault: bool,
}

/// Enforces the fail-closed `--all-or-nothing` security invariant across API, Capsule, DBMS wire,
/// DBMS storage columns, and local disk state. Refuses startup if any link is absent or downgraded.
pub fn verify_all_or_nothing_stack_invariants(
    chk: &AllOrNothingStackCheck<'_>,
) -> anyhow::Result<()> {
    let mut violations: Vec<String> = Vec::new();
    let m = chk.manifest;

    if !m.crypto.require_pki_request_signing
        || !m.crypto.require_nonce_anti_replay
        || !m.crypto.require_server_response_signing
        || !m.crypto.require_payload_encryption
    {
        violations.push(
            "API classical PKI/AEAD flags (require_pki_request_signing, require_nonce_anti_replay, require_server_response_signing, require_payload_encryption) must all be true".into(),
        );
    }

    match &m.pq_hybrid_policy {
        Some(pq) => {
            if !pq.require_hybrid_pq_signatures {
                violations.push(
                    "pq_hybrid_policy.require_hybrid_pq_signatures (Ed25519 + ML-DSA-65) must be true".into(),
                );
            }
            if !pq.require_hybrid_auth_hpke_envelopes {
                violations.push(
                    "pq_hybrid_policy.require_hybrid_auth_hpke_envelopes (Auth-HPKE X25519 + ML-KEM-768 v=2) must be true".into(),
                );
            }
            if !chk.has_server_mlkem768_secret || !chk.has_server_mldsa65_signing {
                violations.push(
                    "server_mlkem768_secret_key_b64 and server_mldsa65_signing_key_b64 must be loaded from --secrets-file".into(),
                );
            }
        }
        None => violations.push(
            "[pq_hybrid_policy] section (ML-KEM-768 + ML-DSA-65 hybrid post-quantum policy) is missing from adamant.toml".into(),
        ),
    }

    if m.app.openapi_sha256.is_none() {
        violations.push("app.openapi_sha256 contract provenance digest must be pinned in adamant.toml".into());
    }

    if !chk.loaded_from_secrets_file {
        violations.push(
            "private keys must be loaded from a 0600 --secrets-file rather than CLI flags".into(),
        );
    }

    if !m.egress_policy.default_deny {
        violations.push("egress_policy.default_deny must be true".into());
    }

    if chk.has_read_write_dirs && !chk.has_encrypted_state_vault {
        violations.push(
            "writable local directories (--read-write-dir) require --encrypted-state-vault (CLONE_NEWNS RAM tmpfs + ChaCha20-Poly1305 disk vault)".into(),
        );
    }

    if !m.sql_policy.enforce_ast_allowlist {
        violations.push("sql_policy.enforce_ast_allowlist must be true".into());
    }
    if chk.has_upstream_rethinkdb
        && !m
            .rethinkdb_policy
            .as_ref()
            .is_some_and(|r| r.enforce_table_allowlist)
    {
        violations.push("rethinkdb_policy.enforce_table_allowlist must be true when --upstream-rethinkdb is active".into());
    }

    if chk.has_external_sql_or_nosql_db {
        match chk.db_upstream_tls {
            Some(tls) => {
                if !tls.has_mtls_client_identity() {
                    violations.push(
                        "external DBMS connections in --all-or-nothing mode require Mutual TLS (--upstream-db-mtls-cert and --upstream-db-mtls-key)".into(),
                    );
                }
            }
            None => violations.push(
                "external DBMS connections in --all-or-nothing mode require TLS 1.3 + mTLS (--upstream-db-tls-server-name, --upstream-db-mtls-cert, --upstream-db-mtls-key)".into(),
            ),
        }

        let has_encrypted_cols = m.storage_encryption.as_ref().is_some_and(|se| {
            !se.confidential_fields.is_empty() || !se.searchable_siv_fields.is_empty()
        });
        if !has_encrypted_cols || !chk.has_dbms_column_key {
            violations.push(
                "external DBMS persistence in --all-or-nothing mode requires [storage_encryption] field AEAD/SIV policy and a zeroized DBMS column key".into(),
            );
        }
    }

    if !violations.is_empty() {
        anyhow::bail!(
            "adamant-capsule --all-or-nothing fail-closed boot check rejected startup ({} invariant violations):\n  - {}",
            violations.len(),
            violations.join("\n  - ")
        );
    }

    Ok(())
}

/// Waits up to `timeout` for the wrapped application's `AF_UNIX` socket or loopback TCP port
/// to accept connections before running the optional pre-flight self-audit.
pub async fn wait_for_upstream_ready(
    cfg: &CapsuleGateConfig,
    timeout: Duration,
) -> anyhow::Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        let ready = if let Some(sock_path) = &cfg.upstream_unix_socket {
            tokio::net::UnixStream::connect(sock_path).await.is_ok()
        } else if let Some(host_port) = cfg
            .upstream_base_url
            .strip_prefix("http://")
            .or_else(|| cfg.upstream_base_url.strip_prefix("https://"))
        {
            let addr = host_port.split('/').next().unwrap_or(host_port);
            tokio::net::TcpStream::connect(addr).await.is_ok()
        } else {
            true
        };

        if ready {
            return Ok(());
        }
        if Instant::now() >= deadline {
            anyhow::bail!(
                "timed out after {:?} waiting for jailed workload upstream ({}) to become ready for pre-flight self-audit",
                timeout,
                cfg.upstream_base_url
            );
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
}

/// Runs the full 127-check `adamant-api-audit` suite against an isolated, ephemeral `127.0.0.1:0`
/// capsule gate BEFORE `adamant-capsule` opens its public `--listen` socket.
///
/// - Disabled by default (`--self-audit-min-score` omitted) so normal production restarts never
///   inject synthetic test mutations into live databases while `adamant-capsule` shields the app at runtime.
/// - When enabled (e.g. `--self-audit-min-score 100`), fails closed and aborts startup if the audited
///   score falls below `min_score` or if any Critical Gate is triggered.
pub async fn run_capsule_preflight_self_audit(
    cfg: CapsuleGateConfig,
    manifest_dir: &Path,
    min_score: u32,
    report_dir: Option<&Path>,
) -> anyhow::Result<AuditReport> {
    if min_score > 100 {
        anyhow::bail!("--self-audit-min-score must be in 0..=100 (got {min_score})");
    }

    let (ephemeral_addr, shutdown_tx) = spawn_ephemeral_capsule_http_gate(cfg.clone())
        .await
        .context("failed spawning ephemeral pre-flight capsule HTTP gate")?;

    let mut audit_manifest = cfg.manifest.clone();
    audit_manifest.app.base_url = format!("http://{ephemeral_addr}");

    let audit_result = run_full_audit(audit_manifest, manifest_dir).await;
    // Immediately close the ephemeral pre-flight socket regardless of pass/fail
    let _ = shutdown_tx.send(());

    let report = audit_result.context("pre-flight self-audit execution failed")?;
    if let Some(dir) = report_dir {
        report
            .write_report_bundle(dir)
            .with_context(|| format!("failed writing pre-flight report bundle to {}", dir.display()))?;
    }

    if report.final_score < min_score || report.critical_cap_applied {
        anyhow::bail!(
            "Pre-flight self-audit FAILED ({}/100 < required {min_score}/100, critical_cap={}, critical_breaches={}) - refusing to bind public listener.\n{}",
            report.final_score,
            report.critical_cap_applied,
            report.critical_defects.len(),
            report.render_terminal_summary()
        );
    }

    Ok(report)
}
