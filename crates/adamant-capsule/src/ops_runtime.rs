use crate::rabbitmq_firewall::AmqpWireFirewall;
use crate::redis_firewall::RedisWireFirewall;
use crate::rethinkdb_firewall::RethinkDbWireFirewall;
use crate::s3_gateway::S3WireGateway;
use adamant_protocol::{
    AuditIdentity, WebhookRoutePolicy, WebhookSignatureScheme, ZeroizedSecretKey32,
    constant_time_eq, decode_32_hex, hmac_sha256_hex,
};
use anyhow::Context;
use axum::http::HeaderMap;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Hot-reloadable TOML trust-store file format (`--trusted-callers-file`) allowing runtime
/// client Ed25519 public-key onboarding, key rollover, and immediate emergency key revocation
/// without restarting `adamant-capsule`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DynamicCallerTrustOverlay {
    #[serde(default)]
    pub revoked_key_ids: Vec<String>,
    #[serde(default)]
    pub identities: Vec<AuditIdentity>,
}

#[derive(Default)]
struct TrustStoreInner {
    revoked_key_ids: HashSet<String>,
    identities: Vec<AuditIdentity>,
}

#[derive(Clone, Default)]
pub struct DynamicCallerTrustStore {
    inner: Arc<RwLock<TrustStoreInner>>,
    backing_file: Option<PathBuf>,
}

impl DynamicCallerTrustStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_file(path: impl AsRef<Path>) -> anyhow::Result<Self> {
        let store = Self {
            inner: Arc::new(RwLock::new(TrustStoreInner::default())),
            backing_file: Some(path.as_ref().to_path_buf()),
        };
        store.reload_from_disk()?;
        Ok(store)
    }

    pub fn apply_overlay(&self, overlay: DynamicCallerTrustOverlay) -> anyhow::Result<()> {
        for id in &overlay.identities {
            let _ = decode_32_hex(&id.ed25519_public_key_hex)
                .with_context(|| format!("invalid Ed25519 public key for '{}'", id.key_id))?;
            let _ = decode_32_hex(&id.x25519_public_key_hex)
                .with_context(|| format!("invalid X25519 public key for '{}'", id.key_id))?;
        }
        let mut guard = self
            .inner
            .write()
            .map_err(|_| anyhow::anyhow!("caller trust store lock poisoned"))?;
        guard.revoked_key_ids = overlay.revoked_key_ids.into_iter().collect();
        guard.identities = overlay.identities;
        Ok(())
    }

    pub fn reload_from_disk(&self) -> anyhow::Result<bool> {
        let Some(path) = &self.backing_file else {
            return Ok(false);
        };
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed reading --trusted-callers-file {}", path.display()))?;
        let parsed: DynamicCallerTrustOverlay = toml::from_str(&raw)
            .with_context(|| format!("invalid TOML in {}", path.display()))?;
        self.apply_overlay(parsed)?;
        Ok(true)
    }

    pub fn is_revoked(&self, key_id: &str) -> bool {
        self.inner
            .read()
            .map(|g| g.revoked_key_ids.contains(key_id))
            .unwrap_or(false)
    }

    pub fn find_identity(&self, key_id: &str) -> Option<AuditIdentity> {
        self.inner
            .read()
            .ok()
            .and_then(|g| g.identities.iter().find(|i| i.key_id == key_id).cloned())
    }
}

/// Zero-PII supervisor-level operational metrics exported in Prometheus text format.
#[derive(Default)]
pub struct CapsuleOpsMetrics {
    pub http_requests_total: AtomicU64,
    pub pki_auth_failures_total: AtomicU64,
    pub pki_replay_blocks_total: AtomicU64,
    pub aead_previous_key_decryptions_total: AtomicU64,
    pub dlp_blocks_total: AtomicU64,
    pub webhook_verified_total: AtomicU64,
    pub webhook_blocks_total: AtomicU64,
    pub trust_store_reloads_total: AtomicU64,
    pub pq_hybrid_verifications_total: AtomicU64,
    pub dbms_fields_sealed_total: AtomicU64,
}

impl CapsuleOpsMetrics {
    pub fn render_prometheus(
        &self,
        redis_fw: Option<&RedisWireFirewall>,
        amqp_fw: Option<&AmqpWireFirewall>,
        s3_gw: Option<&S3WireGateway>,
        rethink_fw: Option<&RethinkDbWireFirewall>,
    ) -> String {
        let mut out = String::with_capacity(2048);
        let push_metric = |buf: &mut String, name: &str, help: &str, val: u64| {
            buf.push_str(&format!(
                "# HELP {name} {help}\n# TYPE {name} counter\n{name} {val}\n"
            ));
        };

        push_metric(
            &mut out,
            "adamant_http_requests_total",
            "Total HTTP requests inspected by adamant-capsule.",
            self.http_requests_total.load(Ordering::Relaxed),
        );
        push_metric(
            &mut out,
            "adamant_pki_auth_failures_total",
            "Total requests rejected due to missing, invalid, or revoked Ed25519 signatures.",
            self.pki_auth_failures_total.load(Ordering::Relaxed),
        );
        push_metric(
            &mut out,
            "adamant_pki_replay_blocks_total",
            "Total single-use nonce replay attempts blocked across node/cluster.",
            self.pki_replay_blocks_total.load(Ordering::Relaxed),
        );
        push_metric(
            &mut out,
            "adamant_aead_previous_key_decryptions_total",
            "Total X25519 envelopes decrypted via previous rollover key during zero-downtime rotation.",
            self.aead_previous_key_decryptions_total.load(Ordering::Relaxed),
        );
        push_metric(
            &mut out,
            "adamant_dlp_blocks_total",
            "Total responses halted by outbound secret/canary DLP.",
            self.dlp_blocks_total.load(Ordering::Relaxed),
        );
        push_metric(
            &mut out,
            "adamant_webhook_verified_total",
            "Total inbound third-party webhooks passing HMAC, timestamp, replay, and closed-schema checks.",
            self.webhook_verified_total.load(Ordering::Relaxed),
        );
        push_metric(
            &mut out,
            "adamant_webhook_blocks_total",
            "Total inbound webhook requests rejected due to invalid HMAC, skew, replay, or schema.",
            self.webhook_blocks_total.load(Ordering::Relaxed),
        );
        push_metric(
            &mut out,
            "adamant_trust_store_reloads_total",
            "Total live dynamic caller PKI trust-store reloads performed without restart.",
            self.trust_store_reloads_total.load(Ordering::Relaxed),
        );
        push_metric(
            &mut out,
            "adamant_pq_hybrid_verifications_total",
            "Total NIST FIPS 203/204 hybrid post-quantum signatures and envelopes verified.",
            self.pq_hybrid_verifications_total.load(Ordering::Relaxed),
        );
        push_metric(
            &mut out,
            "adamant_dbms_fields_sealed_total",
            "Total request payloads sealed with tenant-bound DBMS column AEAD/SIV before persistence.",
            self.dbms_fields_sealed_total.load(Ordering::Relaxed),
        );

        if let Some(rfw) = redis_fw
            && let Ok(t) = rfw.telemetry.lock()
        {
            push_metric(
                &mut out,
                "adamant_redis_firewall_allowed_total",
                "Total Redis commands allowed.",
                t.allowed_commands as u64,
            );
            push_metric(
                &mut out,
                "adamant_redis_firewall_blocks_total",
                "Total Redis commands blocked by policy, key prefix, or canary DLP.",
                (t.blocked_commands
                    + t.blocked_key_prefix_violations
                    + t.blocked_inline_or_protocol
                    + t.canary_tripwire_blocks) as u64,
            );
        }

        if let Some(afw) = amqp_fw
            && let Ok(t) = afw.telemetry.lock()
        {
            push_metric(
                &mut out,
                "adamant_rabbitmq_firewall_allowed_total",
                "Total AMQP frames allowed.",
                t.allowed_frames as u64,
            );
            push_metric(
                &mut out,
                "adamant_rabbitmq_firewall_blocks_total",
                "Total AMQP frames blocked by vhost, queue/exchange, wildcard, or canary DLP.",
                (t.blocked_protocol_or_vhost
                    + t.blocked_exchange_or_queue
                    + t.blocked_wildcard_or_admin
                    + t.canary_or_budget_blocks) as u64,
            );
        }

        if let Some(s3) = s3_gw
            && let Ok(t) = s3.telemetry.lock()
        {
            push_metric(
                &mut out,
                "adamant_s3_gateway_allowed_total",
                "Total S3 SigV4/AEAD operations allowed.",
                t.allowed_operations as u64,
            );
            push_metric(
                &mut out,
                "adamant_s3_gateway_blocks_total",
                "Total S3 operations blocked by bucket, prefix, subresource, DLP, or AEAD tamper.",
                (t.blocked_bucket_or_prefix
                    + t.blocked_subresource_or_method
                    + t.blocked_dlp
                    + t.blocked_integrity_or_upstream) as u64,
            );
        }

        if let Some(rdb) = rethink_fw
            && let Ok(t) = rdb.telemetry.lock()
        {
            push_metric(
                &mut out,
                "adamant_rethinkdb_firewall_blocks_total",
                "Total ReQL queries blocked by AST policy or canary DLP.",
                (t.blocked_queries.len()
                    + t.handshake_downgrade_blocks
                    + t.canary_trips
                    + t.row_cap_trips) as u64,
            );
        }

        out
    }
}

/// Optional production extensions attached to `CapsuleGateConfig` without altering single-node defaults.
#[derive(Clone, Default)]
pub struct CapsuleRuntimeExtensions {
    /// Optional previous X25519 private key accepted during zero-downtime key rotation rollover windows.
    pub previous_server_x25519_secret_hex: Option<String>,
    /// Optional NIST FIPS 203 ML-KEM-768 decapsulation key (Base64, zeroized on drop) for v=2 hybrid PQ envelopes.
    pub server_mlkem768_secret_b64: Option<zeroize::Zeroizing<String>>,
    /// Optional NIST FIPS 204 ML-DSA-65 signing key (Base64, zeroized on drop) for mutual hybrid PQ response signing.
    pub server_mldsa65_signing_b64: Option<zeroize::Zeroizing<String>>,
    /// Optional 256-bit zeroized column-encryption key for transparent Zero-Plaintext-in-DBMS AEAD/SIV sealing.
    pub dbms_column_key: Option<ZeroizedSecretKey32>,
    /// Optional 32-byte cluster key enabling stateless SIV RFC 4122 `UUIDv4` BOLA handle sealing across replicas.
    pub cluster_handle_secret: Option<[u8; 32]>,
    /// Optional Redis wire firewall handle backing cluster-wide nonce anti-replay & `Idempotency-Key` state.
    pub cluster_redis: Option<RedisWireFirewall>,
    pub cluster_redis_prefix: String,
    /// Per-provider webhook HMAC signing secrets (`provider_id -> secret_string`) loaded from `--secrets-file`.
    pub webhook_secrets: BTreeMap<String, String>,
    /// Hot-reloadable caller Ed25519 public-key registry & emergency revocation overlay.
    pub dynamic_trust_store: Option<DynamicCallerTrustStore>,
    /// Zero-PII atomic supervisor metrics registry.
    pub ops_metrics: Arc<CapsuleOpsMetrics>,
    pub redis_firewall: Option<RedisWireFirewall>,
    pub rabbitmq_firewall: Option<AmqpWireFirewall>,
    pub s3_gateway: Option<S3WireGateway>,
    pub rethinkdb_firewall: Option<RethinkDbWireFirewall>,
}

/// Spawns a local-only Prometheus scrape listener (`--ops-metrics-listen`, e.g. `127.0.0.1:9464`)
/// isolated from the public API port.
pub async fn spawn_ops_metrics_listener(
    bind_addr: &str,
    ext: CapsuleRuntimeExtensions,
) -> anyhow::Result<SocketAddr> {
    let listener = TcpListener::bind(bind_addr).await?;
    let local = listener.local_addr()?;
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let ext_cl = ext.clone();
            tokio::spawn(async move {
                let mut req_buf = [0u8; 1024];
                let _ = sock.read(&mut req_buf).await;
                let body = ext_cl.ops_metrics.render_prometheus(
                    ext_cl.redis_firewall.as_ref(),
                    ext_cl.rabbitmq_firewall.as_ref(),
                    ext_cl.s3_gateway.as_ref(),
                    ext_cl.rethinkdb_firewall.as_ref(),
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    Ok(local)
}

/// Verifies an inbound third-party webhook signature in constant time and returns a unique
/// single-use replay-cache key `(provider_id, delivery_id)` on success.
pub fn verify_inbound_webhook_signature(
    route: &WebhookRoutePolicy,
    secret: &str,
    headers: &HeaderMap,
    raw_body: &[u8],
    now_unix: i64,
) -> Result<String, &'static str> {
    if secret.len() < 16 {
        return Err("Webhook secret does not meet 128-bit minimum entropy requirement.");
    }

    match route.signature_scheme {
        WebhookSignatureScheme::StripeV1 => {
            let sig_hdr = headers
                .get("stripe-signature")
                .and_then(|v| v.to_str().ok())
                .ok_or("Missing Stripe-Signature header.")?;
            let mut ts_opt: Option<i64> = None;
            let mut v1_sigs: Vec<&str> = Vec::new();
            for part in sig_hdr.split(',') {
                if let Some((k, v)) = part.trim().split_once('=') {
                    if k == "t" {
                        ts_opt = v.parse::<i64>().ok();
                    } else if k == "v1" && !v.is_empty() {
                        v1_sigs.push(v);
                    }
                }
            }
            let ts = ts_opt.ok_or("Malformed timestamp in Stripe-Signature header.")?;
            if (now_unix - ts).unsigned_abs() > route.max_timestamp_skew_secs {
                return Err("Stripe webhook timestamp outside allowed replay skew window.");
            }
            if v1_sigs.is_empty() {
                return Err("Missing v1 HMAC digest in Stripe-Signature header.");
            }

            let mut signed_payload = format!("{ts}.").into_bytes();
            signed_payload.extend_from_slice(raw_body);
            let expected_hex = hmac_sha256_hex(secret.as_bytes(), &signed_payload);
            let matched = v1_sigs
                .iter()
                .any(|cand| constant_time_eq(cand.to_ascii_lowercase().as_bytes(), expected_hex.as_bytes()));
            if !matched {
                return Err("Stripe-Signature HMAC-SHA256 verification failed.");
            }
            Ok(format!("wh:stripe:{}:{expected_hex}", route.provider_id))
        }
        WebhookSignatureScheme::GithubSha256 => {
            let delivery_id = headers
                .get("x-github-delivery")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| s.len() >= 8 && s.len() <= 128)
                .ok_or("Missing or invalid X-GitHub-Delivery unique event header.")?;
            let sig_hdr = headers
                .get("x-hub-signature-256")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().strip_prefix("sha256="))
                .ok_or("Missing X-Hub-Signature-256 sha256=<hex> header.")?;

            let expected_hex = hmac_sha256_hex(secret.as_bytes(), raw_body);
            if !constant_time_eq(
                sig_hdr.to_ascii_lowercase().as_bytes(),
                expected_hex.as_bytes(),
            ) {
                return Err("X-Hub-Signature-256 HMAC-SHA256 verification failed.");
            }
            Ok(format!("wh:github:{}:{delivery_id}", route.provider_id))
        }
        WebhookSignatureScheme::HmacSha256Timestamped => {
            let ts_str = headers
                .get("x-webhook-timestamp")
                .and_then(|v| v.to_str().ok())
                .ok_or("Missing X-Webhook-Timestamp header.")?;
            let ts: i64 = ts_str
                .trim()
                .parse()
                .map_err(|_| "Invalid X-Webhook-Timestamp integer.")?;
            if (now_unix - ts).unsigned_abs() > route.max_timestamp_skew_secs {
                return Err("Webhook timestamp outside allowed replay skew window.");
            }
            let event_id = headers
                .get("x-webhook-id")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| s.len() >= 8 && s.len() <= 128)
                .ok_or("Missing or invalid X-Webhook-Id header.")?;
            let raw_sig = headers
                .get("x-webhook-signature")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .ok_or("Missing X-Webhook-Signature header.")?;
            let sig_hex = raw_sig.strip_prefix("sha256=").unwrap_or(raw_sig);

            let mut signed_payload = format!("{ts}.{event_id}.").into_bytes();
            signed_payload.extend_from_slice(raw_body);
            let expected_hex = hmac_sha256_hex(secret.as_bytes(), &signed_payload);
            if !constant_time_eq(
                sig_hex.to_ascii_lowercase().as_bytes(),
                expected_hex.as_bytes(),
            ) {
                return Err("X-Webhook-Signature HMAC-SHA256 verification failed.");
            }
            Ok(format!("wh:hmac:{}:{event_id}", route.provider_id))
        }
    }
}
