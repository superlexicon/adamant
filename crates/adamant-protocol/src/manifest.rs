use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityManifest {
    pub app: AppConfig,
    pub crypto: CryptoPolicy,
    pub budgets: PayloadBudgets,
    pub rbac: RbacPolicy,
    pub sql_policy: SqlPolicy,
    #[serde(default)]
    pub rethinkdb_policy: Option<RethinkDbPolicy>,
    #[serde(default)]
    pub redis_policy: Option<RedisPolicy>,
    #[serde(default)]
    pub rabbitmq_policy: Option<RabbitMqPolicy>,
    #[serde(default)]
    pub s3_policy: Option<S3Policy>,
    #[serde(default)]
    pub webhook_ingress: Option<WebhookIngressPolicy>,
    #[serde(default)]
    pub pq_hybrid_policy: Option<PostQuantumHybridPolicy>,
    #[serde(default)]
    pub storage_encryption: Option<StorageEncryptionPolicy>,
    pub egress_policy: EgressPolicy,
    #[serde(default)]
    pub audit_hooks: Option<AuditHooksConfig>,
}

impl SecurityManifest {
    pub fn from_file(path: impl AsRef<Path>) -> anyhow::Result<Self> {
        let raw = std::fs::read_to_string(path.as_ref())?;
        let parsed: Self = toml::from_str(&raw)?;
        Ok(parsed)
    }

    pub fn to_toml_string(&self) -> anyhow::Result<String> {
        Ok(toml::to_string_pretty(self)?)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppConfig {
    pub name: String,
    pub version: String,
    pub runtime: RuntimePreset,
    pub base_url: String,
    pub openapi_path: String,
    #[serde(default)]
    pub allow_loopback_http_in_dev: bool,
    /// Canonical SHA-256 digest of `openapi.json` (SLSA / NIST SSDF / EU CRA contract provenance lock).
    #[serde(default)]
    pub openapi_sha256: Option<String>,
    /// Optional SHA-256 digest of the workload entrypoint binary verified prior to `execve`.
    #[serde(default)]
    pub binary_sha256: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RuntimePreset {
    StaticNative,
    Nodejs,
    Python,
    Jvm,
    Php,
    Ruby,
    Beam,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CryptoPolicy {
    pub require_pki_request_signing: bool,
    pub require_nonce_anti_replay: bool,
    pub max_clock_skew_secs: u64,
    pub require_server_response_signing: bool,
    pub require_payload_encryption: bool,
    pub server_key_id: String,
    pub server_ed25519_public_key_hex: String,
    pub server_x25519_public_key_hex: String,
    pub identities: Vec<AuditIdentity>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditIdentity {
    pub key_id: String,
    pub subject: String,
    pub role: String,
    pub scopes: Vec<String>,
    pub ed25519_signing_key_hex: String,
    pub ed25519_public_key_hex: String,
    pub x25519_secret_key_hex: String,
    pub x25519_public_key_hex: String,
    #[serde(default)]
    pub seeded_resource_id: Option<String>,
    #[serde(default)]
    pub legacy_bearer_token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PayloadBudgets {
    pub max_request_body_bytes: usize,
    pub max_response_body_bytes: usize,
    pub max_page_limit: usize,
    pub max_json_depth: usize,
    pub require_rate_limit_headers: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RbacPolicy {
    pub roles: BTreeMap<String, Vec<String>>,
    pub routes: Vec<RoutePermission>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutePermission {
    pub method: String,
    pub path: String,
    pub required_role: Option<String>,
    pub required_scope: String,
    #[serde(default)]
    pub is_state_mutating: bool,
    #[serde(default)]
    pub is_collection: bool,
    #[serde(default)]
    pub is_tenant_scoped_object: bool,
    #[serde(default)]
    pub sample_valid_body: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SqlPolicy {
    pub enforce_ast_allowlist: bool,
    pub allowed_ast_fingerprints: Vec<String>,
    /// Optional brownfield in-process SQL metacharacter shield for legacy embedded databases (e.g. C `libsqlite3`)
    /// that lack a TCP database wire for `PgWireFirewall`: rejects `'`, `"`, `` ` ``, `\`, `;`, `--`, `/*`, `*/` at the HTTP gate.
    #[serde(default)]
    pub shield_inprocess_sql: bool,
}

fn default_true() -> bool {
    true
}

/// Declarative RethinkDB / NoSQL wire-protocol ReQL AST policy enforced by `RethinkDbWireFirewall`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RethinkDbPolicy {
    #[serde(default = "default_true")]
    pub enforce_table_allowlist: bool,
    #[serde(default)]
    pub allowed_tables: Vec<String>,
    /// Permits `.changes()` (`TermType::CHANGES = 152`) reactive changefeed subscriptions on allowlisted tables.
    #[serde(default = "default_true")]
    pub allow_changefeeds: bool,
}

fn default_redis_max_frame_bytes() -> usize {
    262_144
}

/// Declarative Redis / Valkey RESP wire-protocol policy enforced by `RedisWireFirewall`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedisPolicy {
    pub required_key_prefix: String,
    #[serde(default = "default_true")]
    pub allow_streams: bool,
    #[serde(default = "default_true")]
    pub allow_pubsub: bool,
    #[serde(default = "default_redis_max_frame_bytes")]
    pub max_frame_bytes: usize,
}

fn default_rabbitmq_max_message_bytes() -> usize {
    262_144
}

/// Declarative RabbitMQ AMQP 0-9-1 wire-protocol policy enforced by `AmqpWireFirewall`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RabbitMqPolicy {
    pub allowed_vhost: String,
    #[serde(default)]
    pub allowed_publish_exchanges: Vec<String>,
    #[serde(default)]
    pub allowed_consume_queues: Vec<String>,
    #[serde(default)]
    pub allow_wildcard_bindings: bool,
    #[serde(default = "default_rabbitmq_max_message_bytes")]
    pub max_message_bytes: usize,
}

fn default_s3_max_object_bytes() -> usize {
    16 * 1024 * 1024
}

/// Declarative external S3 object-storage gateway policy enforced by `S3WireGateway`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct S3Policy {
    pub region: String,
    pub allowed_bucket: String,
    #[serde(default)]
    pub allowed_prefixes: Vec<String>,
    #[serde(default = "default_true")]
    pub encrypt_objects: bool,
    #[serde(default = "default_s3_max_object_bytes")]
    pub max_object_bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WebhookSignatureScheme {
    StripeV1,
    GithubSha256,
    HmacSha256Timestamped,
}

fn default_webhook_max_skew_secs() -> u64 {
    300
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookRoutePolicy {
    pub provider_id: String,
    pub path: String,
    pub signature_scheme: WebhookSignatureScheme,
    #[serde(default = "default_webhook_max_skew_secs")]
    pub max_timestamp_skew_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookIngressPolicy {
    #[serde(default)]
    pub routes: Vec<WebhookRoutePolicy>,
}

/// Hybrid Post-Quantum (NIST FIPS 203 `ML-KEM-768` + RFC 9180 `Auth-HPKE` Dual-`X25519` and
/// NIST FIPS 204 `ML-DSA-65` + `Ed25519`) and short-lived CA client-certificate policy.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PostQuantumHybridPolicy {
    #[serde(default)]
    pub require_hybrid_pq_signatures: bool,
    #[serde(default)]
    pub require_hybrid_auth_hpke_envelopes: bool,
    #[serde(default)]
    pub require_ca_client_certificates: bool,
    #[serde(default)]
    pub server_mlkem768_public_key_b64: Option<String>,
    #[serde(default)]
    pub server_mldsa65_public_key_b64: Option<String>,
    #[serde(default)]
    pub ca_ed25519_public_key_hex: Option<String>,
    #[serde(default)]
    pub ca_mldsa65_public_key_b64: Option<String>,
    #[serde(default)]
    pub caller_pq_keys: BTreeMap<String, CallerPqKeyEntry>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallerPqKeyEntry {
    pub mlkem768_public_key_b64: String,
    #[serde(default)]
    pub mlkem768_secret_key_b64: Option<String>,
    pub mldsa65_public_key_b64: String,
    #[serde(default)]
    pub mldsa65_signing_key_b64: Option<String>,
    #[serde(default)]
    pub client_certificate_b64: Option<String>,
}

/// Declarative "Zero-Plaintext-in-DBMS" field/column-level AEAD & SIV encryption policy.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageEncryptionPolicy {
    /// JSON object fields encrypted with randomized ChaCha20-Poly1305 (`adm_aead_v1:<b64>`) bound to `tenant|field`.
    #[serde(default)]
    pub confidential_fields: Vec<String>,
    /// JSON object fields encrypted with deterministic HMAC-SIV-ChaCha20-Poly1305 (`adm_siv_v1:<b64>`) for SQL equality lookups.
    #[serde(default)]
    pub searchable_siv_fields: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressPolicy {
    pub default_deny: bool,
    pub allowed_domains: Vec<String>,
}

/// Optional staging/CI endpoints used to verify runtime containment
/// and error-handling redaction without destructive payloads.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditHooksConfig {
    pub error_redaction_probe_path: Option<String>,
    pub sql_telemetry_path: Option<String>,
    pub egress_containment_probe_path: Option<String>,
    pub filesystem_containment_probe_path: Option<String>,
}
