pub mod csharp_gen;
pub mod elixir_gen;
pub mod go_gen;
pub mod kotlin_gen;
pub mod py_gen;
pub mod quarkus_gen;
pub mod rust_gen;
pub mod ts_gen;

use adamant_protocol::{
    AppConfig, AuditHooksConfig, AuditIdentity, CryptoPolicy, EgressPolicy, GeneratedIdentityKeys,
    PayloadBudgets, RabbitMqPolicy, RbacPolicy, RedisPolicy, RethinkDbPolicy, RoutePermission,
    RuntimePreset, S3Policy, SecurityManifest, SqlPolicy, generate_identity_keys,
};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ScaffoldLanguage {
    Rust,
    Typescript,
    Python,
    JavaQuarkus,
    Go,
    CsharpDotnet,
    Kotlin,
    Elixir,
}

impl ScaffoldLanguage {
    pub const ALL: [Self; 8] = [
        Self::Rust,
        Self::Typescript,
        Self::Python,
        Self::JavaQuarkus,
        Self::Go,
        Self::CsharpDotnet,
        Self::Kotlin,
        Self::Elixir,
    ];

    pub fn runtime_preset(self) -> RuntimePreset {
        match self {
            Self::Rust | Self::Go | Self::CsharpDotnet => RuntimePreset::StaticNative,
            Self::Typescript => RuntimePreset::Nodejs,
            Self::Python => RuntimePreset::Python,
            Self::JavaQuarkus | Self::Kotlin => RuntimePreset::Jvm,
            Self::Elixir => RuntimePreset::Beam,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::Typescript => "typescript",
            Self::Python => "python",
            Self::JavaQuarkus => "java-quarkus",
            Self::Go => "go",
            Self::CsharpDotnet => "csharp-dotnet",
            Self::Kotlin => "kotlin",
            Self::Elixir => "elixir",
        }
    }
}

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, ValueEnum, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum SqlBackend {
    #[default]
    Sqlite,
    Postgres,
    Mariadb,
}

impl SqlBackend {
    pub fn label(self) -> &'static str {
        match self {
            Self::Sqlite => "sqlite",
            Self::Postgres => "postgres",
            Self::Mariadb => "mariadb",
        }
    }
}

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, ValueEnum, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum BrokerBackend {
    #[default]
    None,
    InMemory,
    NatsJetstream,
    RedisStreams,
    Rabbitmq,
    Kafka,
    RethinkdbChangefeeds,
}

impl BrokerBackend {
    pub fn label(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::InMemory => "in-memory",
            Self::NatsJetstream => "nats-jetstream",
            Self::RedisStreams => "redis-streams",
            Self::Rabbitmq => "rabbitmq",
            Self::Kafka => "kafka",
            Self::RethinkdbChangefeeds => "rethinkdb-changefeeds",
        }
    }
}

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, ValueEnum, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum NoSqlBackend {
    #[default]
    None,
    RedisKv,
    DynamodbDoc,
    Rethinkdb,
}

impl NoSqlBackend {
    pub fn label(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::RedisKv => "redis-kv",
            Self::DynamodbDoc => "dynamodb-doc",
            Self::Rethinkdb => "rethinkdb",
        }
    }
}

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, ValueEnum, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum ScaffoldPreset {
    /// Core mandatory zero-compromise API foundation (PKI + AEAD + Closed REST + Parameterized SQL)
    #[default]
    Minimal,
    /// Typical reactive full-stack API (Core + Reactive Event Stream/Outbox + Typed NoSQL KV + Cache/RateLimit + Audit Chain + Observability)
    ReactiveApi,
    /// All 8 enterprise production modules enabled (ReactiveApi + Malware-Safe Object Storage + Durable Job Queue + L7-DPI Outbound HTTPS Client)
    EnterpriseFull,
}

impl ScaffoldPreset {
    pub fn label(self) -> &'static str {
        match self {
            Self::Minimal => "minimal",
            Self::ReactiveApi => "reactive-api",
            Self::EnterpriseFull => "enterprise-full",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ScaffoldFeature {
    /// Transactional SQL Outbox + Event Broker + PKI-signed AEAD-encrypted reactive event stream (`GET /v1/events/stream`)
    ReactiveEvents,
    /// Typed tenant-partitioned NoSQL Key-Value/Document projection store banning raw filter maps (`POST /v1/projections`, `GET /v1/projections/{id}`)
    NosqlKv,
    /// Tenant-isolated cache-aside + token-bucket rate-limit ledger
    CacheRatelimit,
    /// Malware-safe S3/GCS pre-signed upload-ticket vault with strict MIME/size/SHA-256 pinning (`POST /v1/files/upload-ticket`)
    ObjectStorage,
    /// Tamper-evident SHA-256 hash-chained `security_audit_log` SQL ledger (`GET /v1/admin/audit-chain`)
    AuditTrail,
    /// Durable SQL-backed asynchronous job queue with bounded retries and zero OS shell execution
    BackgroundJobs,
    /// Capsule L7-DPI-pinned external HTTPS client enforcing OWASP API10:2023 strict JSON & byte ceilings
    OutboundClient,
    /// DLP-scrubbed structured JSON telemetry & PKI-scoped health endpoint (`GET /v1/admin/health`)
    Observability,
}

impl ScaffoldFeature {
    pub const ALL: [Self; 8] = [
        Self::ReactiveEvents,
        Self::NosqlKv,
        Self::CacheRatelimit,
        Self::ObjectStorage,
        Self::AuditTrail,
        Self::BackgroundJobs,
        Self::OutboundClient,
        Self::Observability,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::ReactiveEvents => "reactive-events",
            Self::NosqlKv => "nosql-kv",
            Self::CacheRatelimit => "cache-ratelimit",
            Self::ObjectStorage => "object-storage",
            Self::AuditTrail => "audit-trail",
            Self::BackgroundJobs => "background-jobs",
            Self::OutboundClient => "outbound-client",
            Self::Observability => "observability",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScaffoldOptions {
    pub preset: ScaffoldPreset,
    pub features: Vec<ScaffoldFeature>,
    pub sql: SqlBackend,
    pub broker: BrokerBackend,
    pub nosql: NoSqlBackend,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolvedScaffoldConfig {
    pub preset: ScaffoldPreset,
    pub features: BTreeSet<ScaffoldFeature>,
    pub sql: SqlBackend,
    pub broker: BrokerBackend,
    pub nosql: NoSqlBackend,
}

impl ResolvedScaffoldConfig {
    pub fn has(&self, feature: ScaffoldFeature) -> bool {
        self.features.contains(&feature)
    }

    pub fn feature_labels(&self) -> Vec<String> {
        self.features.iter().map(|f| f.label().to_string()).collect()
    }
}

impl ScaffoldOptions {
    pub fn resolve(&self) -> ResolvedScaffoldConfig {
        let mut features = BTreeSet::new();
        match self.preset {
            ScaffoldPreset::Minimal => {}
            ScaffoldPreset::ReactiveApi => {
                features.insert(ScaffoldFeature::ReactiveEvents);
                features.insert(ScaffoldFeature::NosqlKv);
                features.insert(ScaffoldFeature::CacheRatelimit);
                features.insert(ScaffoldFeature::AuditTrail);
                features.insert(ScaffoldFeature::Observability);
            }
            ScaffoldPreset::EnterpriseFull => {
                for f in ScaffoldFeature::ALL {
                    features.insert(f);
                }
            }
        }
        for f in &self.features {
            features.insert(*f);
        }
        if self.broker != BrokerBackend::None {
            features.insert(ScaffoldFeature::ReactiveEvents);
        }
        if self.nosql != NoSqlBackend::None {
            features.insert(ScaffoldFeature::NosqlKv);
        }

        let broker = if features.contains(&ScaffoldFeature::ReactiveEvents) {
            match self.broker {
                BrokerBackend::None => {
                    if self.nosql == NoSqlBackend::Rethinkdb {
                        BrokerBackend::RethinkdbChangefeeds
                    } else {
                        match self.preset {
                            ScaffoldPreset::EnterpriseFull => BrokerBackend::NatsJetstream,
                            _ => BrokerBackend::InMemory,
                        }
                    }
                }
                explicit => explicit,
            }
        } else {
            BrokerBackend::None
        };

        let nosql = if features.contains(&ScaffoldFeature::NosqlKv) {
            match self.nosql {
                NoSqlBackend::None => NoSqlBackend::RedisKv,
                explicit => explicit,
            }
        } else {
            NoSqlBackend::None
        };

        ResolvedScaffoldConfig {
            preset: self.preset,
            features,
            sql: self.sql,
            broker,
            nosql,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScaffoldMetadata {
    pub app_name: String,
    pub language: ScaffoldLanguage,
    pub strict_paved_road_version: u32,
    #[serde(default)]
    pub preset: ScaffoldPreset,
    #[serde(default)]
    pub enabled_features: Vec<ScaffoldFeature>,
    #[serde(default)]
    pub sql_backend: SqlBackend,
    #[serde(default)]
    pub broker_backend: BrokerBackend,
    #[serde(default)]
    pub nosql_backend: NoSqlBackend,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerSecretsFile {
    pub server_key_id: String,
    pub server_ed25519_signing_key_hex: String,
    pub server_x25519_secret_key_hex: String,
}

#[derive(Debug, Clone)]
pub struct ScaffoldOutput {
    pub project_dir: PathBuf,
    pub manifest: SecurityManifest,
    pub server_keys: GeneratedIdentityKeys,
    pub resolved: ResolvedScaffoldConfig,
}

pub fn generate_project(
    lang: ScaffoldLanguage,
    app_name: &str,
    out_dir: &Path,
    workspace_root_hint: Option<&Path>,
) -> anyhow::Result<ScaffoldOutput> {
    generate_project_with_options(
        lang,
        app_name,
        out_dir,
        workspace_root_hint,
        &ScaffoldOptions::default(),
    )
}

pub fn generate_project_with_options(
    lang: ScaffoldLanguage,
    app_name: &str,
    out_dir: &Path,
    workspace_root_hint: Option<&Path>,
    options: &ScaffoldOptions,
) -> anyhow::Result<ScaffoldOutput> {
    std::fs::create_dir_all(out_dir)?;
    let resolved = options.resolve();

    let (mut manifest, server_keys) =
        build_prescriptive_manifest_with_options(app_name, lang.runtime_preset(), &resolved);
    let openapi = build_prescriptive_openapi_with_options(app_name, &resolved);
    let openapi_sha256 = adamant_protocol::OpenApiSpec::from_value(openapi.clone()).canonical_sha256();
    manifest.app.openapi_sha256 = Some(openapi_sha256.clone());

    // 1. Write shared contract & supply-chain provenance artifacts:
    //    adamant.toml, openapi.json, sbom.spdx.json, server-secrets.toml, .adamant-scaffold.toml, .gitignore
    std::fs::write(out_dir.join("adamant.toml"), manifest.to_toml_string()?)?;
    std::fs::write(
        out_dir.join("openapi.json"),
        serde_json::to_string_pretty(&openapi)?,
    )?;

    let sbom = json!({
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": format!("{app_name}-sbom"),
        "documentNamespace": format!("https://adamant.internal/spdx/{app_name}/0.1.0"),
        "creationInfo": {
            "creators": ["Tool: adamant-scaffold-0.1.0"],
            "created": "2026-01-01T00:00:00Z"
        },
        "packages": [
            {
                "name": app_name,
                "SPDXID": "SPDXRef-Package-App",
                "versionInfo": "0.1.0",
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": true,
                "licenseDeclared": "Apache-2.0",
                "checksums": [
                    { "algorithm": "SHA256", "checksumValue": openapi_sha256 }
                ],
                "externalRefs": [
                    {
                        "referenceCategory": "SECURITY",
                        "referenceType": "adamant-runtime-preset",
                        "referenceLocator": lang.label()
                    }
                ]
            }
        ],
        "x-adamant-provenance": {
            "slsaLevelTarget": 3,
            "noFloatingDependencies": true,
            "openapiCanonicalSha256": openapi_sha256
        }
    });
    std::fs::write(
        out_dir.join("sbom.spdx.json"),
        serde_json::to_string_pretty(&sbom)?,
    )?;

    let secrets = ServerSecretsFile {
        server_key_id: manifest.crypto.server_key_id.clone(),
        server_ed25519_signing_key_hex: server_keys.ed25519_signing_hex.clone(),
        server_x25519_secret_key_hex: server_keys.x25519_secret_hex.clone(),
    };
    std::fs::write(
        out_dir.join("server-secrets.toml"),
        toml::to_string_pretty(&secrets)?,
    )?;

    let meta = ScaffoldMetadata {
        app_name: app_name.to_string(),
        language: lang,
        strict_paved_road_version: 2,
        preset: resolved.preset,
        enabled_features: resolved.features.iter().copied().collect(),
        sql_backend: resolved.sql,
        broker_backend: resolved.broker,
        nosql_backend: resolved.nosql,
    };
    std::fs::write(
        out_dir.join(".adamant-scaffold.toml"),
        toml::to_string_pretty(&meta)?,
    )?;

    std::fs::write(
        out_dir.join(".gitignore"),
        "target/\nnode_modules/\n__pycache__/\n.venv/\nbin/\nobj/\nbuild/\n_build/\ndeps/\nvendor/\nserver-secrets.toml\n",
    )?;

    // 2. Stamp language-specific prescriptive source, configurable feature modules, & linter/AST gates
    match lang {
        ScaffoldLanguage::Rust => {
            rust_gen::write_rust_boilerplate(out_dir, app_name, workspace_root_hint, &resolved)?;
        }
        ScaffoldLanguage::Typescript => {
            ts_gen::write_ts_boilerplate(
                out_dir, app_name, &manifest, &secrets, &openapi, &resolved,
            )?;
        }
        ScaffoldLanguage::Python => {
            py_gen::write_python_boilerplate(out_dir, app_name, &resolved)?;
        }
        ScaffoldLanguage::JavaQuarkus => {
            quarkus_gen::write_quarkus_boilerplate(out_dir, app_name, &resolved)?;
        }
        ScaffoldLanguage::Go => {
            go_gen::write_go_boilerplate(out_dir, app_name, &resolved)?;
        }
        ScaffoldLanguage::CsharpDotnet => {
            csharp_gen::write_csharp_boilerplate(out_dir, app_name, &resolved)?;
        }
        ScaffoldLanguage::Kotlin => {
            kotlin_gen::write_kotlin_boilerplate(out_dir, app_name, &resolved)?;
        }
        ScaffoldLanguage::Elixir => {
            elixir_gen::write_elixir_boilerplate(out_dir, app_name, &resolved)?;
        }
    }

    Ok(ScaffoldOutput {
        project_dir: out_dir.to_path_buf(),
        manifest,
        server_keys,
        resolved,
    })
}

fn make_identity(key_id: &str, subject: &str, role: &str, scopes: &[String]) -> AuditIdentity {
    let k = generate_identity_keys();
    AuditIdentity {
        key_id: key_id.into(),
        subject: subject.into(),
        role: role.into(),
        scopes: scopes.to_vec(),
        ed25519_signing_key_hex: k.ed25519_signing_hex,
        ed25519_public_key_hex: k.ed25519_public_hex,
        x25519_secret_key_hex: k.x25519_secret_hex,
        x25519_public_key_hex: k.x25519_public_hex,
        seeded_resource_id: None,
        legacy_bearer_token: None,
    }
}

pub fn build_prescriptive_manifest_with_options(
    app_name: &str,
    runtime: RuntimePreset,
    cfg: &ResolvedScaffoldConfig,
) -> (SecurityManifest, GeneratedIdentityKeys) {
    let server = generate_identity_keys();

    let mut viewer_scopes = vec!["records:read".to_string()];
    let mut member_scopes = vec!["records:read".to_string(), "records:write".to_string()];
    let mut admin_scopes = vec![
        "records:read".to_string(),
        "records:write".to_string(),
        "admin:manage".to_string(),
    ];

    if cfg.has(ScaffoldFeature::ReactiveEvents) {
        viewer_scopes.push("events:subscribe".into());
        member_scopes.push("events:subscribe".into());
        admin_scopes.push("events:subscribe".into());
    }
    if cfg.has(ScaffoldFeature::NosqlKv) {
        viewer_scopes.push("projections:read".into());
        member_scopes.push("projections:read".into());
        member_scopes.push("projections:write".into());
        admin_scopes.push("projections:read".into());
        admin_scopes.push("projections:write".into());
    }
    if cfg.has(ScaffoldFeature::ObjectStorage) {
        member_scopes.push("files:write".into());
        admin_scopes.push("files:write".into());
    }

    let member_a = make_identity("kid-member-a", "tenant-alpha", "member", &member_scopes);
    let member_b = make_identity("kid-member-b", "tenant-bravo", "member", &member_scopes);
    let viewer = make_identity("kid-viewer-1", "readonly-auditor", "viewer", &viewer_scopes);
    let admin = make_identity("kid-admin-1", "platform-admin", "admin", &admin_scopes);

    let mut roles = BTreeMap::new();
    roles.insert("viewer".into(), viewer_scopes);
    roles.insert("member".into(), member_scopes);
    roles.insert("admin".into(), admin_scopes);

    // Core 4 routes MUST remain first so primary collection/mutation/BOLA/admin probes target `/v1/records`
    let mut routes = vec![
        RoutePermission {
            method: "GET".into(),
            path: "/v1/records".into(),
            required_role: None,
            required_scope: "records:read".into(),
            is_state_mutating: false,
            is_collection: true,
            is_tenant_scoped_object: false,
            sample_valid_body: None,
        },
        RoutePermission {
            method: "POST".into(),
            path: "/v1/records".into(),
            required_role: None,
            required_scope: "records:write".into(),
            is_state_mutating: true,
            is_collection: false,
            is_tenant_scoped_object: false,
            sample_valid_body: Some(json!({
                "title": "Prescriptive Boilerplate Record",
                "classification": "CONFIDENTIAL"
            })),
        },
        RoutePermission {
            method: "GET".into(),
            path: "/v1/records/{id}".into(),
            required_role: None,
            required_scope: "records:read".into(),
            is_state_mutating: false,
            is_collection: false,
            is_tenant_scoped_object: true,
            sample_valid_body: None,
        },
        RoutePermission {
            method: "GET".into(),
            path: "/v1/admin/audit-summary".into(),
            required_role: Some("admin".into()),
            required_scope: "admin:manage".into(),
            is_state_mutating: false,
            is_collection: false,
            is_tenant_scoped_object: false,
            sample_valid_body: None,
        },
    ];

    let mut sql_fingerprints = vec![
        "SELECT id, title, classification FROM records WHERE owner_id = $1 LIMIT $2".to_string(),
        "SELECT id, title, classification FROM records WHERE id = $1 AND owner_id = $2".to_string(),
        "INSERT INTO records (id, owner_id, title, classification) VALUES ($1, $2, $3, $4)"
            .to_string(),
        "SELECT COUNT(*) FROM records".to_string(),
    ];

    let mut allowed_domains = Vec::new();

    if cfg.has(ScaffoldFeature::ReactiveEvents) {
        routes.push(RoutePermission {
            method: "GET".into(),
            path: "/v1/events/stream".into(),
            required_role: None,
            required_scope: "events:subscribe".into(),
            is_state_mutating: false,
            is_collection: false,
            is_tenant_scoped_object: false,
            sample_valid_body: None,
        });
        sql_fingerprints.push(
            "INSERT INTO outbox_events (event_id, owner_id, topic, resource_id, summary) VALUES ($1, $2, $3, $4, $5)"
                .into(),
        );
        sql_fingerprints.push(
            "SELECT seq, event_id, topic, resource_id, summary FROM outbox_events WHERE owner_id = $1 AND seq > $2 ORDER BY seq ASC LIMIT $3"
                .into(),
        );
    }

    if cfg.has(ScaffoldFeature::NosqlKv) {
        routes.push(RoutePermission {
            method: "POST".into(),
            path: "/v1/projections".into(),
            required_role: None,
            required_scope: "projections:write".into(),
            is_state_mutating: true,
            is_collection: false,
            is_tenant_scoped_object: false,
            sample_valid_body: Some(json!({
                "namespace": "ui-dashboard",
                "payload_json": "{\"theme\":\"dark\"}"
            })),
        });
        routes.push(RoutePermission {
            method: "GET".into(),
            path: "/v1/projections/{id}".into(),
            required_role: None,
            required_scope: "projections:read".into(),
            is_state_mutating: false,
            is_collection: false,
            is_tenant_scoped_object: false,
            sample_valid_body: None,
        });
    }

    if cfg.has(ScaffoldFeature::ObjectStorage) {
        routes.push(RoutePermission {
            method: "POST".into(),
            path: "/v1/files/upload-ticket".into(),
            required_role: None,
            required_scope: "files:write".into(),
            is_state_mutating: true,
            is_collection: false,
            is_tenant_scoped_object: false,
            sample_valid_body: Some(json!({
                "filename": "statement.pdf",
                "content_type": "application/pdf",
                "size_bytes": 4096,
                "sha256_hex": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            })),
        });
        sql_fingerprints.push(
            "INSERT INTO blob_tickets (ticket_id, owner_id, object_key, content_type, size_bytes, sha256_hex) VALUES ($1, $2, $3, $4, $5, $6)"
                .into(),
        );
        allowed_domains.push("PUT https://storage-vault.internal/uploads/".into());
    }

    if cfg.has(ScaffoldFeature::AuditTrail) {
        routes.push(RoutePermission {
            method: "GET".into(),
            path: "/v1/admin/audit-chain".into(),
            required_role: Some("admin".into()),
            required_scope: "admin:manage".into(),
            is_state_mutating: false,
            is_collection: false,
            is_tenant_scoped_object: false,
            sample_valid_body: None,
        });
        sql_fingerprints.push(
            "INSERT INTO security_audit_log (actor_subject, action, target_id, prev_hash, entry_hash) VALUES ($1, $2, $3, $4, $5)"
                .into(),
        );
        sql_fingerprints.push(
            "SELECT seq, actor_subject, action, target_id, prev_hash, entry_hash FROM security_audit_log ORDER BY seq ASC LIMIT $1"
                .into(),
        );
    }

    if cfg.has(ScaffoldFeature::BackgroundJobs) {
        sql_fingerprints.push(
            "INSERT INTO job_queue (job_id, owner_id, job_kind, payload_json, max_attempts) VALUES ($1, $2, $3, $4, $5)"
                .into(),
        );
    }

    if cfg.has(ScaffoldFeature::OutboundClient) {
        allowed_domains.push("POST https://partner-api.internal/v1/".into());
    }

    if cfg.has(ScaffoldFeature::Observability) {
        routes.push(RoutePermission {
            method: "GET".into(),
            path: "/v1/admin/health".into(),
            required_role: Some("admin".into()),
            required_scope: "admin:manage".into(),
            is_state_mutating: false,
            is_collection: false,
            is_tenant_scoped_object: false,
            sample_valid_body: None,
        });
    }

    let rethinkdb_policy = if cfg.nosql == NoSqlBackend::Rethinkdb
        || cfg.broker == BrokerBackend::RethinkdbChangefeeds
    {
        let mut allowed_tables = Vec::new();
        if cfg.has(ScaffoldFeature::NosqlKv) {
            allowed_tables.push("projections".into());
        }
        if cfg.has(ScaffoldFeature::ReactiveEvents) {
            allowed_tables.push("outbox_events".into());
        }
        if allowed_tables.is_empty() {
            allowed_tables.push("records".into());
        }
        Some(RethinkDbPolicy {
            enforce_table_allowlist: true,
            allowed_tables,
            allow_changefeeds: cfg.broker == BrokerBackend::RethinkdbChangefeeds
                || cfg.has(ScaffoldFeature::ReactiveEvents),
        })
    } else {
        None
    };

    let redis_policy = if cfg.nosql == NoSqlBackend::RedisKv
        || cfg.broker == BrokerBackend::RedisStreams
    {
        Some(RedisPolicy {
            required_key_prefix: format!("{app_name}:"),
            allow_streams: cfg.broker == BrokerBackend::RedisStreams,
            allow_pubsub: cfg.has(ScaffoldFeature::ReactiveEvents),
            max_frame_bytes: 262_144,
        })
    } else {
        None
    };

    let rabbitmq_policy = if cfg.broker == BrokerBackend::Rabbitmq {
        Some(RabbitMqPolicy {
            allowed_vhost: "/".into(),
            allowed_publish_exchanges: vec![format!("{app_name}.events")],
            allowed_consume_queues: vec![format!("{app_name}.events.stream")],
            allow_wildcard_bindings: false,
            max_message_bytes: 262_144,
        })
    } else {
        None
    };

    let s3_policy = if cfg.has(ScaffoldFeature::ObjectStorage) {
        Some(S3Policy {
            region: "us-east-1".into(),
            allowed_bucket: format!("{app_name}-objects"),
            allowed_prefixes: vec!["tenants/".into()],
            encrypt_objects: true,
            max_object_bytes: 10 * 1024 * 1024,
        })
    } else {
        None
    };

    let manifest = SecurityManifest {
        app: AppConfig {
            name: app_name.into(),
            version: "0.1.0".into(),
            runtime,
            base_url: "http://127.0.0.1:8443".into(),
            openapi_path: "openapi.json".into(),
            allow_loopback_http_in_dev: true,
            openapi_sha256: None,
            binary_sha256: None,
        },
        crypto: CryptoPolicy {
            require_pki_request_signing: true,
            require_nonce_anti_replay: true,
            max_clock_skew_secs: 60,
            require_server_response_signing: true,
            require_payload_encryption: true,
            server_key_id: format!("srv-{app_name}"),
            server_ed25519_public_key_hex: server.ed25519_public_hex.clone(),
            server_x25519_public_key_hex: server.x25519_public_hex.clone(),
            identities: vec![member_a, member_b, viewer, admin],
        },
        budgets: PayloadBudgets {
            max_request_body_bytes: 16_384,
            max_response_body_bytes: 65_536,
            max_page_limit: 50,
            max_json_depth: 16,
            require_rate_limit_headers: true,
        },
        rbac: RbacPolicy { roles, routes },
        sql_policy: SqlPolicy {
            enforce_ast_allowlist: true,
            allowed_ast_fingerprints: sql_fingerprints,
            shield_inprocess_sql: false,
        },
        rethinkdb_policy,
        redis_policy,
        rabbitmq_policy,
        s3_policy,
        webhook_ingress: None,
        pq_hybrid_policy: None,
        storage_encryption: None,
        egress_policy: EgressPolicy {
            default_deny: true,
            allowed_domains,
        },
        audit_hooks: Some(AuditHooksConfig {
            error_redaction_probe_path: Some("/v1/_audit/error-probe".into()),
            sql_telemetry_path: Some("/v1/_audit/sql-telemetry".into()),
            egress_containment_probe_path: Some("/v1/_audit/egress-probe".into()),
            filesystem_containment_probe_path: Some("/v1/_audit/fs-probe".into()),
        }),
    };

    (manifest, server)
}

pub fn build_prescriptive_openapi(app_name: &str) -> Value {
    build_prescriptive_openapi_with_options(app_name, &ScaffoldOptions::default().resolve())
}

pub fn build_prescriptive_openapi_with_options(
    app_name: &str,
    cfg: &ResolvedScaffoldConfig,
) -> Value {
    let mut spec = json!({
        "openapi": "3.0.3",
        "info": { "title": app_name, "version": "0.1.0" },
        "paths": {
            "/v1/records": {
                "get": {
                    "parameters": [{
                        "name": "limit",
                        "in": "query",
                        "required": false,
                        "schema": { "type": "integer", "minimum": 1, "maximum": 50 }
                    }],
                    "responses": {
                        "200": {
                            "description": "Encrypted record list",
                            "content": {
                                "application/vnd.adamant-envelope+json": {
                                    "schema": { "$ref": "#/components/schemas/RecordListResponse" }
                                }
                            }
                        }
                    }
                },
                "post": {
                    "requestBody": {
                        "required": true,
                        "content": {
                            "application/vnd.adamant-envelope+json": {
                                "schema": { "$ref": "#/components/schemas/CreateRecordRequest" }
                            }
                        }
                    },
                    "responses": {
                        "201": {
                            "description": "Created record",
                            "content": {
                                "application/vnd.adamant-envelope+json": {
                                    "schema": { "$ref": "#/components/schemas/RecordDto" }
                                }
                            }
                        }
                    }
                }
            },
            "/v1/records/{id}": {
                "get": {
                    "parameters": [{
                        "name": "id",
                        "in": "path",
                        "required": true,
                        "schema": { "type": "string", "format": "uuid" }
                    }],
                    "responses": {
                        "200": {
                            "description": "Single record",
                            "content": {
                                "application/vnd.adamant-envelope+json": {
                                    "schema": { "$ref": "#/components/schemas/RecordDto" }
                                }
                            }
                        }
                    }
                }
            },
            "/v1/admin/audit-summary": {
                "get": {
                    "responses": {
                        "200": {
                            "description": "Admin summary",
                            "content": {
                                "application/vnd.adamant-envelope+json": {
                                    "schema": { "$ref": "#/components/schemas/AdminSummaryDto" }
                                }
                            }
                        }
                    }
                }
            }
        },
        "components": {
            "schemas": {
                "CreateRecordRequest": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["title", "classification"],
                    "properties": {
                        "title": { "type": "string", "minLength": 1, "maxLength": 120 },
                        "classification": {
                            "type": "string",
                            "enum": ["INTERNAL", "CONFIDENTIAL", "RESTRICTED"]
                        }
                    }
                },
                "RecordDto": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["id", "title", "classification"],
                    "properties": {
                        "id": { "type": "string", "format": "uuid" },
                        "title": { "type": "string", "maxLength": 120 },
                        "classification": {
                            "type": "string",
                            "enum": ["INTERNAL", "CONFIDENTIAL", "RESTRICTED"]
                        }
                    }
                },
                "RecordListResponse": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["items", "page_limit"],
                    "properties": {
                        "items": {
                            "type": "array",
                            "maxItems": 50,
                            "items": { "$ref": "#/components/schemas/RecordDto" }
                        },
                        "page_limit": { "type": "integer", "minimum": 1, "maximum": 50 }
                    }
                },
                "AdminSummaryDto": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["total_records"],
                    "properties": {
                        "total_records": { "type": "integer", "minimum": 0, "maximum": 1000000 }
                    }
                }
            }
        }
    });

    if cfg.has(ScaffoldFeature::ReactiveEvents) {
        spec["paths"]["/v1/events/stream"] = json!({
            "get": {
                "parameters": [
                    {
                        "name": "after_seq",
                        "in": "query",
                        "required": false,
                        "schema": { "type": "integer", "minimum": 0, "maximum": 1000000000 }
                    },
                    {
                        "name": "limit",
                        "in": "query",
                        "required": false,
                        "schema": { "type": "integer", "minimum": 1, "maximum": 50 }
                    }
                ],
                "responses": {
                    "200": {
                        "description": "Tenant-scoped AEAD-encrypted reactive event batch",
                        "content": {
                            "application/vnd.adamant-envelope+json": {
                                "schema": { "$ref": "#/components/schemas/EventStreamBatchDto" }
                            }
                        }
                    }
                }
            }
        });
        spec["components"]["schemas"]["ReactiveEventDto"] = json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["seq", "event_id", "topic", "resource_id", "summary"],
            "properties": {
                "seq": { "type": "integer", "minimum": 1, "maximum": 1000000000 },
                "event_id": { "type": "string", "format": "uuid" },
                "topic": { "type": "string", "minLength": 1, "maxLength": 64 },
                "resource_id": { "type": "string", "format": "uuid" },
                "summary": { "type": "string", "minLength": 1, "maxLength": 160 }
            }
        });
        spec["components"]["schemas"]["EventStreamBatchDto"] = json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["broker_backend", "next_seq", "events"],
            "properties": {
                "broker_backend": {
                    "type": "string",
                    "enum": ["in-memory", "nats-jetstream", "redis-streams", "rabbitmq", "kafka", "rethinkdb-changefeeds"]
                },
                "next_seq": { "type": "integer", "minimum": 0, "maximum": 1000000000 },
                "events": {
                    "type": "array",
                    "maxItems": 50,
                    "items": { "$ref": "#/components/schemas/ReactiveEventDto" }
                }
            }
        });
    }

    if cfg.has(ScaffoldFeature::NosqlKv) {
        spec["paths"]["/v1/projections"] = json!({
            "post": {
                "requestBody": {
                    "required": true,
                    "content": {
                        "application/vnd.adamant-envelope+json": {
                            "schema": { "$ref": "#/components/schemas/UpsertProjectionRequest" }
                        }
                    }
                },
                "responses": {
                    "201": {
                        "description": "Created typed tenant-keyed NoSQL projection",
                        "content": {
                            "application/vnd.adamant-envelope+json": {
                                "schema": { "$ref": "#/components/schemas/ProjectionDto" }
                            }
                        }
                    }
                }
            }
        });
        spec["paths"]["/v1/projections/{id}"] = json!({
            "get": {
                "parameters": [{
                    "name": "id",
                    "in": "path",
                    "required": true,
                    "schema": { "type": "string", "format": "uuid" }
                }],
                "responses": {
                    "200": {
                        "description": "Tenant-keyed NoSQL projection",
                        "content": {
                            "application/vnd.adamant-envelope+json": {
                                "schema": { "$ref": "#/components/schemas/ProjectionDto" }
                            }
                        }
                    }
                }
            }
        });
        spec["components"]["schemas"]["UpsertProjectionRequest"] = json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["namespace", "payload_json"],
            "properties": {
                "namespace": { "type": "string", "minLength": 1, "maxLength": 64 },
                "payload_json": { "type": "string", "minLength": 2, "maxLength": 2048 }
            }
        });
        spec["components"]["schemas"]["ProjectionDto"] = json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["id", "nosql_backend", "namespace", "payload_json"],
            "properties": {
                "id": { "type": "string", "format": "uuid" },
                "nosql_backend": {
                    "type": "string",
                    "enum": ["redis-kv", "dynamodb-doc", "rethinkdb"]
                },
                "namespace": { "type": "string", "minLength": 1, "maxLength": 64 },
                "payload_json": { "type": "string", "minLength": 2, "maxLength": 2048 }
            }
        });
    }

    if cfg.has(ScaffoldFeature::ObjectStorage) {
        spec["paths"]["/v1/files/upload-ticket"] = json!({
            "post": {
                "requestBody": {
                    "required": true,
                    "content": {
                        "application/vnd.adamant-envelope+json": {
                            "schema": { "$ref": "#/components/schemas/CreateUploadTicketRequest" }
                        }
                    }
                },
                "responses": {
                    "201": {
                        "description": "SHA-256 & MIME-pinned upload ticket",
                        "content": {
                            "application/vnd.adamant-envelope+json": {
                                "schema": { "$ref": "#/components/schemas/UploadTicketDto" }
                            }
                        }
                    }
                }
            }
        });
        spec["components"]["schemas"]["CreateUploadTicketRequest"] = json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["filename", "content_type", "size_bytes", "sha256_hex"],
            "properties": {
                "filename": { "type": "string", "minLength": 1, "maxLength": 120 },
                "content_type": {
                    "type": "string",
                    "enum": ["application/pdf", "image/png", "image/jpeg", "text/csv"]
                },
                "size_bytes": { "type": "integer", "minimum": 1, "maximum": 10485760 },
                "sha256_hex": { "type": "string", "minLength": 64, "maxLength": 64 }
            }
        });
        spec["components"]["schemas"]["UploadTicketDto"] = json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["ticket_id", "object_key", "content_type", "max_bytes", "sha256_hex"],
            "properties": {
                "ticket_id": { "type": "string", "format": "uuid" },
                "object_key": { "type": "string", "minLength": 1, "maxLength": 200 },
                "content_type": {
                    "type": "string",
                    "enum": ["application/pdf", "image/png", "image/jpeg", "text/csv"]
                },
                "max_bytes": { "type": "integer", "minimum": 1, "maximum": 10485760 },
                "sha256_hex": { "type": "string", "minLength": 64, "maxLength": 64 }
            }
        });
    }

    if cfg.has(ScaffoldFeature::AuditTrail) {
        spec["paths"]["/v1/admin/audit-chain"] = json!({
            "get": {
                "responses": {
                    "200": {
                        "description": "SHA-256 hash-chained audit ledger verification summary",
                        "content": {
                            "application/vnd.adamant-envelope+json": {
                                "schema": { "$ref": "#/components/schemas/AuditChainStatusDto" }
                            }
                        }
                    }
                }
            }
        });
        spec["components"]["schemas"]["AuditChainStatusDto"] = json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["entries_count", "head_sha256", "chain_intact"],
            "properties": {
                "entries_count": { "type": "integer", "minimum": 0, "maximum": 1000000000 },
                "head_sha256": { "type": "string", "minLength": 64, "maxLength": 64 },
                "chain_intact": { "type": "boolean" }
            }
        });
    }

    if cfg.has(ScaffoldFeature::Observability) {
        spec["paths"]["/v1/admin/health"] = json!({
            "get": {
                "responses": {
                    "200": {
                        "description": "PKI-scoped zero-leak operational health summary",
                        "content": {
                            "application/vnd.adamant-envelope+json": {
                                "schema": { "$ref": "#/components/schemas/HealthStatusDto" }
                            }
                        }
                    }
                }
            }
        });
        spec["components"]["schemas"]["HealthStatusDto"] = json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["status", "sql_backend", "enabled_features"],
            "properties": {
                "status": { "type": "string", "enum": ["HEALTHY"] },
                "sql_backend": { "type": "string", "enum": ["sqlite", "postgres", "mariadb"] },
                "enabled_features": {
                    "type": "array",
                    "maxItems": 16,
                    "items": { "type": "string", "maxLength": 32 }
                }
            }
        });
    }

    spec
}
