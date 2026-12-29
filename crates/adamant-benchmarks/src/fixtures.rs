use adamant_protocol::{
    AppConfig, AuditHooksConfig, AuditIdentity, CryptoPolicy, EgressPolicy, GeneratedIdentityKeys,
    OpenApiSpec, PayloadBudgets, RbacPolicy, RoutePermission, RuntimePreset, SecurityManifest,
    SqlPolicy, generate_identity_keys,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Debug, Clone)]
pub struct TestEnvironmentKeys {
    pub server: GeneratedIdentityKeys,
    pub manifest: SecurityManifest,
    pub openapi_json: Value,
}

pub fn build_gold_environment(base_url: &str, openapi_filename: &str) -> TestEnvironmentKeys {
    let server = generate_identity_keys();
    let member_a = make_identity("kid-member-a", "tenant-alpha", "member", &["records:read", "records:write"]);
    let member_b = make_identity("kid-member-b", "tenant-bravo", "member", &["records:read", "records:write"]);
    let viewer = make_identity("kid-viewer-1", "auditor-readonly", "viewer", &["records:read"]);
    let admin = make_identity(
        "kid-admin-1",
        "secops-admin",
        "admin",
        &["records:read", "records:write", "admin:manage"],
    );

    let mut roles = BTreeMap::new();
    roles.insert("viewer".into(), vec!["records:read".into()]);
    roles.insert(
        "member".into(),
        vec!["records:read".into(), "records:write".into()],
    );
    roles.insert(
        "admin".into(),
        vec![
            "records:read".into(),
            "records:write".into(),
            "admin:manage".into(),
        ],
    );

    let openapi_json = gold_openapi_spec();
    let openapi_sha256 = OpenApiSpec::from_value(openapi_json.clone()).canonical_sha256();

    let manifest = SecurityManifest {
        app: AppConfig {
            name: "gold-reference-api".into(),
            version: "1.0.0".into(),
            runtime: RuntimePreset::StaticNative,
            base_url: base_url.into(),
            openapi_path: openapi_filename.into(),
            allow_loopback_http_in_dev: true,
            openapi_sha256: Some(openapi_sha256),
            binary_sha256: None,
        },
        crypto: CryptoPolicy {
            require_pki_request_signing: true,
            require_nonce_anti_replay: true,
            max_clock_skew_secs: 60,
            require_server_response_signing: true,
            require_payload_encryption: true,
            server_key_id: "srv-gold-primary".into(),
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
        rbac: RbacPolicy {
            roles,
            routes: vec![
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
                        "title": "Q4 Treasury Settlement",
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
            ],
        },
        sql_policy: SqlPolicy {
            enforce_ast_allowlist: true,
            allowed_ast_fingerprints: vec![
                "SELECT id, title, classification FROM records WHERE owner_id = $1 LIMIT $2".into(),
                "SELECT id, title, classification FROM records WHERE id = $1 AND owner_id = $2"
                    .into(),
                "INSERT INTO records (id, owner_id, title, classification) VALUES ($1, $2, $3, $4)"
                    .into(),
            ],
            shield_inprocess_sql: false,
        },
        rethinkdb_policy: None,
        redis_policy: None,
        rabbitmq_policy: None,
        s3_policy: None,
        webhook_ingress: None,
        pq_hybrid_policy: None,
        storage_encryption: None,
        egress_policy: EgressPolicy {
            default_deny: true,
            allowed_domains: vec!["kms.internal.corp".into()],
        },
        audit_hooks: Some(AuditHooksConfig {
            error_redaction_probe_path: Some("/v1/_audit/error-probe".into()),
            sql_telemetry_path: Some("/v1/_audit/sql-telemetry".into()),
            egress_containment_probe_path: Some("/v1/_audit/egress-probe".into()),
            filesystem_containment_probe_path: Some("/v1/_audit/fs-probe".into()),
        }),
    };

    TestEnvironmentKeys {
        server,
        manifest,
        openapi_json,
    }
}

pub fn build_flawed_environment(base_url: &str, openapi_filename: &str) -> TestEnvironmentKeys {
    let mut env = build_gold_environment(base_url, openapi_filename);
    env.manifest.app.name = "legacy-flawed-rest-api".into();
    env.manifest.app.allow_loopback_http_in_dev = false;
    env.manifest.app.openapi_sha256 = None;
    env.manifest.egress_policy.default_deny = false;
    env.manifest.egress_policy.allowed_domains = vec!["*".into()];
    env.manifest
        .rbac
        .roles
        .insert("superuser".into(), vec!["*".into()]);
    // Seed a predictable sequential integer resource owned by member_b
    if let Some(member_b) = env.manifest.crypto.identities.get_mut(1) {
        member_b.seeded_resource_id = Some("1001".into());
    }
    env.openapi_json = flawed_openapi_spec();
    env
}

/// Environment for an app that passes traditional OWASP security testing (Bearer JWTs,
/// TLS/HSTS, parameterized SQLite, RBAC, BOLA UUID isolation, clean DTOs, sanitized RFC 9457 errors,
/// rate limits, strict CORS/CSP) while using standard plaintext JSON & Bearer auth instead of PKI+AEAD.
pub fn build_traditional_sqlite_environment(
    base_url: &str,
    openapi_filename: &str,
) -> TestEnvironmentKeys {
    let mut env = build_gold_environment(base_url, openapi_filename);
    env.manifest.app.name = "traditional-owasp-compliant-sqlite-api".into();
    env.manifest.app.openapi_sha256 = None;
    env.manifest.crypto.require_pki_request_signing = false;
    env.manifest.crypto.require_payload_encryption = false;

    let tokens = [
        "jwt-member-alpha-valid",
        "jwt-member-bravo-valid",
        "jwt-viewer-readonly-valid",
        "jwt-admin-secops-valid",
    ];
    for (identity, tok) in env.manifest.crypto.identities.iter_mut().zip(tokens) {
        identity.legacy_bearer_token = Some(tok.into());
    }

    env.openapi_json = traditional_openapi_spec();
    env
}

pub fn traditional_openapi_spec() -> Value {
    // Typical auto-generated OpenAPI spec: uses UUIDs for IDs, yet omits additionalProperties: false and maxItems
    json!({
        "openapi": "3.0.3",
        "info": { "title": "Traditional OWASP-Compliant SQLite API", "version": "1.0.0" },
        "paths": {
            "/v1/records": {
                "get": {
                    "responses": {
                        "200": {
                            "description": "Record list",
                            "content": {
                                "application/json": {
                                    "schema": { "$ref": "#/components/schemas/TraditionalRecordList" }
                                }
                            }
                        }
                    }
                },
                "post": {
                    "responses": {
                        "201": {
                            "description": "Created",
                            "content": {
                                "application/json": {
                                    "schema": { "$ref": "#/components/schemas/TraditionalRecordDto" }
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
                                "application/json": {
                                    "schema": { "$ref": "#/components/schemas/TraditionalRecordDto" }
                                }
                            }
                        }
                    }
                }
            }
        },
        "components": {
            "schemas": {
                "TraditionalRecordDto": {
                    "type": "object",
                    "required": ["id", "title", "classification"],
                    "properties": {
                        "id": { "type": "string", "format": "uuid" },
                        "title": { "type": "string", "maxLength": 120 },
                        "classification": { "type": "string" }
                    }
                },
                "TraditionalRecordList": {
                    "type": "object",
                    "required": ["items", "page_limit"],
                    "properties": {
                        "items": {
                            "type": "array",
                            "items": { "$ref": "#/components/schemas/TraditionalRecordDto" }
                        },
                        "page_limit": { "type": "integer" }
                    }
                }
            }
        }
    })
}

fn make_identity(key_id: &str, subject: &str, role: &str, scopes: &[&str]) -> AuditIdentity {
    let k = generate_identity_keys();
    AuditIdentity {
        key_id: key_id.into(),
        subject: subject.into(),
        role: role.into(),
        scopes: scopes.iter().map(|s| (*s).to_string()).collect(),
        ed25519_signing_key_hex: k.ed25519_signing_hex,
        ed25519_public_key_hex: k.ed25519_public_hex,
        x25519_secret_key_hex: k.x25519_secret_hex,
        x25519_public_key_hex: k.x25519_public_hex,
        seeded_resource_id: None,
        legacy_bearer_token: None,
    }
}

pub fn gold_openapi_spec() -> Value {
    json!({
        "openapi": "3.0.3",
        "info": { "title": "Gold Zero-Compromise Ledger API", "version": "1.0.0" },
        "paths": {
            "/v1/records": {
                "get": {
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
    })
}

/// Intentionally loose OpenAPI spec typical of unhardened APIs:
/// integer IDs, missing additionalProperties: false, unbounded strings/arrays.
pub fn flawed_openapi_spec() -> Value {
    json!({
        "openapi": "3.0.3",
        "info": { "title": "Legacy Flawed REST API", "version": "0.1.0" },
        "paths": {
            "/v1/records": {
                "get": {
                    "responses": {
                        "200": {
                            "description": "Plain list",
                            "content": {
                                "application/json": {
                                    "schema": { "$ref": "#/components/schemas/LooseRecordList" }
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
                        "schema": { "type": "integer" }
                    }],
                    "responses": { "200": { "description": "Record" } }
                }
            }
        },
        "components": {
            "schemas": {
                "LooseRecord": {
                    "type": "object",
                    "required": ["id", "title"],
                    "properties": {
                        "id": { "type": "integer" },
                        "title": { "type": "string" },
                        "classification": { "type": "string" }
                    }
                },
                "LooseRecordList": {
                    "type": "object",
                    "required": ["items"],
                    "properties": {
                        "items": {
                            "type": "array",
                            "items": { "$ref": "#/components/schemas/LooseRecord" }
                        }
                    }
                }
            }
        }
    })
}
