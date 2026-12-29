#![forbid(unsafe_code)]

pub mod db_tls;
pub mod egress_proxy;
pub mod encrypted_vault;
pub mod http_gate;
pub mod l7_egress_dpi;
pub mod linux_cage;
pub mod mariadb_firewall;
pub mod ops_runtime;
pub mod preflight;
pub mod rabbitmq_firewall;
pub mod redis_firewall;
pub mod rethinkdb_firewall;
pub mod s3_gateway;
pub mod sql_firewall;

pub use db_tls::{DbUpstreamTlsConfig, MaybeTlsDbStream};
pub use egress_proxy::{DomainEgressProxy, EgressTelemetry, extract_tls_client_hello_sni};
pub use encrypted_vault::{
    EncryptedVaultMountSpec, EncryptedVaultSupervisorHandle, VAULT_MAGIC,
    child_unseal_and_pass_tmpfs_fd, derive_vault_master_key, prepare_vault_handshake_listener,
    seal_directory_to_vault_bytes, seal_directory_to_vault_file, unseal_vault_bytes_to_directory,
    unseal_vault_file_to_directory,
};
pub use http_gate::{
    CapsuleGateConfig, spawn_capsule_http_gate, spawn_capsule_http_gate_with_extensions,
    spawn_unix_to_tcp_bridge,
};
pub use l7_egress_dpi::{
    EgressPhantomCredential, EphemeralCapsuleCa, L7DpiLimits, L7UrlContract, ParsedEgressRule,
};
pub use linux_cage::{
    CagePolicy, acquire_exclusive_capsule_dir_lock, apply_current_process_kernel_cage,
    apply_current_process_kernel_cage_with_vault, build_hardened_env,
    harden_process_memory_and_umask, scrub_log_line, write_combined_egress_ca_bundle,
};
pub use mariadb_firewall::MariaDbWireFirewall;
pub use ops_runtime::{
    CapsuleOpsMetrics, CapsuleRuntimeExtensions, DynamicCallerTrustOverlay,
    DynamicCallerTrustStore, spawn_ops_metrics_listener, verify_inbound_webhook_signature,
};
pub use preflight::{
    AllOrNothingStackCheck, run_capsule_preflight_self_audit,
    verify_all_or_nothing_stack_invariants, wait_for_upstream_ready,
};
pub use rabbitmq_firewall::{
    AMQP_0_9_1_HEADER, AmqpFirewallConfig, AmqpFirewallTelemetry, AmqpWireFirewall,
    build_amqp_connection_close,
};
pub use redis_firewall::{
    RedisDenyReason, RedisFirewallConfig, RedisFirewallTelemetry, RedisWireFirewall,
    encode_resp_command, validate_redis_command,
};
pub use rethinkdb_firewall::{
    RETHINKDB_V1_0_MAGIC, RethinkDbFirewallConfig, RethinkDbFirewallTelemetry,
    RethinkDbWireFirewall,
};
pub use s3_gateway::{
    S3_AEAD_MAGIC, S3GatewayConfig, S3GatewayTelemetry, S3WireGateway,
    compute_aws_sigv4_authorization, format_amz_timestamps, seal_s3_object, unseal_s3_object,
};
pub use sql_firewall::{PgWireFirewall, SqlFirewallConfig, SqlFirewallTelemetry};
