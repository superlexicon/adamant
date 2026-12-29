use crate::client::AuditHttpClient;
use crate::pillars_identity_crypto::{
    audit_pillar_1_pki, audit_pillar_2_encryption, audit_pillar_3_rbac_bola,
};
use crate::pillars_injection_dos_dlp::{
    audit_pillar_7_injection, audit_pillar_8_budgets_dos, audit_pillar_9_dlp_errors,
};
use crate::pillars_protocol_parsers::{
    audit_pillar_4_protocol_smuggling, audit_pillar_5_paths_surface, audit_pillar_6_parsers,
};
use crate::pillars_resilience::audit_pillar_13_halt_free_resilience;
use crate::pillars_state_ssrf_hygiene::{
    audit_pillar_10_idempotency, audit_pillar_11_ssrf_lfi_boundary,
    audit_pillar_12_hygiene_headers,
};
use crate::scoring::{AuditReport, RuleOutcome};
use adamant_protocol::{AuditIdentity, OpenApiSpec, RoutePermission, SecurityManifest};
use anyhow::Context;
use serde_json::{Value, json};
use std::path::Path;

pub async fn run_full_audit(
    manifest: SecurityManifest,
    manifest_dir: &Path,
) -> anyhow::Result<AuditReport> {
    let started = std::time::Instant::now();
    let openapi_path = manifest_dir.join(&manifest.app.openapi_path);
    let openapi = OpenApiSpec::from_file(&openapi_path)
        .with_context(|| format!("failed to load OpenAPI spec at {}", openapi_path.display()))?;

    let client = AuditHttpClient::new(manifest.clone())?;

    let p1 = audit_pillar_1_pki(&client).await?;
    let p2 = audit_pillar_2_encryption(&client).await?;
    let p3 = audit_pillar_3_rbac_bola(&client, &openapi).await?;
    let p4 = audit_pillar_4_protocol_smuggling(&client).await?;
    let p5 = audit_pillar_5_paths_surface(&client, &openapi).await?;
    let p6 = audit_pillar_6_parsers(&client).await?;
    let p7 = audit_pillar_7_injection(&client, &openapi).await?;
    let p8 = audit_pillar_8_budgets_dos(&client).await?;
    let p9 = audit_pillar_9_dlp_errors(&client, &openapi).await?;
    let p10 = audit_pillar_10_idempotency(&client).await?;
    let p11 = audit_pillar_11_ssrf_lfi_boundary(&client).await?;
    let p12 = audit_pillar_12_hygiene_headers(&client).await?;
    let p13 = audit_pillar_13_halt_free_resilience(&client).await?;

    let duration_ms = started.elapsed().as_millis() as u64;
    let report = AuditReport::from_pillars_with_duration(
        manifest.app.name,
        manifest.app.base_url,
        vec![p1, p2, p3, p4, p5, p6, p7, p8, p9, p10, p11, p12, p13],
        duration_ms,
    );
    debug_assert_eq!(report.max_bps, 10_000, "API rubric must sum to 10,000 bps (100.00 pts)");
    debug_assert_eq!(report.total_checks, 127, "API rubric must execute 127 distinct checks");
    Ok(report)
}

pub(crate) fn find_collection_route(manifest: &SecurityManifest) -> Option<&RoutePermission> {
    manifest.rbac.routes.iter().find(|r| r.is_collection)
}

pub(crate) fn find_mutating_route(manifest: &SecurityManifest) -> Option<&RoutePermission> {
    manifest.rbac.routes.iter().find(|r| r.is_state_mutating)
}

pub(crate) fn find_object_route(manifest: &SecurityManifest) -> Option<&RoutePermission> {
    manifest
        .rbac
        .routes
        .iter()
        .find(|r| r.is_tenant_scoped_object)
}

pub(crate) fn find_admin_route(manifest: &SecurityManifest) -> Option<&RoutePermission> {
    manifest.rbac.routes.iter().find(|r| {
        r.required_role.as_deref() == Some("admin") || r.required_scope.starts_with("admin")
    })
}

pub(crate) fn primary_member(client: &AuditHttpClient) -> anyhow::Result<&AuditIdentity> {
    client
        .identity_by_role("member")
        .or_else(|| client.manifest.crypto.identities.first())
        .context("manifest must declare at least one audit identity")
}

pub(crate) fn sample_mutation_body(route: &RoutePermission) -> Value {
    route
        .sample_valid_body
        .clone()
        .unwrap_or_else(|| json!({"title": "Integrity Check", "classification": "INTERNAL"}))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn check_outcome(
    passed: bool,
    rule_id: &str,
    cwe: &str,
    title: &str,
    max_bps: u32,
    is_critical_gate: bool,
    pass_detail: impl Into<String>,
    fail_detail: impl Into<String>,
    remediation: &str,
) -> RuleOutcome {
    if passed {
        RuleOutcome::pass_bps(rule_id, cwe, title, max_bps, is_critical_gate, pass_detail)
    } else {
        RuleOutcome::fail_bps(
            rule_id,
            cwe,
            title,
            max_bps,
            0,
            is_critical_gate,
            fail_detail,
            remediation,
        )
    }
}
