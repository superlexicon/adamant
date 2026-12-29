#![forbid(unsafe_code)]

pub mod client;
pub mod engine;
mod pillars_identity_crypto;
mod pillars_injection_dos_dlp;
mod pillars_protocol_parsers;
mod pillars_resilience;
mod pillars_state_ssrf_hygiene;
pub mod report;
pub mod scoring;

pub use engine::run_full_audit;
pub use report::{FrameworkComplianceSummary, ReportBundlePaths, default_api_report_dir};
pub use scoring::{AuditReport, Grade, PillarReport, RuleOutcome};
