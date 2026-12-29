#![forbid(unsafe_code)]

pub mod auditor;
pub mod report;
pub mod scoring;
pub mod telemetry;

pub use auditor::{HostAuditPolicy, audit_linux_host};
pub use report::{
    HostFrameworkComplianceSummary, HostReportBundlePaths, default_host_report_dir,
};
pub use scoring::{HostAuditReport, HostGrade, HostPillarReport, HostRuleOutcome};
pub use telemetry::{
    HostSnapshot, KernelSocketEntry, ProcessEntry, SocketProto, SocketState, collect_host_snapshot,
};
