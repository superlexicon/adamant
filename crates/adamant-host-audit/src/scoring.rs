use crate::report::{
    HostFrameworkComplianceSummary, compute_host_compliance_summaries, compute_host_evidence_sha256,
    current_utc_rfc3339,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HostGrade {
    PlatinumZeroCompromise,
    Gold,
    SilverSubOptimal,
    BronzeCompromised,
    Fail,
    FailCriticalCap,
}

impl HostGrade {
    pub fn label(self) -> &'static str {
        match self {
            Self::PlatinumZeroCompromise => "PLATINUM (BARE-BONES ZERO-COMPROMISE 100/100)",
            Self::Gold => "GOLD",
            Self::SilverSubOptimal => "SILVER (SUB-OPTIMAL HOST POSTURE)",
            Self::BronzeCompromised => "BRONZE (EXPOSED HOST SURFACE)",
            Self::Fail => "FAIL",
            Self::FailCriticalCap => "FAIL (CRITICAL HOST EXPOSURE CEILING <= 49)",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostRuleOutcome {
    pub rule_id: String,
    pub reference: String,
    pub title: String,
    pub max_bps: u32,
    pub earned_bps: u32,
    pub max_points: u32,
    pub earned_points: u32,
    pub passed: bool,
    pub is_critical_gate: bool,
    pub critical_triggered: bool,
    pub detail: String,
    pub remediation: Option<String>,
}

impl HostRuleOutcome {
    pub fn pass_bps(
        rule_id: &str,
        reference: &str,
        title: &str,
        max_bps: u32,
        is_critical_gate: bool,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            rule_id: rule_id.into(),
            reference: reference.into(),
            title: title.into(),
            max_bps,
            earned_bps: max_bps,
            max_points: max_bps / 100,
            earned_points: max_bps / 100,
            passed: true,
            is_critical_gate,
            critical_triggered: false,
            detail: detail.into(),
            remediation: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn fail_bps(
        rule_id: &str,
        reference: &str,
        title: &str,
        max_bps: u32,
        earned_bps: u32,
        is_critical_gate: bool,
        detail: impl Into<String>,
        remediation: impl Into<String>,
    ) -> Self {
        let critical_triggered = is_critical_gate && earned_bps < max_bps;
        Self {
            rule_id: rule_id.into(),
            reference: reference.into(),
            title: title.into(),
            max_bps,
            earned_bps,
            max_points: max_bps / 100,
            earned_points: earned_bps / 100,
            passed: false,
            is_critical_gate,
            critical_triggered,
            detail: detail.into(),
            remediation: Some(remediation.into()),
        }
    }

    pub fn lost_bps(&self) -> u32 {
        self.max_bps.saturating_sub(self.earned_bps)
    }

    pub fn lost_points_f64(&self) -> f64 {
        f64::from(self.lost_bps()) / 100.0
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostPillarReport {
    pub id: u8,
    pub name: String,
    pub max_bps: u32,
    pub earned_bps: u32,
    pub max_points: u32,
    pub earned_points: u32,
    pub rules: Vec<HostRuleOutcome>,
}

impl HostPillarReport {
    pub fn new(id: u8, name: impl Into<String>, rules: Vec<HostRuleOutcome>) -> Self {
        let max_bps: u32 = rules.iter().map(|r| r.max_bps).sum();
        let earned_bps: u32 = rules.iter().map(|r| r.earned_bps).sum();
        Self {
            id,
            name: name.into(),
            max_bps,
            earned_bps,
            max_points: max_bps / 100,
            earned_points: earned_bps / 100,
            rules,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostAuditReport {
    pub audit_id: String,
    pub generated_at_utc: String,
    pub duration_ms: u64,
    pub tool_version: String,
    pub evidence_sha256: String,
    pub rootfs: String,
    pub target_app: String,
    pub total_checks: usize,
    pub passed_checks: usize,
    pub failed_checks: usize,
    pub max_bps: u32,
    pub raw_bps: u32,
    pub final_bps: u32,
    pub max_score: u32,
    pub raw_score: u32,
    pub final_score: u32,
    pub critical_cap_applied: bool,
    pub critical_defects: Vec<String>,
    pub grade: HostGrade,
    pub compliance_frameworks: Vec<HostFrameworkComplianceSummary>,
    pub pillars: Vec<HostPillarReport>,
}

fn bps_to_integer_score(earned_bps: u32, max_bps: u32, all_passed: bool) -> u32 {
    if max_bps == 0 {
        return 0;
    }
    if all_passed && earned_bps >= max_bps {
        100
    } else if earned_bps == 0 {
        0
    } else {
        ((u64::from(earned_bps) * 100) / u64::from(max_bps)).min(99) as u32
    }
}

impl HostAuditReport {
    pub fn from_pillars(
        rootfs: impl Into<String>,
        target_app: impl Into<String>,
        pillars: Vec<HostPillarReport>,
    ) -> Self {
        Self::from_pillars_with_duration(rootfs, target_app, pillars, 0)
    }

    pub fn from_pillars_with_duration(
        rootfs: impl Into<String>,
        target_app: impl Into<String>,
        pillars: Vec<HostPillarReport>,
        duration_ms: u64,
    ) -> Self {
        let rootfs = rootfs.into();
        let target_app = target_app.into();
        let max_bps: u32 = pillars.iter().map(|p| p.max_bps).sum();
        let raw_bps: u32 = pillars.iter().map(|p| p.earned_bps).sum();
        let total_checks: usize = pillars.iter().map(|p| p.rules.len()).sum();
        let passed_checks: usize = pillars
            .iter()
            .flat_map(|p| p.rules.iter())
            .filter(|r| r.passed)
            .count();
        let failed_checks = total_checks.saturating_sub(passed_checks);

        let mut critical_defects = Vec::new();
        for p in &pillars {
            for r in &p.rules {
                if r.critical_triggered {
                    critical_defects.push(format!("{} ({}): {}", r.rule_id, r.reference, r.detail));
                }
            }
        }

        let max_score = max_bps / 100;
        let raw_score = bps_to_integer_score(raw_bps, max_bps, failed_checks == 0);
        let critical_cap_applied = !critical_defects.is_empty() && raw_bps > 4_900;
        let final_bps = if !critical_defects.is_empty() {
            raw_bps.min(4_900)
        } else {
            raw_bps
        };
        let final_score = if !critical_defects.is_empty() {
            raw_score.min(49)
        } else {
            raw_score
        };

        let grade = if !critical_defects.is_empty() {
            HostGrade::FailCriticalCap
        } else {
            match final_score {
                100 => HostGrade::PlatinumZeroCompromise,
                90..=99 => HostGrade::Gold,
                75..=89 => HostGrade::SilverSubOptimal,
                50..=74 => HostGrade::BronzeCompromised,
                _ => HostGrade::Fail,
            }
        };

        let evidence_sha256 =
            compute_host_evidence_sha256(&rootfs, &target_app, final_bps, max_bps, &pillars);
        let compliance_frameworks = compute_host_compliance_summaries(&pillars);

        Self {
            audit_id: Uuid::new_v4().to_string(),
            generated_at_utc: current_utc_rfc3339(),
            duration_ms,
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            evidence_sha256,
            rootfs,
            target_app,
            total_checks,
            passed_checks,
            failed_checks,
            max_bps,
            raw_bps,
            final_bps,
            max_score,
            raw_score,
            final_score,
            critical_cap_applied,
            critical_defects,
            grade,
            compliance_frameworks,
            pillars,
        }
    }

    pub fn render_terminal_summary(&self) -> String {
        self.render_terminal_report(false)
    }

    pub fn render_terminal_report(&self, include_all_checks: bool) -> String {
        let mut out = String::new();
        out.push_str("================================================================================\n");
        out.push_str(&format!(
            " ADAMANT LINUX HOST SECURITY AUDIT: app='{}' (rootfs='{}')\n",
            self.target_app, self.rootfs
        ));
        out.push_str("================================================================================\n");
        out.push_str(&format!(
            " AUDIT ID    : {} | UTC: {} | {} ms\n",
            self.audit_id, self.generated_at_utc, self.duration_ms
        ));
        out.push_str(&format!(
            " EVIDENCE    : sha256:{}\n",
            self.evidence_sha256
        ));
        out.push_str(&format!(
            " FINAL SCORE : {}/{} ({:.2}/{:.2} pts | {}/{} checks passed)   [{}]\n",
            self.final_score,
            self.max_score,
            f64::from(self.final_bps) / 100.0,
            f64::from(self.max_bps) / 100.0,
            self.passed_checks,
            self.total_checks,
            self.grade.label()
        ));
        if self.critical_cap_applied {
            out.push_str(&format!(
                " RAW SCORE   : {}/{} ({:.2} pts capped at 49.00 due to {} critical exposure(s))\n",
                self.raw_score,
                self.max_score,
                f64::from(self.raw_bps) / 100.0,
                self.critical_defects.len()
            ));
        }
        out.push_str("--------------------------------------------------------------------------------\n");
        out.push_str(" BENCHMARK & COMPLIANCE READINESS:\n");
        for fw in &self.compliance_frameworks {
            out.push_str(&format!(
                "  - {:<38} {:>5.1}% ({:>2}/{:>2} checks)  [{}]\n",
                fw.framework,
                fw.readiness_pct,
                fw.passed_checks,
                fw.mapped_checks,
                fw.status
            ));
        }
        out.push_str("--------------------------------------------------------------------------------\n");
        out.push_str(" HOST PILLAR BREAKDOWN:\n");
        for p in &self.pillars {
            let p_passed = p.rules.iter().filter(|r| r.passed).count();
            out.push_str(&format!(
                "  Pillar {:>2}: {:<46} {:>5.2}/{:>5.2} pts ({:>2}/{:>2})\n",
                p.id,
                p.name,
                f64::from(p.earned_bps) / 100.0,
                f64::from(p.max_bps) / 100.0,
                p_passed,
                p.rules.len()
            ));
        }

        if include_all_checks {
            out.push_str("--------------------------------------------------------------------------------\n");
            out.push_str(&format!(" COMPLETE HOST LINE-ITEM CHECK LEDGER ({} CHECKS):\n", self.total_checks));
            for p in &self.pillars {
                out.push_str(&format!("  [Pillar {}: {}]\n", p.id, p.name));
                for r in &p.rules {
                    let st = if r.passed {
                        "PASS"
                    } else if r.critical_triggered {
                        "CRIT-FAIL"
                    } else {
                        "FAIL"
                    };
                    out.push_str(&format!(
                        "    [{:<9}] {:<14} ({:<18}) {:>4.2}/{:>4.2} pts - {}: {}\n",
                        st,
                        r.rule_id,
                        r.reference,
                        f64::from(r.earned_bps) / 100.0,
                        f64::from(r.max_bps) / 100.0,
                        r.title,
                        r.detail
                    ));
                }
            }
        }

        let deductions: Vec<&HostRuleOutcome> = self
            .pillars
            .iter()
            .flat_map(|p| p.rules.iter())
            .filter(|r| !r.passed)
            .collect();

        out.push_str("--------------------------------------------------------------------------------\n");
        if deductions.is_empty() {
            out.push_str(&format!(
                " DEDUCTION LEDGER: NONE - 100/100 ({}/{} checks) Bare-Bones Host Posture Verified.\n",
                self.passed_checks, self.total_checks
            ));
        } else {
            out.push_str(&format!(
                " DEDUCTION LEDGER ({} finding(s) across {} checks):\n",
                deductions.len(),
                self.total_checks
            ));
            for d in deductions {
                let crit = if d.critical_triggered {
                    " [CRITICAL GATE]"
                } else {
                    ""
                };
                out.push_str(&format!(
                    "  - [{} | {}] (-{:.2} pts){} {}: {}\n",
                    d.rule_id,
                    d.reference,
                    d.lost_points_f64(),
                    crit,
                    d.title,
                    d.detail
                ));
                if let Some(rem) = &d.remediation {
                    out.push_str(&format!("      Remediation: {rem}\n"));
                }
            }
        }
        out.push_str("================================================================================\n");
        out
    }
}
