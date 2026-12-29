use crate::report::{
    FrameworkComplianceSummary, compute_api_compliance_summaries, compute_api_evidence_sha256,
    current_utc_rfc3339,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Grade {
    PlatinumZeroCompromise,
    Gold,
    SilverSubOptimal,
    BronzeCompromised,
    Fail,
    FailCriticalCap,
}

impl Grade {
    pub fn label(self) -> &'static str {
        match self {
            Self::PlatinumZeroCompromise => "PLATINUM (ZERO-COMPROMISE 100/100)",
            Self::Gold => "GOLD",
            Self::SilverSubOptimal => "SILVER (SUB-OPTIMAL PATTERNS)",
            Self::BronzeCompromised => "BRONZE (COMPROMISED DESIGN)",
            Self::Fail => "FAIL",
            Self::FailCriticalCap => "FAIL (CRITICAL DEFECT CEILING <= 49)",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleOutcome {
    pub rule_id: String,
    pub cwe: String,
    pub title: String,
    /// Basis points (`100 bps = 1.00 pt`, total rubric = `10_000 bps = 100.00 pts`).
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

impl RuleOutcome {
    pub fn pass_bps(
        rule_id: &str,
        cwe: &str,
        title: &str,
        max_bps: u32,
        is_critical_gate: bool,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            rule_id: rule_id.into(),
            cwe: cwe.into(),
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
        cwe: &str,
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
            cwe: cwe.into(),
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

    pub fn pass(
        rule_id: &str,
        title: &str,
        points: u32,
        is_critical_gate: bool,
        detail: impl Into<String>,
    ) -> Self {
        Self::pass_bps(rule_id, "CWE-693", title, points * 100, is_critical_gate, detail)
    }

    pub fn fail(
        rule_id: &str,
        title: &str,
        max_points: u32,
        earned_points: u32,
        is_critical_gate: bool,
        detail: impl Into<String>,
        remediation: impl Into<String>,
    ) -> Self {
        Self::fail_bps(
            rule_id,
            "CWE-693",
            title,
            max_points * 100,
            earned_points * 100,
            is_critical_gate,
            detail,
            remediation,
        )
    }

    pub fn lost_bps(&self) -> u32 {
        self.max_bps.saturating_sub(self.earned_bps)
    }

    pub fn lost_points_f64(&self) -> f64 {
        f64::from(self.lost_bps()) / 100.0
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PillarReport {
    pub id: u8,
    pub name: String,
    pub max_bps: u32,
    pub earned_bps: u32,
    pub max_points: u32,
    pub earned_points: u32,
    pub rules: Vec<RuleOutcome>,
}

impl PillarReport {
    pub fn new(id: u8, name: impl Into<String>, rules: Vec<RuleOutcome>) -> Self {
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
pub struct AuditReport {
    pub audit_id: String,
    pub generated_at_utc: String,
    pub duration_ms: u64,
    pub tool_version: String,
    pub evidence_sha256: String,
    pub app_name: String,
    pub base_url: String,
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
    pub grade: Grade,
    pub compliance_frameworks: Vec<FrameworkComplianceSummary>,
    pub pillars: Vec<PillarReport>,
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

impl AuditReport {
    pub fn from_pillars(
        app_name: impl Into<String>,
        base_url: impl Into<String>,
        pillars: Vec<PillarReport>,
    ) -> Self {
        Self::from_pillars_with_duration(app_name, base_url, pillars, 0)
    }

    pub fn from_pillars_with_duration(
        app_name: impl Into<String>,
        base_url: impl Into<String>,
        pillars: Vec<PillarReport>,
        duration_ms: u64,
    ) -> Self {
        let app_name = app_name.into();
        let base_url = base_url.into();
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
        for pillar in &pillars {
            for rule in &pillar.rules {
                if rule.critical_triggered {
                    critical_defects.push(format!("{} ({}): {}", rule.rule_id, rule.cwe, rule.detail));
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
            Grade::FailCriticalCap
        } else {
            match final_score {
                100 => Grade::PlatinumZeroCompromise,
                90..=99 => Grade::Gold,
                75..=89 => Grade::SilverSubOptimal,
                50..=74 => Grade::BronzeCompromised,
                _ => Grade::Fail,
            }
        };

        let evidence_sha256 =
            compute_api_evidence_sha256(&app_name, &base_url, final_bps, max_bps, &pillars);
        let compliance_frameworks = compute_api_compliance_summaries(&pillars);

        Self {
            audit_id: Uuid::new_v4().to_string(),
            generated_at_utc: current_utc_rfc3339(),
            duration_ms,
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            evidence_sha256,
            app_name,
            base_url,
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
            " ADAMANT ZERO-COMPROMISE API SECURITY AUDIT: {} ({})\n",
            self.app_name, self.base_url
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
                " RAW SCORE   : {}/{} ({:.2} pts capped at 49.00 due to {} critical defect(s))\n",
                self.raw_score,
                self.max_score,
                f64::from(self.raw_bps) / 100.0,
                self.critical_defects.len()
            ));
        }
        out.push_str("--------------------------------------------------------------------------------\n");
        out.push_str(" REGULATORY & STANDARDS READINESS:\n");
        for fw in &self.compliance_frameworks {
            out.push_str(&format!(
                "  - {:<34} {:>5.1}% ({:>3}/{:>3} checks)  [{}]\n",
                fw.framework,
                fw.readiness_pct,
                fw.passed_checks,
                fw.mapped_checks,
                fw.status
            ));
        }
        out.push_str("--------------------------------------------------------------------------------\n");
        out.push_str(" PILLAR BREAKDOWN:\n");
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
            out.push_str(&format!(" COMPLETE LINE-ITEM CHECK LEDGER ({} CHECKS):\n", self.total_checks));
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
                        "    [{:<9}] {:<10} ({:<8}) {:>4.2}/{:>4.2} pts - {}: {}\n",
                        st,
                        r.rule_id,
                        r.cwe,
                        f64::from(r.earned_bps) / 100.0,
                        f64::from(r.max_bps) / 100.0,
                        r.title,
                        r.detail
                    ));
                }
            }
        }

        let deductions: Vec<&RuleOutcome> = self
            .pillars
            .iter()
            .flat_map(|p| p.rules.iter())
            .filter(|r| !r.passed)
            .collect();

        out.push_str("--------------------------------------------------------------------------------\n");
        if deductions.is_empty() {
            out.push_str(&format!(
                " DEDUCTION LEDGER: NONE - 100/100 ({}/{} checks) Best-in-Class Conformance Achieved.\n",
                self.passed_checks, self.total_checks
            ));
        } else {
            out.push_str(&format!(
                " DEDUCTION LEDGER ({} violation(s) across {} checks):\n",
                deductions.len(),
                self.total_checks
            ));
            for d in deductions {
                let crit_tag = if d.critical_triggered {
                    " [CRITICAL GATE]"
                } else {
                    ""
                };
                out.push_str(&format!(
                    "  - [{} | {}] (-{:.2} pts){} {}: {}\n",
                    d.rule_id,
                    d.cwe,
                    d.lost_points_f64(),
                    crit_tag,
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

    pub fn to_sarif_json(&self) -> serde_json::Value {
        let mut rules_meta = Vec::new();
        let mut results = Vec::new();

        for pillar in &self.pillars {
            for r in &pillar.rules {
                rules_meta.push(serde_json::json!({
                    "id": r.rule_id,
                    "name": r.title,
                    "shortDescription": { "text": r.title },
                    "properties": {
                        "pillar": pillar.name,
                        "cwe": r.cwe,
                        "maxBps": r.max_bps,
                        "maxPoints": f64::from(r.max_bps) / 100.0,
                        "criticalGate": r.is_critical_gate
                    }
                }));

                if !r.passed {
                    let level = if r.critical_triggered {
                        "error"
                    } else {
                        "warning"
                    };
                    results.push(serde_json::json!({
                        "ruleId": r.rule_id,
                        "level": level,
                        "message": {
                            "text": format!(
                                "[{}] (-{:.2} pts) {} | Remediation: {}",
                                r.cwe,
                                r.lost_points_f64(),
                                r.detail,
                                r.remediation.clone().unwrap_or_default()
                            )
                        },
                        "locations": [{
                            "physicalLocation": {
                                "artifactLocation": { "uri": self.base_url }
                            }
                        }]
                    }));
                }
            }
        }

        serde_json::json!({
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "adamant-api-audit",
                        "version": env!("CARGO_PKG_VERSION"),
                        "rules": rules_meta
                    }
                },
                "properties": {
                    "auditId": self.audit_id,
                    "generatedAtUtc": self.generated_at_utc,
                    "evidenceSha256": self.evidence_sha256,
                    "appName": self.app_name,
                    "finalScore": self.final_score,
                    "rawScore": self.raw_score,
                    "maxScore": self.max_score,
                    "finalBps": self.final_bps,
                    "rawBps": self.raw_bps,
                    "maxBps": self.max_bps,
                    "totalChecks": self.total_checks,
                    "passedChecks": self.passed_checks,
                    "grade": self.grade.label()
                },
                "results": results
            }]
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn critical_defect_caps_high_raw_score_at_49_and_subpoint_loss_prevents_false_100() {
        let p1 = PillarReport::new(
            1,
            "PKI",
            vec![RuleOutcome::pass_bps("PKI-001", "CWE-306", "Signed", 9_950, true, "ok")],
        );
        let p2 = PillarReport::new(
            2,
            "Hygiene",
            vec![RuleOutcome::fail_bps(
                "HYG-006",
                "CWE-16",
                "CORP Header",
                50,
                0,
                false,
                "Missing CORP",
                "Add CORP header",
            )],
        );
        let almost = AuditReport::from_pillars("almost-platinum", "https://api.example", vec![p1.clone(), p2]);
        assert_eq!(almost.final_score, 99, "losing even 0.50 pts must never round up to 100");
        assert_eq!(almost.grade, Grade::Gold);

        let p2_crit = PillarReport::new(
            2,
            "RBAC",
            vec![RuleOutcome::fail_bps(
                "RBAC-003",
                "CWE-639",
                "BOLA Isolation",
                50,
                0,
                true,
                "Cross-tenant read allowed",
                "Scope queries by tenant",
            )],
        );
        let capped = AuditReport::from_pillars("semi-hardened-api", "https://api.example", vec![p1, p2_crit]);
        assert_eq!(capped.raw_score, 99);
        assert_eq!(capped.final_score, 49);
        assert!(capped.critical_cap_applied);
        assert_eq!(capped.grade, Grade::FailCriticalCap);
    }
}
