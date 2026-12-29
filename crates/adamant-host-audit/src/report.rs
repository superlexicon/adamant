use crate::scoring::{HostAuditReport, HostGrade, HostPillarReport, HostRuleOutcome};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostFrameworkComplianceSummary {
    pub framework: String,
    pub control_scope: String,
    pub mapped_checks: usize,
    pub passed_checks: usize,
    pub failed_checks: usize,
    pub critical_failures: usize,
    pub earned_bps: u32,
    pub max_bps: u32,
    pub readiness_pct: f64,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostReportBundlePaths {
    pub output_dir: PathBuf,
    pub html_report: PathBuf,
    pub markdown_report: PathBuf,
    pub github_summary_md: PathBuf,
    pub scorecard_svg: PathBuf,
    pub json_report: PathBuf,
    pub sarif_report: PathBuf,
    pub csv_ledger: PathBuf,
}

impl HostReportBundlePaths {
    pub fn render_bundle_banner(&self) -> String {
        let mut out = String::new();
        out.push_str("--------------------------------------------------------------------------------\n");
        out.push_str(" GENERATED LINUX HOST AUDIT REPORT BUNDLE (7 ARTIFACTS):\n");
        out.push_str(&format!("  - Interactive HTML : {}\n", self.html_report.display()));
        out.push_str(&format!("  - Vector Scorecard : {}\n", self.scorecard_svg.display()));
        out.push_str(&format!("  - GitHub Summary   : {}\n", self.github_summary_md.display()));
        out.push_str(&format!("  - Markdown Report  : {}\n", self.markdown_report.display()));
        out.push_str(&format!("  - Full JSON Ledger : {}\n", self.json_report.display()));
        out.push_str(&format!("  - SARIF 2.1.0 (CI) : {}\n", self.sarif_report.display()));
        out.push_str(&format!("  - GRC Evidence CSV : {}\n", self.csv_ledger.display()));
        out.push_str("================================================================================\n");
        out
    }
}

pub fn default_host_report_dir(base_dir: &Path, target_app: &str) -> PathBuf {
    base_dir
        .join("adamant-reports")
        .join(format!("host-{}", slugify_name(target_app)))
}

pub fn slugify_name(raw: &str) -> String {
    let mut s = String::with_capacity(raw.len());
    let mut prev_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            s.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !s.is_empty() {
            s.push('-');
            prev_dash = true;
        }
    }
    let trimmed = s.trim_matches('-');
    if trimmed.is_empty() {
        "host".into()
    } else {
        trimmed.to_string()
    }
}

pub(crate) fn current_utc_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

pub(crate) fn compute_host_evidence_sha256(
    rootfs: &str,
    target_app: &str,
    final_bps: u32,
    max_bps: u32,
    pillars: &[HostPillarReport],
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"adamant-host-audit:v1\n");
    hasher.update(rootfs.as_bytes());
    hasher.update(b"\n");
    hasher.update(target_app.as_bytes());
    hasher.update(format!("\n{final_bps}/{max_bps}\n").as_bytes());
    for p in pillars {
        hasher.update(format!("P{}:{}:{}/{}\n", p.id, p.name, p.earned_bps, p.max_bps).as_bytes());
        for r in &p.rules {
            hasher.update(
                format!(
                    "{}|{}|{}|{}/{}|{}|{}\n",
                    r.rule_id,
                    r.reference,
                    r.passed,
                    r.earned_bps,
                    r.max_bps,
                    r.critical_triggered,
                    r.detail
                )
                .as_bytes(),
            );
        }
    }
    hex::encode(hasher.finalize())
}

pub fn host_pillar_compliance_controls(pillar_id: u8) -> &'static str {
    match pillar_id {
        1 => "CIS Ubuntu 2.2 | SLSA L3 | EU CRA Part II (SPDX-2.3) | ASD Essential Eight | SOC 2 CC6.8 | PCI-DSS 4.0.1 Req 2.2.4 | NIST 800-53 CM-7",
        2 => "CIS Ubuntu 2.2 | SOC 2 CC7.1 | PCI-DSS 4.0.1 Req 2.2.5 | NIST 800-53 CM-7 | ISO 27001 A.8.9",
        3 => "CIS Ubuntu 3.4 | CIS Docker/K8s 4.2 | NIST 800-190 | SOC 2 CC6.6 | PCI-DSS 4.0.1 Req 1.2.1 | NIST 800-53 SC-7 | ISO 27001 A.8.20",
        4 => "CIS Ubuntu 3.5 | CSA CCM v4 IVS-09 (IMDS) | SOC 2 CC6.6 | PCI-DSS 4.0.1 Req 1.3.2 | NIST 800-53 SC-7(5) | ISO 27001 A.8.20",
        5 => "Linux KSPP Sysctl | CIS Ubuntu 1.5 & 3.3 | SOC 2 CC7.1 | PCI-DSS 4.0.1 Req 2.2.2 | NIST 800-53 SI-16",
        6 => "Linux KSPP Modules & LSMs | ASD Essential Eight | CIS Ubuntu 1.1.1 | SOC 2 CC6.8 | PCI-DSS 4.0.1 Req 11.5.2 | NIST 800-53 SI-7",
        7 => "CIS Ubuntu 1.1.2 & 6.1 | GDPR Art. 32 (Swap-Off) | SOC 2 CC6.1 | PCI-DSS 4.0.1 Req 2.2.2 | NIST 800-53 AC-6 / SC-28 | ISO 27001 A.8.3",
        8 => "CIS Ubuntu 5.2-5.4 | CMMC 2.0 / FIPS 140-3 | SWIFT CSP 5.1 | SOC 2 CC6.1 | PCI-DSS 4.0.1 Req 4.2.1 / 8.2 / 8.3 | NIST 800-53 IA-2 / SC-13",
        9 => "CIS Ubuntu 4.1 & 5.1 | SOC 2 CC7.2 | PCI-DSS 4.0.1 Req 10.2 / 10.6 | NIST 800-53 AU-2 / AU-8 | ISO 27001 A.8.15",
        10 => "Linux KSPP Userspace | NIST 800-190 / CIS K8s (cgroups v2) | SOC 2 CC6.6 | PCI-DSS 4.0.1 Req 2.2.3 | NIST 800-53 SC-39 | ISO 27001 A.8.9",
        _ => "CIS Ubuntu 24.04 | Linux KSPP | NIST 800-53 | SOC 2 CC6",
    }
}

pub(crate) fn compute_host_compliance_summaries(
    pillars: &[HostPillarReport],
) -> Vec<HostFrameworkComplianceSummary> {
    let definitions: [(&str, &str, &[u8]); 6] = [
        (
            "CIS Ubuntu 24.04 / Docker & K8s",
            "CIS Ubuntu 1.1-6.1 + CIS Docker/K8s Runtime, IMDS & cgroup v2 Quotas",
            &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
        ),
        (
            "Linux KSPP & ASD Essential Eight",
            "Sysctl Memory/Ptrace/BPF Lockdown, Landlock/Yama LSMs, Binary SHA-256 & systemd Sandbox",
            &[1, 3, 5, 6, 7, 10],
        ),
        (
            "SOC 2 Type II & CSA CCM v4 (Cloud/Host)",
            "CC6.1, CC6.6, CC6.8, CC7.1, CC7.2, CSA CCM IVS-09 Bare-Bones Server Controls",
            &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
        ),
        (
            "PCI-DSS v4.0.1 & SWIFT CSP (Hardening)",
            "Req 1.2.1, 1.3.2, 2.2.2-2.2.5, 4.2.1, 8.2, 8.3, 10.2, 10.6, 11.5.2",
            &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
        ),
        (
            "NIST 800-53 / 800-190 / DoD CMMC 2.0",
            "CM-7 Least Functionality, SC-7 Egress, SC-13 Crypto Floor, SC-28 Swap-Off, SI-7, SC-39",
            &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
        ),
        (
            "ISO 27001:2022 / EU CRA / NIS2 / GDPR",
            "Annex A.5.15, A.8.3-A.8.24, EU CRA Part II Host SBOM, GDPR Art. 32 Swap Protection",
            &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
        ),
    ];

    definitions
        .into_iter()
        .map(|(framework, scope, pillar_ids)| {
            let mut mapped = 0usize;
            let mut passed = 0usize;
            let mut crit_fail = 0usize;
            let mut earned_bps = 0u32;
            let mut max_bps = 0u32;

            for p in pillars.iter().filter(|p| pillar_ids.contains(&p.id)) {
                for r in &p.rules {
                    mapped += 1;
                    max_bps += r.max_bps;
                    earned_bps += r.earned_bps;
                    if r.passed {
                        passed += 1;
                    } else if r.critical_triggered {
                        crit_fail += 1;
                    }
                }
            }

            let failed = mapped.saturating_sub(passed);
            let readiness_pct = if max_bps == 0 {
                0.0
            } else {
                (f64::from(earned_bps) * 100.0) / f64::from(max_bps)
            };
            let status = if failed == 0 && mapped > 0 {
                "COMPLIANT (100%)".into()
            } else if crit_fail > 0 {
                format!("NON-COMPLIANT ({crit_fail} CRITICAL)")
            } else if readiness_pct >= 75.0 {
                "PARTIAL (GAPS PRESENT)".into()
            } else {
                "NON-COMPLIANT".into()
            };

            HostFrameworkComplianceSummary {
                framework: framework.into(),
                control_scope: scope.into(),
                mapped_checks: mapped,
                passed_checks: passed,
                failed_checks: failed,
                critical_failures: crit_fail,
                earned_bps,
                max_bps,
                readiness_pct,
                status,
            }
        })
        .collect()
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn escape_md_cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

fn escape_csv(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

impl HostAuditReport {
    /// Writes a complete 7-artifact Linux Host Security Audit Report Bundle (`report.html`,
    /// `scorecard.svg`, `github-summary.md`, `report.md`, `report.json`, `report.sarif.json`, and `evidence-ledger.csv`).
    pub fn write_report_bundle(&self, out_dir: &Path) -> anyhow::Result<HostReportBundlePaths> {
        std::fs::create_dir_all(out_dir)?;

        let html_report = out_dir.join("report.html");
        let markdown_report = out_dir.join("report.md");
        let github_summary_md = out_dir.join("github-summary.md");
        let scorecard_svg = out_dir.join("scorecard.svg");
        let json_report = out_dir.join("report.json");
        let sarif_report = out_dir.join("report.sarif.json");
        let csv_ledger = out_dir.join("evidence-ledger.csv");

        std::fs::write(&html_report, self.render_html_report())?;
        std::fs::write(&markdown_report, self.render_markdown_report())?;
        std::fs::write(
            &github_summary_md,
            self.render_github_summary_markdown(Some("scorecard.svg")),
        )?;
        std::fs::write(&scorecard_svg, self.render_scorecard_svg())?;
        std::fs::write(&json_report, serde_json::to_string_pretty(self)?)?;
        std::fs::write(
            &sarif_report,
            serde_json::to_string_pretty(&self.to_sarif_json())?,
        )?;
        std::fs::write(&csv_ledger, self.render_csv_ledger())?;

        Ok(HostReportBundlePaths {
            output_dir: out_dir.to_path_buf(),
            html_report,
            markdown_report,
            github_summary_md,
            scorecard_svg,
            json_report,
            sarif_report,
            csv_ledger,
        })
    }

    /// Renders a pure vector SVG scorecard for Linux Host Security (`80` checks / `10` Host Pillars)
    /// safe for embedding on GitHub `README.md`, Pull Requests, and `docs/*.md`.
    pub fn render_scorecard_svg(&self) -> String {
        let accent = match self.grade {
            HostGrade::PlatinumZeroCompromise => "#10b981",
            HostGrade::Gold => "#22c55e",
            HostGrade::SilverSubOptimal => "#eab308",
            HostGrade::BronzeCompromised => "#f97316",
            HostGrade::Fail | HostGrade::FailCriticalCap => "#ef4444",
        };
        let short_grade = match self.grade {
            HostGrade::PlatinumZeroCompromise => "PLATINUM 100/100",
            HostGrade::Gold => "GOLD",
            HostGrade::SilverSubOptimal => "SILVER",
            HostGrade::BronzeCompromised => "BRONZE",
            HostGrade::Fail => "FAIL",
            HostGrade::FailCriticalCap => "FAIL (&lt;=49 CRIT CAP)",
        };
        let row_h = 26usize;
        let p_start = 196usize;
        let p_end = p_start + self.pillars.len() * row_h;
        let fw_hdr_y = p_end + 22;
        let fw_cards_y = fw_hdr_y + 12;
        let total_h = fw_cards_y + 114;

        let circumference = 289.027_f64;
        let pct = (f64::from(self.final_bps) / f64::from(self.max_bps.max(1))).clamp(0.0, 1.0);
        let dash_offset = circumference * (1.0 - pct);
        let sha_short = self.evidence_sha256.get(..20).unwrap_or(&self.evidence_sha256);
        let app_trunc: String = self.target_app.chars().take(42).collect();
        let root_trunc: String = self.rootfs.chars().take(48).collect();

        let mut svg = String::with_capacity(24_576);
        svg.push_str(&format!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 920 {total_h}\" width=\"920\" height=\"{total_h}\" role=\"img\" aria-label=\"Adamant Linux Host Security Scorecard\">\n"
        ));
        svg.push_str("<defs>\n  <linearGradient id=\"bgGrad\" x1=\"0\" y1=\"0\" x2=\"1\" y2=\"1\">\n    <stop offset=\"0%\" stop-color=\"#0b1120\"/>\n    <stop offset=\"100%\" stop-color=\"#131129\"/>\n  </linearGradient>\n</defs>\n");
        svg.push_str(&format!(
            "<rect x=\"1\" y=\"1\" width=\"918\" height=\"{}\" rx=\"14\" fill=\"url(#bgGrad)\" stroke=\"#334155\" stroke-width=\"1.5\"/>\n",
            total_h - 2
        ));

        svg.push_str("<text x=\"28\" y=\"36\" fill=\"#a78bfa\" font-family=\"-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif\" font-size=\"11\" font-weight=\"700\" letter-spacing=\"1.1\">ADAMANT LINUX HOST SECURITY SCORECARD &#x2022; STANDALONE 100-POINT OS RUBRIC</text>\n");
        svg.push_str(&format!(
            "<text x=\"28\" y=\"66\" fill=\"#f8fafc\" font-family=\"-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif\" font-size=\"22\" font-weight=\"800\">Host Posture: {}</text>\n",
            escape_html(&app_trunc)
        ));
        svg.push_str(&format!(
            "<text x=\"28\" y=\"88\" fill=\"#94a3b8\" font-family=\"ui-monospace,SFMono-Regular,Menlo,Consolas,monospace\" font-size=\"12\">Rootfs: {}  |  {} Checks / {} Host Pillars</text>\n",
            escape_html(&root_trunc),
            self.total_checks,
            self.pillars.len()
        ));

        svg.push_str("<rect x=\"28\" y=\"104\" width=\"176\" height=\"38\" rx=\"7\" fill=\"#1e293b\" stroke=\"#334155\"/>\n");
        svg.push_str("<text x=\"38\" y=\"119\" fill=\"#94a3b8\" font-family=\"sans-serif\" font-size=\"10\" font-weight=\"600\">HOST CHECKS PASSED</text>\n");
        svg.push_str(&format!(
            "<text x=\"38\" y=\"135\" fill=\"#f8fafc\" font-family=\"ui-monospace,monospace\" font-size=\"13\" font-weight=\"700\">{} / {} ({:.1}%)</text>\n",
            self.passed_checks,
            self.total_checks,
            (self.passed_checks as f64 * 100.0) / (self.total_checks.max(1) as f64)
        ));

        let crit_col = if self.critical_defects.is_empty() { "#10b981" } else { "#f87171" };
        svg.push_str("<rect x=\"214\" y=\"104\" width=\"176\" height=\"38\" rx=\"7\" fill=\"#1e293b\" stroke=\"#334155\"/>\n");
        svg.push_str("<text x=\"224\" y=\"119\" fill=\"#94a3b8\" font-family=\"sans-serif\" font-size=\"10\" font-weight=\"600\">CRITICAL EXPOSURES</text>\n");
        svg.push_str(&format!(
            "<text x=\"224\" y=\"135\" fill=\"{crit_col}\" font-family=\"ui-monospace,monospace\" font-size=\"13\" font-weight=\"700\">{} triggered</text>\n",
            self.critical_defects.len()
        ));

        svg.push_str("<rect x=\"400\" y=\"104\" width=\"290\" height=\"38\" rx=\"7\" fill=\"#1e293b\" stroke=\"#334155\"/>\n");
        svg.push_str("<text x=\"410\" y=\"119\" fill=\"#94a3b8\" font-family=\"sans-serif\" font-size=\"10\" font-weight=\"600\">EVIDENCE SHA-256 &amp; UTC</text>\n");
        svg.push_str(&format!(
            "<text x=\"410\" y=\"135\" fill=\"#cbd5e1\" font-family=\"ui-monospace,monospace\" font-size=\"11\">{}.. | {}</text>\n",
            escape_html(sha_short),
            escape_html(&self.generated_at_utc)
        ));

        svg.push_str("<circle cx=\"812\" cy=\"72\" r=\"46\" fill=\"none\" stroke=\"#1e293b\" stroke-width=\"9\"/>\n");
        svg.push_str(&format!(
            "<circle cx=\"812\" cy=\"72\" r=\"46\" fill=\"none\" stroke=\"{accent}\" stroke-width=\"9\" stroke-linecap=\"round\" stroke-dasharray=\"{circumference:.3}\" stroke-dashoffset=\"{dash_offset:.3}\" transform=\"rotate(-90 812 72)\"/>\n"
        ));
        svg.push_str(&format!(
            "<text x=\"812\" y=\"73\" text-anchor=\"middle\" fill=\"{accent}\" font-family=\"-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif\" font-size=\"25\" font-weight=\"800\">{}</text>\n",
            self.final_score
        ));
        svg.push_str(&format!(
            "<text x=\"812\" y=\"90\" text-anchor=\"middle\" fill=\"#94a3b8\" font-family=\"ui-monospace,monospace\" font-size=\"10\">{:.2}/100</text>\n",
            f64::from(self.final_bps) / 100.0
        ));
        svg.push_str(&format!(
            "<rect x=\"730\" y=\"126\" width=\"164\" height=\"22\" rx=\"11\" fill=\"#0f172a\" stroke=\"{accent}\" stroke-width=\"1.2\"/>\n<text x=\"812\" y=\"141\" text-anchor=\"middle\" fill=\"{accent}\" font-family=\"sans-serif\" font-size=\"10\" font-weight=\"700\">{short_grade}</text>\n"
        ));

        svg.push_str("<line x1=\"28\" y1=\"158\" x2=\"892\" y2=\"158\" stroke=\"#1e293b\" stroke-width=\"1.5\"/>\n");
        svg.push_str("<text x=\"28\" y=\"180\" fill=\"#94a3b8\" font-family=\"sans-serif\" font-size=\"11\" font-weight=\"700\" letter-spacing=\"0.8\">TEN-PILLAR BARE-BONES LINUX HOST &amp; CLOUD BOUNDARY BREAKDOWN</text>\n");

        for (idx, p) in self.pillars.iter().enumerate() {
            let y = p_start + idx * row_h;
            let p_pass = p.rules.iter().filter(|r| r.passed).count();
            let p_crit = p.rules.iter().filter(|r| r.critical_triggered).count();
            let ratio = (f64::from(p.earned_bps) / f64::from(p.max_bps.max(1))).clamp(0.0, 1.0);
            let bar_w = (300.0 * ratio).round();
            let col = if p_pass == p.rules.len() {
                "#10b981"
            } else if p_crit > 0 {
                "#ef4444"
            } else {
                "#eab308"
            };
            let p_title: String = p.name.chars().take(46).collect();
            svg.push_str(&format!(
                "<text x=\"28\" y=\"{}\" fill=\"#e2e8f0\" font-family=\"-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif\" font-size=\"12\" font-weight=\"600\">P{:02}  {}</text>\n",
                y + 13,
                p.id,
                escape_html(&p_title)
            ));
            svg.push_str(&format!(
                "<rect x=\"436\" y=\"{}\" width=\"300\" height=\"9\" rx=\"4.5\" fill=\"#1e293b\"/>\n",
                y + 5
            ));
            if bar_w > 0.0 {
                svg.push_str(&format!(
                    "<rect x=\"436\" y=\"{}\" width=\"{bar_w:.0}\" height=\"9\" rx=\"4.5\" fill=\"{col}\"/>\n",
                    y + 5
                ));
            }
            svg.push_str(&format!(
                "<text x=\"892\" y=\"{}\" text-anchor=\"end\" fill=\"#cbd5e1\" font-family=\"ui-monospace,monospace\" font-size=\"11\">{:>5.2}/{:>5.2} pts ({:>2}/{:>2})</text>\n",
                y + 13,
                f64::from(p.earned_bps) / 100.0,
                f64::from(p.max_bps) / 100.0,
                p_pass,
                p.rules.len()
            ));
        }

        svg.push_str(&format!(
            "<line x1=\"28\" y1=\"{}\" x2=\"892\" y2=\"{}\" stroke=\"#1e293b\" stroke-width=\"1.5\"/>\n",
            p_end + 4,
            p_end + 4
        ));
        svg.push_str(&format!(
            "<text x=\"28\" y=\"{fw_hdr_y}\" fill=\"#94a3b8\" font-family=\"sans-serif\" font-size=\"11\" font-weight=\"700\" letter-spacing=\"0.8\">CIS UBUNTU 24.04 &amp; LINUX KSPP READINESS CROSSWALK</text>\n"
        ));

        for (i, fw) in self.compliance_frameworks.iter().take(6).enumerate() {
            let col_idx = i % 3;
            let row_idx = i / 3;
            let cx = 28 + col_idx * 292;
            let cy = fw_cards_y + row_idx * 48;
            let fcol = if fw.failed_checks == 0 {
                "#10b981"
            } else if fw.critical_failures > 0 {
                "#ef4444"
            } else {
                "#eab308"
            };
            let fname: String = fw.framework.chars().take(28).collect();
            svg.push_str(&format!(
                "<rect x=\"{cx}\" y=\"{cy}\" width=\"280\" height=\"40\" rx=\"7\" fill=\"#1e293b\" stroke=\"#334155\"/>\n"
            ));
            svg.push_str(&format!(
                "<circle cx=\"{}\" cy=\"{}\" r=\"4.5\" fill=\"{fcol}\"/>\n",
                cx + 14,
                cy + 15
            ));
            svg.push_str(&format!(
                "<text x=\"{}\" y=\"{}\" fill=\"#f8fafc\" font-family=\"sans-serif\" font-size=\"11\" font-weight=\"700\">{}</text>\n",
                cx + 25,
                cy + 19,
                escape_html(&fname)
            ));
            svg.push_str(&format!(
                "<text x=\"{}\" y=\"{}\" text-anchor=\"end\" fill=\"{fcol}\" font-family=\"ui-monospace,monospace\" font-size=\"11\" font-weight=\"700\">{:.0}%</text>\n",
                cx + 270,
                cy + 19,
                fw.readiness_pct
            ));
            svg.push_str(&format!(
                "<text x=\"{}\" y=\"{}\" fill=\"#94a3b8\" font-family=\"ui-monospace,monospace\" font-size=\"10\">{}/{} checks &#x2022; {}</text>\n",
                cx + 25,
                cy + 33,
                fw.passed_checks,
                fw.mapped_checks,
                escape_html(&fw.status)
            ));
        }

        svg.push_str("</svg>\n");
        svg
    }

    /// Renders a GitHub-native Markdown summary with GitHub Alerts, optional `<img src="scorecard.svg">`,
    /// and collapsible `<details><summary>` accordions for GitHub PRs, `README.md`, and `$GITHUB_STEP_SUMMARY`.
    pub fn render_github_summary_markdown(&self, svg_rel_path: Option<&str>) -> String {
        let mut md = String::with_capacity(22_528);
        md.push_str(&format!(
            "## Adamant Linux Host Security Audit: `{}` (`{}/100`)\n\n",
            self.target_app, self.final_score
        ));

        if let Some(svg_path) = svg_rel_path {
            md.push_str(&format!(
                "<p align=\"center\">\n  <img src=\"{}\" alt=\"Adamant Linux Host Security Scorecard for {}\" width=\"100%\">\n</p>\n\n",
                escape_html(svg_path),
                escape_html(&self.target_app)
            ));
        }

        if !self.critical_defects.is_empty() {
            md.push_str(&format!(
                "> [!CAUTION]\n> **CRITICAL HOST EXPOSURE CEILING TRIGGERED (`<= 49 / 100 FAIL`):** `{}` Critical Gate exposure(s) detected on `{}` (Raw Score `{}/100` -> Capped Final Score **`{}/100`**). Evidence SHA-256: `{}`.\n\n",
                self.critical_defects.len(),
                self.rootfs,
                self.raw_score,
                self.final_score,
                self.evidence_sha256
            ));
        } else if self.final_score == 100 {
            md.push_str(&format!(
                "> [!TIP]\n> **PLATINUM BARE-BONES HOST ATTESTATION (`100 / 100`):** Passed `{}/{}` Linux host security checks across all {} Host Pillars. Evidence SHA-256: `{}`.\n\n",
                self.passed_checks,
                self.total_checks,
                self.pillars.len(),
                self.evidence_sha256
            ));
        } else {
            md.push_str(&format!(
                "> [!WARNING]\n> **HOST HARDENING DEDUCTIONS PRESENT (`{}/100` - {}):** `{}` check(s) require host hardening. Evidence SHA-256: `{}`.\n\n",
                self.final_score,
                self.grade.label(),
                self.failed_checks,
                self.evidence_sha256
            ));
        }

        md.push_str("| Benchmark / Framework | Checks Passed | Readiness | Status |\n| :--- | :---: | :---: | :--- |\n");
        for f in &self.compliance_frameworks {
            md.push_str(&format!(
                "| **{}** | `{}/{}` | `{:.1}%` | **{}** |\n",
                escape_md_cell(&f.framework),
                f.passed_checks,
                f.mapped_checks,
                f.readiness_pct,
                escape_md_cell(&f.status)
            ));
        }
        md.push('\n');

        md.push_str(&format!(
            "<details open>\n<summary><strong>{}-Pillar Linux Host Breakdown (Click to Toggle)</strong></summary>\n\n",
            self.pillars.len()
        ));
        md.push_str("| # | Linux Host Hardening Pillar | Checks | Points | Status |\n| :---: | :--- | :---: | :---: | :--- |\n");
        for p in &self.pillars {
            let p_pass = p.rules.iter().filter(|r| r.passed).count();
            let p_crit = p.rules.iter().filter(|r| r.critical_triggered).count();
            let st = if p_pass == p.rules.len() {
                "PASS"
            } else if p_crit > 0 {
                "CRITICAL EXPOSURE"
            } else {
                "DEDUCTIONS"
            };
            md.push_str(&format!(
                "| **P{}** | {} | `{}/{}` | `{:.2}/{:.2}` | **{}** |\n",
                p.id,
                escape_md_cell(&p.name),
                p_pass,
                p.rules.len(),
                f64::from(p.earned_bps) / 100.0,
                f64::from(p.max_bps) / 100.0,
                st
            ));
        }
        md.push_str("\n</details>\n\n");

        if self.failed_checks > 0 {
            let open_attr = if self.failed_checks <= 25 { " open" } else { "" };
            md.push_str(&format!(
                "<details{open_attr}>\n<summary><strong>Prioritized Host Remediation Roadmap ({} Finding(s))</strong></summary>\n\n",
                self.failed_checks
            ));
            md.push_str("| Priority | Rule ID | Ref | Impact | Exposure & Remediation |\n| :---: | :--- | :--- | :---: | :--- |\n");
            let mut failed_items: Vec<&HostRuleOutcome> = self
                .pillars
                .iter()
                .flat_map(|p| p.rules.iter().filter(|r| !r.passed))
                .collect();
            failed_items.sort_by(|a, b| {
                b.critical_triggered
                    .cmp(&a.critical_triggered)
                    .then_with(|| b.lost_bps().cmp(&a.lost_bps()))
                    .then_with(|| a.rule_id.cmp(&b.rule_id))
            });
            for r in failed_items {
                let prio = if r.critical_triggered {
                    "P0 CRIT"
                } else if r.lost_bps() >= 100 {
                    "P1 MAJOR"
                } else {
                    "P2 HARDEN"
                };
                md.push_str(&format!(
                    "| **{}** | `{}` | `{}` | `-{:.2}` | **{}** - {} *Fix:* {} |\n",
                    prio,
                    r.rule_id,
                    escape_md_cell(&r.reference),
                    r.lost_points_f64(),
                    escape_md_cell(&r.title),
                    escape_md_cell(&r.detail),
                    escape_md_cell(r.remediation.as_deref().unwrap_or("Provision via adamant-strip."))
                ));
            }
            md.push_str("\n</details>\n\n");
        }

        md.push_str(&format!(
            "### Expandable Per-Pillar Host Evidence Ledgers (`{}` Checks)\n\n",
            self.total_checks
        ));
        for p in &self.pillars {
            let p_pass = p.rules.iter().filter(|r| r.passed).count();
            md.push_str(&format!(
                "<details>\n<summary><strong>Pillar {}: {}</strong> - <code>{}/{}</code> checks passed (<code>{:.2}/{:.2} pts</code>)</summary>\n\n",
                p.id,
                escape_html(&p.name),
                p_pass,
                p.rules.len(),
                f64::from(p.earned_bps) / 100.0,
                f64::from(p.max_bps) / 100.0
            ));
            md.push_str("| Rule ID | Reference | Title | Gate | Points | Status | Evidence |\n| :--- | :--- | :--- | :---: | :---: | :---: | :--- |\n");
            for r in &p.rules {
                let st = if r.passed {
                    "PASS"
                } else if r.critical_triggered {
                    "CRIT FAIL"
                } else {
                    "FAIL"
                };
                md.push_str(&format!(
                    "| `{}` | `{}` | {} | `{}` | `{:.2}/{:.2}` | **{}** | {} |\n",
                    r.rule_id,
                    escape_md_cell(&r.reference),
                    escape_md_cell(&r.title),
                    if r.is_critical_gate { "CRIT" } else { "STD" },
                    f64::from(r.earned_bps) / 100.0,
                    f64::from(r.max_bps) / 100.0,
                    st,
                    escape_md_cell(&r.detail)
                ));
            }
            md.push_str("\n</details>\n\n");
        }

        md
    }

    /// Renders an OASIS SARIF 2.1.0 report for Linux host compliance and CI/CD security pipelines.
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
                        "reference": r.reference,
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
                                r.reference,
                                r.lost_points_f64(),
                                r.detail,
                                r.remediation.clone().unwrap_or_default()
                            )
                        },
                        "locations": [{
                            "physicalLocation": {
                                "artifactLocation": { "uri": self.rootfs }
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
                        "name": "adamant-host-audit",
                        "version": self.tool_version,
                        "rules": rules_meta
                    }
                },
                "properties": {
                    "auditId": self.audit_id,
                    "generatedAtUtc": self.generated_at_utc,
                    "evidenceSha256": self.evidence_sha256,
                    "targetApp": self.target_app,
                    "rootfs": self.rootfs,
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

    /// Renders an RFC 4180 CSV ledger covering all 80 Linux host security checks.
    pub fn render_csv_ledger(&self) -> String {
        let mut csv = String::new();
        csv.push_str("audit_suite,audit_id,generated_at_utc,target_app,rootfs,pillar_id,pillar_name,rule_id,reference,compliance_controls,is_critical_gate,status,earned_points,max_points,deducted_points,evidence_detail,remediation\n");

        for p in &self.pillars {
            let controls = host_pillar_compliance_controls(p.id);
            for r in &p.rules {
                let status = if r.passed {
                    "PASS"
                } else if r.critical_triggered {
                    "CRITICAL_FAIL"
                } else {
                    "FAIL"
                };
                let row = [
                    escape_csv("adamant-host-audit"),
                    escape_csv(&self.audit_id),
                    escape_csv(&self.generated_at_utc),
                    escape_csv(&self.target_app),
                    escape_csv(&self.rootfs),
                    p.id.to_string(),
                    escape_csv(&p.name),
                    escape_csv(&r.rule_id),
                    escape_csv(&r.reference),
                    escape_csv(controls),
                    r.is_critical_gate.to_string(),
                    status.into(),
                    format!("{:.2}", f64::from(r.earned_bps) / 100.0),
                    format!("{:.2}", f64::from(r.max_bps) / 100.0),
                    format!("{:.2}", r.lost_points_f64()),
                    escape_csv(&r.detail),
                    escape_csv(r.remediation.as_deref().unwrap_or("")),
                ];
                csv.push_str(&row.join(","));
                csv.push('\n');
            }
        }
        csv
    }

    /// Renders a comprehensive GitHub-Flavored Markdown Linux Host Security Audit Report.
    pub fn render_markdown_report(&self) -> String {
        let mut md = String::with_capacity(28_672);
        md.push_str(&format!(
            "# Adamant Linux Host Security Audit Report - `{}` (`{}`)\n\n",
            self.target_app, self.rootfs
        ));
        md.push_str(&format!(
            "> **Audit Scope Notice:** This report covers **Linux OS & Bare-Bones Host Security (`adamant-host-audit`)** on an independent `0–100` rubric (`{}` checks across `{}` Host Pillars). Application & Wire-Protocol API checks are scored separately via `adamant-api-audit`.\n\n",
            self.total_checks,
            self.pillars.len()
        ));

        md.push_str("## 1. Executive Summary & Cryptographic Attestation\n\n");
        md.push_str("| Metric | Value |\n| :--- | :--- |\n");
        md.push_str(&format!("| **Target Workload Profile** | `{}` |\n", escape_md_cell(&self.target_app)));
        md.push_str(&format!("| **Inspected Root Filesystem** | `{}` |\n", escape_md_cell(&self.rootfs)));
        md.push_str(&format!(
            "| **Final Linux Host Score** | **{}/{}** (`{:.2} / {:.2}` pts) |\n",
            self.final_score,
            self.max_score,
            f64::from(self.final_bps) / 100.0,
            f64::from(self.max_bps) / 100.0
        ));
        md.push_str(&format!("| **Certification Grade** | **{}** |\n", self.grade.label()));
        md.push_str(&format!(
            "| **Raw Uncapped Score** | `{}/{}` (`{:.2}` pts / `{}` bps) |\n",
            self.raw_score,
            self.max_score,
            f64::from(self.raw_bps) / 100.0,
            self.raw_bps
        ));
        md.push_str(&format!(
            "| **Checks Passed / Total** | `{} / {}` (`{}` failed, `{}` critical host exposures) |\n",
            self.passed_checks,
            self.total_checks,
            self.failed_checks,
            self.critical_defects.len()
        ));
        md.push_str(&format!("| **Audit Run ID** | `{}` |\n", self.audit_id));
        md.push_str(&format!("| **Generated (UTC)** | `{}` |\n", self.generated_at_utc));
        md.push_str(&format!(
            "| **Execution Duration** | `{} ms` (Auditor `v{}`) |\n",
            self.duration_ms, self.tool_version
        ));
        md.push_str(&format!(
            "| **Evidence SHA-256 Digest** | `sha256:{}` |\n\n",
            self.evidence_sha256
        ));

        if !self.critical_defects.is_empty() {
            md.push_str(&format!(
                "> **CRITICAL HOST EXPOSURE CEILING ACTIVE (`<= 49 / 100 FAIL`):** {} Critical Gate exposure(s) were detected (such as unapproved open ports, unrestricted outbound internet egress, residual compilers/downloaders, exposed Docker sockets, or disabled kernel memory protections), capping the host score at `49/100`.\n\n",
                self.critical_defects.len()
            ));
        } else if self.final_score == 100 {
            md.push_str(
                "> **PLATINUM BARE-BONES HOST ATTESTATION (`100 / 100`):** This Linux host passed 100% of package, daemon, open-port, default-drop `nftables` egress, KSPP kernel `sysctl`, mount, PAM/SSH, and `systemd` sandboxing checks.\n\n",
            );
        }

        md.push_str("## 2. Regulatory & Host Hardening Benchmark Crosswalk\n\n");
        md.push_str("| Benchmark / Framework | Mapped Control Scope | Checks Passed | Readiness % | Assessment |\n");
        md.push_str("| :--- | :--- | :---: | :---: | :--- |\n");
        for f in &self.compliance_frameworks {
            md.push_str(&format!(
                "| **{}** | {} | `{}/{}` | `{:.1}%` | **{}** |\n",
                escape_md_cell(&f.framework),
                escape_md_cell(&f.control_scope),
                f.passed_checks,
                f.mapped_checks,
                f.readiness_pct,
                escape_md_cell(&f.status)
            ));
        }
        md.push('\n');

        md.push_str("## 3. Ten-Pillar Linux Host Score Breakdown\n\n");
        md.push_str("| # | Linux Host Security Pillar | Checks Passed | Earned / Max Pts | Critical Failures | Status |\n");
        md.push_str("| :---: | :--- | :---: | :---: | :---: | :--- |\n");
        for p in &self.pillars {
            let p_pass = p.rules.iter().filter(|r| r.passed).count();
            let p_crit = p.rules.iter().filter(|r| r.critical_triggered).count();
            let status = if p_pass == p.rules.len() {
                "PASS (100%)"
            } else if p_crit > 0 {
                "CRITICAL EXPOSURE"
            } else {
                "DEDUCTIONS"
            };
            md.push_str(&format!(
                "| **{}** | {} | `{}/{}` | `{:.2} / {:.2}` | `{}` | **{}** |\n",
                p.id,
                escape_md_cell(&p.name),
                p_pass,
                p.rules.len(),
                f64::from(p.earned_bps) / 100.0,
                f64::from(p.max_bps) / 100.0,
                p_crit,
                status
            ));
        }
        md.push('\n');

        md.push_str("## 4. Prioritized Host Remediation Roadmap\n\n");
        let mut failed_items: Vec<(u8, &str, &HostRuleOutcome)> = self
            .pillars
            .iter()
            .flat_map(|p| {
                p.rules
                    .iter()
                    .filter(|r| !r.passed)
                    .map(move |r| (p.id, p.name.as_str(), r))
            })
            .collect();
        failed_items.sort_by(|a, b| {
            b.2.critical_triggered
                .cmp(&a.2.critical_triggered)
                .then_with(|| b.2.lost_bps().cmp(&a.2.lost_bps()))
                .then_with(|| a.2.rule_id.cmp(&b.2.rule_id))
        });

        if failed_items.is_empty() {
            md.push_str(&format!(
                "No remediation actions required - zero host exposures or hardening gaps detected across all {} checks.\n\n",
                self.total_checks
            ));
        } else {
            md.push_str("| Priority | Rule ID | Reference | Pillar | Impact | Exposure & Prescriptive Remediation |\n");
            md.push_str("| :---: | :--- | :--- | :--- | :---: | :--- |\n");
            for (pid, pname, r) in &failed_items {
                let prio = if r.critical_triggered {
                    "P0 (CRITICAL GATE)"
                } else if r.lost_bps() >= 100 {
                    "P1 (MAJOR)"
                } else {
                    "P2 (HARDENING)"
                };
                md.push_str(&format!(
                    "| **{}** | `{}` | `{}` | P{}: {} | `-{:.2} pts` | **{}** - {} *Fix:* {} |\n",
                    prio,
                    r.rule_id,
                    escape_md_cell(&r.reference),
                    pid,
                    escape_md_cell(pname),
                    r.lost_points_f64(),
                    escape_md_cell(&r.title),
                    escape_md_cell(&r.detail),
                    escape_md_cell(r.remediation.as_deref().unwrap_or("Apply adamant-strip provisioning."))
                ));
            }
            md.push('\n');
        }

        md.push_str("## 5. Complete Line-Item Linux Host Audit Evidence Ledger (All Checks)\n\n");
        for p in &self.pillars {
            let p_pass = p.rules.iter().filter(|r| r.passed).count();
            md.push_str(&format!(
                "### Pillar {}: {} (`{:.2} / {:.2}` pts | `{}/{}` passed)\n\n",
                p.id,
                p.name,
                f64::from(p.earned_bps) / 100.0,
                f64::from(p.max_bps) / 100.0,
                p_pass,
                p.rules.len()
            ));
            md.push_str(&format!(
                "*Mapped Controls:* `{}`\n\n",
                host_pillar_compliance_controls(p.id)
            ));
            md.push_str("| Rule ID | Reference | Check Title | Gate | Points | Status | Observed Host Evidence & Remediation |\n");
            md.push_str("| :--- | :--- | :--- | :---: | :---: | :---: | :--- |\n");
            for r in &p.rules {
                let gate = if r.is_critical_gate { "CRIT" } else { "STD" };
                let status = if r.passed {
                    "PASS"
                } else if r.critical_triggered {
                    "CRIT FAIL"
                } else {
                    "FAIL"
                };
                let evidence = if let Some(rem) = &r.remediation {
                    format!(
                        "{} - **Remediation:** {}",
                        escape_md_cell(&r.detail),
                        escape_md_cell(rem)
                    )
                } else {
                    escape_md_cell(&r.detail)
                };
                md.push_str(&format!(
                    "| `{}` | `{}` | {} | `{}` | `{:.2}/{:.2}` | **{}** | {} |\n",
                    r.rule_id,
                    escape_md_cell(&r.reference),
                    escape_md_cell(&r.title),
                    gate,
                    f64::from(r.earned_bps) / 100.0,
                    f64::from(r.max_bps) / 100.0,
                    status,
                    evidence
                ));
            }
            md.push('\n');
        }

        md
    }

    /// Renders a self-contained, zero-CDN, print-to-PDF-ready interactive HTML Linux Host Audit Report.
    pub fn render_html_report(&self) -> String {
        let accent = match self.grade {
            HostGrade::PlatinumZeroCompromise => "#10b981",
            HostGrade::Gold => "#22c55e",
            HostGrade::SilverSubOptimal => "#eab308",
            HostGrade::BronzeCompromised => "#f97316",
            HostGrade::Fail | HostGrade::FailCriticalCap => "#ef4444",
        };
        let circumference = 339.292_f64;
        let pct = (f64::from(self.final_bps) / f64::from(self.max_bps.max(1))).clamp(0.0, 1.0);
        let dash_offset = circumference * (1.0 - pct);
        let deducted_pts = f64::from(self.max_bps.saturating_sub(self.raw_bps)) / 100.0;
        let crit_gate_total: usize = self
            .pillars
            .iter()
            .flat_map(|p| p.rules.iter())
            .filter(|r| r.is_critical_gate)
            .count();

        let mut html = String::with_capacity(65_536);
        html.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
        html.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
        html.push_str(&format!(
            "<title>Adamant Linux Host Security Audit Report: {}</title>\n",
            escape_html(&self.target_app)
        ));
        html.push_str("<style>\n");
        html.push_str(HOST_REPORT_CSS);
        html.push_str("</style>\n</head>\n<body>\n<div class=\"container\">\n");

        html.push_str("<header class=\"hero\">\n  <div class=\"hero-left\">\n");
        html.push_str("    <div class=\"eyebrow\">ADAMANT LINUX OS &amp; BARE-BONES HOST AUDITOR &bull; STANDALONE HOST SCORE</div>\n");
        html.push_str(&format!(
            "    <h1>Host Posture for <code>{}</code></h1>\n    <div class=\"sub\">Inspected Rootfs: <code>{}</code> &bull; Rubric: <strong>{} Checks / {} Host Pillars</strong></div>\n",
            escape_html(&self.target_app),
            escape_html(&self.rootfs),
            self.total_checks,
            self.pillars.len()
        ));
        html.push_str("    <div class=\"meta-grid\">\n");
        html.push_str(&format!(
            "      <div><span>Audit Run ID</span><code>{}</code></div>\n",
            escape_html(&self.audit_id)
        ));
        html.push_str(&format!(
            "      <div><span>Generated (UTC)</span><code>{}</code></div>\n",
            escape_html(&self.generated_at_utc)
        ));
        html.push_str(&format!(
            "      <div><span>Duration &amp; Engine</span><code>{} ms (v{})</code></div>\n",
            self.duration_ms,
            escape_html(&self.tool_version)
        ));
        html.push_str(&format!(
            "      <div class=\"sha-box\"><span>Evidence Integrity SHA-256</span><code>{}</code></div>\n",
            escape_html(&self.evidence_sha256)
        ));
        html.push_str("    </div>\n  </div>\n");

        html.push_str("  <div class=\"hero-right\">\n");
        html.push_str("    <div class=\"gauge-wrap\">\n");
        html.push_str("      <svg viewBox=\"0 0 128 128\" class=\"gauge\">\n");
        html.push_str("        <circle cx=\"64\" cy=\"64\" r=\"54\" class=\"gauge-bg\"/>\n");
        html.push_str(&format!(
            "        <circle cx=\"64\" cy=\"64\" r=\"54\" class=\"gauge-fg\" style=\"stroke:{accent};stroke-dasharray:{circumference:.3};stroke-dashoffset:{dash_offset:.3}\"/>\n"
        ));
        html.push_str("      </svg>\n      <div class=\"gauge-label\">\n");
        html.push_str(&format!(
            "        <div class=\"score-num\" style=\"color:{accent}\">{}<span>/{}</span></div>\n",
            self.final_score, self.max_score
        ));
        html.push_str(&format!(
            "        <div class=\"score-bps\">{:.2} / {:.2} pts</div>\n",
            f64::from(self.final_bps) / 100.0,
            f64::from(self.max_bps) / 100.0
        ));
        html.push_str("      </div>\n    </div>\n");
        html.push_str(&format!(
            "    <div class=\"grade-pill\" style=\"border-color:{accent};color:{accent}\">{}</div>\n",
            escape_html(self.grade.label())
        ));
        html.push_str("    <button class=\"print-btn\" onclick=\"window.print()\">Print / Export PDF</button>\n");
        html.push_str("  </div>\n</header>\n");

        if !self.critical_defects.is_empty() {
            html.push_str("<section class=\"alert alert-crit\">\n");
            html.push_str(&format!(
                "  <strong>CRITICAL HOST EXPOSURE CEILING TRIGGERED (&le; 49 / 100 FAIL):</strong> {} Critical Gate exposure(s) detected on this host (Raw Uncapped Score: <code>{}/100</code> &rarr; Capped Final Score: <code>{}/100</code>). Provision with <code>adamant-strip</code> to remove unneeded packages/daemons and lock down ports, egress, kernel sysctls, and systemd sandboxing.\n",
                self.critical_defects.len(),
                self.raw_score,
                self.final_score
            ));
            html.push_str("</section>\n");
        } else if self.final_score == 100 {
            html.push_str("<section class=\"alert alert-pass\">\n");
            html.push_str("  <strong>PLATINUM BARE-BONES HOST ATTESTATION (100 / 100):</strong> Zero extraneous packages, zero unauthorized processes/ports, default-drop nftables egress, full KSPP kernel sysctl lockdown, and 28-directive systemd sandboxing verified.\n");
            html.push_str("</section>\n");
        } else {
            html.push_str("<section class=\"alert alert-warn\">\n");
            html.push_str(&format!(
                "  <strong>HOST HARDENING DEDUCTIONS PRESENT ({}/100):</strong> Zero Critical Gates were breached, but {} host check(s) require hardening (<code>-{:.2} pts</code>).\n",
                self.final_score, self.failed_checks, deducted_pts
            ));
            html.push_str("</section>\n");
        }

        html.push_str("<section class=\"kpi-grid\">\n");
        html.push_str(&format!(
            "  <div class=\"kpi\"><div class=\"kpi-val\">{} / {}</div><div class=\"kpi-lbl\">Host Checks Passed ({:.1}%)</div></div>\n",
            self.passed_checks,
            self.total_checks,
            (self.passed_checks as f64 * 100.0) / (self.total_checks.max(1) as f64)
        ));
        html.push_str(&format!(
            "  <div class=\"kpi\"><div class=\"kpi-val\" style=\"color:{}\">{}</div><div class=\"kpi-lbl\">Failed Host Checks (-{:.2} pts)</div></div>\n",
            if self.failed_checks == 0 { "#10b981" } else { "#f97316" },
            self.failed_checks,
            deducted_pts
        ));
        html.push_str(&format!(
            "  <div class=\"kpi\"><div class=\"kpi-val\" style=\"color:{}\">{} / {}</div><div class=\"kpi-lbl\">Critical Exposure Breaches</div></div>\n",
            if self.critical_defects.is_empty() { "#10b981" } else { "#ef4444" },
            self.critical_defects.len(),
            crit_gate_total
        ));
        html.push_str(&format!(
            "  <div class=\"kpi\"><div class=\"kpi-val\">{} / {}</div><div class=\"kpi-lbl\">Basis Points Earned</div></div>\n",
            self.final_bps, self.max_bps
        ));
        html.push_str("</section>\n");

        html.push_str("<section class=\"card\">\n  <h2>1. Linux Host Benchmark &amp; Compliance Readiness Crosswalk</h2>\n");
        html.push_str("  <div class=\"fw-grid\">\n");
        for f in &self.compliance_frameworks {
            let fw_color = if f.failed_checks == 0 {
                "#10b981"
            } else if f.critical_failures > 0 {
                "#ef4444"
            } else {
                "#eab308"
            };
            html.push_str("    <div class=\"fw-card\">\n");
            html.push_str(&format!(
                "      <div class=\"fw-top\"><strong>{}</strong><span style=\"color:{fw_color}\">{:.1}%</span></div>\n",
                escape_html(&f.framework),
                f.readiness_pct
            ));
            html.push_str(&format!(
                "      <div class=\"fw-scope\">{}</div>\n",
                escape_html(&f.control_scope)
            ));
            html.push_str(&format!(
                "      <div class=\"bar-track\"><div class=\"bar-fill\" style=\"width:{:.1}%;background:{fw_color}\"></div></div>\n",
                f.readiness_pct.clamp(0.0, 100.0)
            ));
            html.push_str(&format!(
                "      <div class=\"fw-foot\"><span>{}/{} checks passed</span><strong style=\"color:{fw_color}\">{}</strong></div>\n",
                f.passed_checks,
                f.mapped_checks,
                escape_html(&f.status)
            ));
            html.push_str("    </div>\n");
        }
        html.push_str("  </div>\n</section>\n");

        html.push_str("<section class=\"card\">\n  <h2>2. Ten-Pillar Linux Host Security Breakdown</h2>\n");
        html.push_str("  <table class=\"tbl\">\n    <thead><tr><th>#</th><th>Host Hardening Pillar &amp; Mapped Controls</th><th>Checks</th><th>Points</th><th>Progress</th></tr></thead>\n    <tbody>\n");
        for p in &self.pillars {
            let p_pass = p.rules.iter().filter(|r| r.passed).count();
            let p_crit = p.rules.iter().filter(|r| r.critical_triggered).count();
            let p_pct = (f64::from(p.earned_bps) * 100.0) / f64::from(p.max_bps.max(1));
            let p_col = if p_pass == p.rules.len() {
                "#10b981"
            } else if p_crit > 0 {
                "#ef4444"
            } else {
                "#eab308"
            };
            html.push_str(&format!(
                "      <tr><td><strong>P{}</strong></td><td><strong>{}</strong><div class=\"muted\">{}</div></td><td><code>{}/{}</code></td><td><code>{:.2} / {:.2}</code></td><td class=\"bar-cell\"><div class=\"bar-track\"><div class=\"bar-fill\" style=\"width:{:.1}%;background:{p_col}\"></div></div></td></tr>\n",
                p.id,
                escape_html(&p.name),
                escape_html(host_pillar_compliance_controls(p.id)),
                p_pass,
                p.rules.len(),
                f64::from(p.earned_bps) / 100.0,
                f64::from(p.max_bps) / 100.0,
                p_pct.clamp(0.0, 100.0)
            ));
        }
        html.push_str("    </tbody>\n  </table>\n</section>\n");

        html.push_str("<section class=\"card\">\n  <h2>3. Prioritized Host Remediation Roadmap</h2>\n");
        let mut failed_items: Vec<(u8, &str, &HostRuleOutcome)> = self
            .pillars
            .iter()
            .flat_map(|p| {
                p.rules
                    .iter()
                    .filter(|r| !r.passed)
                    .map(move |r| (p.id, p.name.as_str(), r))
            })
            .collect();
        failed_items.sort_by(|a, b| {
            b.2.critical_triggered
                .cmp(&a.2.critical_triggered)
                .then_with(|| b.2.lost_bps().cmp(&a.2.lost_bps()))
                .then_with(|| a.2.rule_id.cmp(&b.2.rule_id))
        });

        if failed_items.is_empty() {
            html.push_str(&format!(
                "  <div class=\"empty-ok\">Zero failed checks across all {} Host Pillars. Bare-bones OS posture verified.</div>\n",
                self.pillars.len()
            ));
        } else {
            html.push_str("  <table class=\"tbl\">\n    <thead><tr><th>Priority</th><th>Rule &amp; Benchmark Ref</th><th>Impact</th><th>Observed Host Exposure &amp; Prescriptive Fix</th></tr></thead>\n    <tbody>\n");
            for (pid, pname, r) in &failed_items {
                let (badge_cls, prio_lbl) = if r.critical_triggered {
                    ("b-crit", "P0 CRITICAL")
                } else if r.lost_bps() >= 100 {
                    ("b-fail", "P1 MAJOR")
                } else {
                    ("b-warn", "P2 HARDENING")
                };
                html.push_str(&format!(
                    "      <tr><td><span class=\"badge {badge_cls}\">{prio_lbl}</span></td><td><code>{}</code><div class=\"muted\">{} &bull; P{}</div></td><td><code>-{:.2} pts</code></td><td><strong>{}</strong> ({})<div class=\"muted\">{}</div><div class=\"rem-line\"><strong>Fix:</strong> {}</div></td></tr>\n",
                    escape_html(&r.rule_id),
                    escape_html(&r.reference),
                    pid,
                    r.lost_points_f64(),
                    escape_html(&r.title),
                    escape_html(pname),
                    escape_html(&r.detail),
                    escape_html(r.remediation.as_deref().unwrap_or("Provision host via adamant-strip."))
                ));
            }
            html.push_str("    </tbody>\n  </table>\n");
        }
        html.push_str("</section>\n");

        html.push_str("<section class=\"card\">\n  <div class=\"explorer-hdr\">\n");
        html.push_str(&format!(
            "    <h2>4. Complete Line-Item Linux Host Evidence Explorer ({} Checks)</h2>\n",
            self.total_checks
        ));
        html.push_str("    <div class=\"controls\">\n");
        html.push_str(&format!(
            "      <button class=\"fbtn active\" data-filter=\"all\" onclick=\"setFilter('all', this)\">All ({})</button>\n",
            self.total_checks
        ));
        html.push_str(&format!(
            "      <button class=\"fbtn\" data-filter=\"fail\" onclick=\"setFilter('fail', this)\">Failed ({})</button>\n",
            self.failed_checks
        ));
        html.push_str(&format!(
            "      <button class=\"fbtn\" data-filter=\"crit\" onclick=\"setFilter('crit', this)\">Critical Exposures ({})</button>\n",
            self.critical_defects.len()
        ));
        html.push_str(&format!(
            "      <button class=\"fbtn\" data-filter=\"pass\" onclick=\"setFilter('pass', this)\">Passed ({})</button>\n",
            self.passed_checks
        ));
        html.push_str("      <select id=\"pillarSelect\" onchange=\"applyFilters()\">\n        <option value=\"all\">All Host Pillars</option>\n");
        for p in &self.pillars {
            html.push_str(&format!(
                "        <option value=\"P{}\">P{}: {}</option>\n",
                p.id,
                p.id,
                escape_html(&p.name)
            ));
        }
        html.push_str("      </select>\n");
        html.push_str("      <input type=\"search\" id=\"searchBox\" placeholder=\"Search Rule ID, CIS/KSPP ref, or evidence...\" oninput=\"applyFilters()\">\n");
        html.push_str("    </div>\n  </div>\n");

        html.push_str("  <table class=\"tbl\" id=\"ledgerTable\">\n    <thead><tr><th>Rule ID</th><th>Pillar</th><th>Benchmark Ref</th><th>Gate</th><th>Points</th><th>Status</th><th>Host Check Title, Live Evidence &amp; Remediation</th></tr></thead>\n    <tbody>\n");
        for p in &self.pillars {
            for r in &p.rules {
                let row_status = if r.passed {
                    "pass"
                } else if r.critical_triggered {
                    "crit"
                } else {
                    "fail"
                };
                let (badge_cls, badge_txt) = if r.passed {
                    ("b-pass", "PASS")
                } else if r.critical_triggered {
                    ("b-crit", "CRIT FAIL")
                } else {
                    ("b-fail", "FAIL")
                };
                let gate_txt = if r.is_critical_gate { "CRITICAL" } else { "STANDARD" };
                let rem_html = if let Some(rem) = &r.remediation {
                    format!(
                        "<div class=\"rem-line\"><strong>Remediation:</strong> {}</div>",
                        escape_html(rem)
                    )
                } else {
                    String::new()
                };
                html.push_str(&format!(
                    "      <tr class=\"rule-row\" data-status=\"{row_status}\" data-pillar=\"P{}\"><td><code>{}</code></td><td><code>P{}</code></td><td><code>{}</code></td><td><span class=\"gate-tag {}\">{gate_txt}</span></td><td><code>{:.2}/{:.2}</code></td><td><span class=\"badge {badge_cls}\">{badge_txt}</span></td><td><strong>{}</strong><div class=\"muted\">{}</div>{rem_html}</td></tr>\n",
                    p.id,
                    escape_html(&r.rule_id),
                    p.id,
                    escape_html(&r.reference),
                    if r.is_critical_gate { "g-crit" } else { "g-std" },
                    f64::from(r.earned_bps) / 100.0,
                    f64::from(r.max_bps) / 100.0,
                    escape_html(&r.title),
                    escape_html(&r.detail),
                ));
            }
        }
        html.push_str("    </tbody>\n  </table>\n</section>\n");

        html.push_str("<footer class=\"foot\">Generated by <strong>adamant-host-audit</strong> (100% <code>#![forbid(unsafe_code)]</code> Rust) &bull; Standalone Linux Host Security Score &bull; Evidence SHA-256: <code>");
        html.push_str(&escape_html(&self.evidence_sha256));
        html.push_str("</code></footer>\n</div>\n<script>\n");
        html.push_str(HOST_REPORT_JS);
        html.push_str("</script>\n</body>\n</html>\n");
        html
    }
}

const HOST_REPORT_CSS: &str = r#"
:root { --bg:#0b1120; --panel:#111827; --panel2:#1f2937; --border:#334155; --text:#f8fafc; --muted:#94a3b8; }
* { box-sizing:border-box; }
body { margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Inter,sans-serif; background:var(--bg); color:var(--text); line-height:1.5; }
.container { max-width:1280px; margin:0 auto; padding:28px 24px 56px; }
code { font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:0.86em; background:rgba(148,163,184,0.14); padding:2px 6px; border-radius:4px; }
.hero { display:flex; justify-content:space-between; gap:24px; background:var(--panel); border:1px solid var(--border); border-radius:14px; padding:24px 28px; align-items:center; flex-wrap:wrap; }
.hero-left { flex:1 1 560px; }
.eyebrow { font-size:0.74rem; font-weight:700; letter-spacing:0.09em; color:#a78bfa; text-transform:uppercase; margin-bottom:6px; }
h1 { margin:0 0 6px; font-size:1.75rem; letter-spacing:-0.02em; }
h2 { margin:0 0 16px; font-size:1.15rem; letter-spacing:-0.01em; }
.sub { color:var(--muted); font-size:0.93rem; margin-bottom:16px; }
.meta-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(210px,1fr)); gap:10px; font-size:0.82rem; }
.meta-grid div { background:var(--panel2); padding:8px 10px; border-radius:8px; border:1px solid rgba(148,163,184,0.15); }
.meta-grid span { display:block; color:var(--muted); font-size:0.72rem; text-transform:uppercase; letter-spacing:0.05em; margin-bottom:2px; }
.meta-grid .sha-box { grid-column:1 / -1; word-break:break-all; }
.hero-right { display:flex; flex-direction:column; align-items:center; gap:10px; min-width:210px; }
.gauge-wrap { position:relative; width:136px; height:136px; }
.gauge { width:136px; height:136px; transform:rotate(-90deg); }
.gauge-bg { fill:none; stroke:#1e293b; stroke-width:10; }
.gauge-fg { fill:none; stroke-width:10; stroke-linecap:round; }
.gauge-label { position:absolute; inset:0; display:flex; flex-direction:column; align-items:center; justify-content:center; text-align:center; }
.score-num { font-size:2rem; font-weight:800; line-height:1; }
.score-num span { font-size:0.95rem; color:var(--muted); font-weight:600; }
.score-bps { font-size:0.75rem; color:var(--muted); margin-top:4px; }
.grade-pill { border:1.5px solid; padding:4px 12px; border-radius:999px; font-size:0.74rem; font-weight:700; text-align:center; letter-spacing:0.04em; }
.print-btn { background:#1e293b; color:var(--text); border:1px solid var(--border); border-radius:7px; padding:6px 14px; font-size:0.8rem; cursor:pointer; font-weight:600; }
.print-btn:hover { background:#334155; }
.alert { margin-top:18px; padding:14px 18px; border-radius:10px; font-size:0.9rem; border:1px solid; }
.alert-crit { background:rgba(239,68,68,0.12); border-color:#ef4444; color:#fecaca; }
.alert-pass { background:rgba(16,185,129,0.12); border-color:#10b981; color:#a7f3d0; }
.alert-warn { background:rgba(234,179,8,0.12); border-color:#eab308; color:#fef08a; }
.kpi-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(200px,1fr)); gap:14px; margin-top:18px; }
.kpi { background:var(--panel); border:1px solid var(--border); border-radius:12px; padding:16px 18px; }
.kpi-val { font-size:1.5rem; font-weight:800; }
.kpi-lbl { color:var(--muted); font-size:0.82rem; margin-top:2px; }
.card { background:var(--panel); border:1px solid var(--border); border-radius:14px; padding:22px 24px; margin-top:20px; }
.fw-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(340px,1fr)); gap:14px; }
.fw-card { background:var(--panel2); border:1px solid rgba(148,163,184,0.18); border-radius:10px; padding:14px 16px; }
.fw-top { display:flex; justify-content:space-between; align-items:center; font-size:0.95rem; margin-bottom:4px; }
.fw-scope { color:var(--muted); font-size:0.78rem; margin-bottom:10px; min-height:2.2em; }
.fw-foot { display:flex; justify-content:space-between; font-size:0.76rem; color:var(--muted); margin-top:8px; }
.bar-track { width:100%; height:8px; background:#0f172a; border-radius:999px; overflow:hidden; }
.bar-fill { height:100%; border-radius:999px; }
.tbl { width:100%; border-collapse:collapse; font-size:0.86rem; }
.tbl th { text-align:left; color:var(--muted); font-size:0.74rem; text-transform:uppercase; letter-spacing:0.05em; padding:10px 10px; border-bottom:1px solid var(--border); }
.tbl td { padding:11px 10px; border-bottom:1px solid rgba(148,163,184,0.12); vertical-align:top; }
.bar-cell { width:170px; vertical-align:middle !important; }
.muted { color:var(--muted); font-size:0.81rem; margin-top:3px; }
.rem-line { color:#c4b5fd; font-size:0.81rem; margin-top:4px; }
.badge { display:inline-block; padding:2px 8px; border-radius:999px; font-size:0.71rem; font-weight:700; white-space:nowrap; }
.b-pass { background:rgba(16,185,129,0.18); color:#34d399; border:1px solid rgba(16,185,129,0.4); }
.b-fail { background:rgba(249,115,22,0.18); color:#fb923c; border:1px solid rgba(249,115,22,0.4); }
.b-warn { background:rgba(234,179,8,0.18); color:#facc15; border:1px solid rgba(234,179,8,0.4); }
.b-crit { background:rgba(239,68,68,0.22); color:#f87171; border:1px solid rgba(239,68,68,0.5); }
.gate-tag { font-size:0.7rem; font-weight:700; padding:2px 6px; border-radius:4px; }
.g-crit { background:rgba(239,68,68,0.14); color:#fca5a5; }
.g-std { background:rgba(148,163,184,0.14); color:#cbd5e1; }
.empty-ok { padding:14px; background:rgba(16,185,129,0.1); border:1px solid rgba(16,185,129,0.3); border-radius:8px; color:#a7f3d0; font-size:0.9rem; }
.explorer-hdr { display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; margin-bottom:14px; }
.explorer-hdr h2 { margin:0; }
.controls { display:flex; flex-wrap:wrap; gap:8px; align-items:center; }
.fbtn, select, input[type="search"] { background:var(--panel2); color:var(--text); border:1px solid var(--border); border-radius:7px; padding:6px 11px; font-size:0.81rem; }
.fbtn { cursor:pointer; font-weight:600; }
.fbtn.active { background:#7c3aed; border-color:#a78bfa; color:#fff; }
input[type="search"] { min-width:240px; }
.foot { margin-top:26px; text-align:center; color:var(--muted); font-size:0.78rem; }
@media print {
  :root { --bg:#ffffff; --panel:#ffffff; --panel2:#f8fafc; --border:#cbd5e1; --text:#0f172a; --muted:#475569; }
  body { background:#fff; color:#0f172a; }
  .print-btn, .controls { display:none !important; }
  .rule-row { display:table-row !important; }
  .card, .hero, .kpi { break-inside:avoid-page; box-shadow:none; }
  .rem-line { color:#5b21b6; }
}
"#;

const HOST_REPORT_JS: &str = r#"
let activeStatus = 'all';
function setFilter(status, btn) {
  activeStatus = status;
  document.querySelectorAll('.fbtn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  applyFilters();
}
function applyFilters() {
  const pillar = document.getElementById('pillarSelect').value;
  const q = (document.getElementById('searchBox').value || '').toLowerCase();
  document.querySelectorAll('.rule-row').forEach(row => {
    const st = row.getAttribute('data-status');
    const pl = row.getAttribute('data-pillar');
    const matchStatus = activeStatus === 'all' ||
      (activeStatus === 'fail' && (st === 'fail' || st === 'crit')) ||
      (activeStatus === 'crit' && st === 'crit') ||
      (activeStatus === 'pass' && st === 'pass');
    const matchPillar = pillar === 'all' || pl === pillar;
    const matchQuery = !q || row.textContent.toLowerCase().includes(q);
    row.style.display = (matchStatus && matchPillar && matchQuery) ? '' : 'none';
  });
}
"#;
