#![forbid(unsafe_code)]

use adamant_api_audit::{default_api_report_dir, run_full_audit};
use adamant_protocol::SecurityManifest;
use anyhow::Context;
use clap::Parser;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Debug, Parser)]
#[command(
    name = "adamant-api-audit",
    about = "Zero-compromise 100-point cryptographic & architectural API security auditor"
)]
struct Cli {
    /// Path to adamant.toml
    #[arg(short, long)]
    manifest: PathBuf,

    /// Optional override for target API base URL (e.g. http://127.0.0.1:8080)
    #[arg(long)]
    base_url: Option<String>,

    /// Minimum passing score out of 100 (defaults to 100 for zero-compromise enforcement)
    #[arg(long, default_value_t = 100)]
    min_score: u32,

    /// Directory to write the 5-artifact report bundle (HTML, Markdown, JSON, SARIF, CSV).
    /// Defaults to `./adamant-reports/api-<app_name>` unless `--no-report-bundle` is set.
    #[arg(long)]
    report_dir: Option<PathBuf>,

    /// Suppress automatic 5-artifact report bundle generation on disk
    #[arg(long, default_value_t = false)]
    no_report_bundle: bool,

    /// Print all 127 passed and failed checks inline in the terminal output
    #[arg(long, default_value_t = false)]
    show_all_checks: bool,

    /// Optional explicit path to write standalone vector SVG scorecard (GitHub README/PR-ready)
    #[arg(long)]
    svg_out: Option<PathBuf>,

    /// Optional explicit path to write collapsible GitHub Summary Markdown
    #[arg(long)]
    github_summary_out: Option<PathBuf>,

    /// Optional explicit path to write standalone interactive HTML audit report
    #[arg(long)]
    html_out: Option<PathBuf>,

    /// Optional explicit path to write standalone Markdown audit report
    #[arg(long)]
    md_out: Option<PathBuf>,

    /// Optional explicit path to write standalone GRC CSV evidence ledger
    #[arg(long)]
    csv_out: Option<PathBuf>,

    /// Optional explicit path to write full JSON audit report
    #[arg(long)]
    json_out: Option<PathBuf>,

    /// Optional explicit path to write SARIF 2.1.0 report for CI/CD integration
    #[arg(long)]
    sarif_out: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> anyhow::Result<ExitCode> {
    let cli = Cli::parse();

    let mut manifest = SecurityManifest::from_file(&cli.manifest)
        .with_context(|| format!("failed to parse manifest {}", cli.manifest.display()))?;

    if let Some(url) = cli.base_url {
        manifest.app.base_url = url;
    }

    let manifest_dir = cli
        .manifest
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."))
        .to_path_buf();

    let report = run_full_audit(manifest, &manifest_dir).await?;
    print!("{}", report.render_terminal_report(cli.show_all_checks));

    if !cli.no_report_bundle {
        let out_dir = cli
            .report_dir
            .unwrap_or_else(|| default_api_report_dir(std::path::Path::new("."), &report.app_name));
        let bundle = report.write_report_bundle(&out_dir)?;
        print!("{}", bundle.render_bundle_banner());
    }

    if let Some(svg_path) = cli.svg_out {
        std::fs::write(&svg_path, report.render_scorecard_svg())?;
        println!("Wrote SVG scorecard to {}", svg_path.display());
    }

    if let Some(gh_path) = cli.github_summary_out {
        std::fs::write(&gh_path, report.render_github_summary_markdown(None))?;
        println!("Wrote GitHub Summary Markdown to {}", gh_path.display());
    }

    // Native GitHub Actions integration: automatically append collapsible scorecard summary to $GITHUB_STEP_SUMMARY
    if let Some(step_summary_path) = std::env::var_os("GITHUB_STEP_SUMMARY") {
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&step_summary_path)
        {
            let _ = writeln!(f, "{}", report.render_github_summary_markdown(None));
        }
    }

    if let Some(html_path) = cli.html_out {
        std::fs::write(&html_path, report.render_html_report())?;
        println!("Wrote HTML report to {}", html_path.display());
    }

    if let Some(md_path) = cli.md_out {
        std::fs::write(&md_path, report.render_markdown_report())?;
        println!("Wrote Markdown report to {}", md_path.display());
    }

    if let Some(csv_path) = cli.csv_out {
        std::fs::write(&csv_path, report.render_csv_ledger())?;
        println!("Wrote GRC CSV ledger to {}", csv_path.display());
    }

    if let Some(json_path) = cli.json_out {
        let content = serde_json::to_string_pretty(&report)?;
        std::fs::write(&json_path, content)?;
        println!("Wrote JSON report to {}", json_path.display());
    }

    if let Some(sarif_path) = cli.sarif_out {
        let sarif = serde_json::to_string_pretty(&report.to_sarif_json())?;
        std::fs::write(&sarif_path, sarif)?;
        println!("Wrote SARIF 2.1.0 report to {}", sarif_path.display());
    }

    if report.final_score < cli.min_score || report.critical_cap_applied {
        Ok(ExitCode::from(1))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}
