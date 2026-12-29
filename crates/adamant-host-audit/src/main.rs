#![forbid(unsafe_code)]

use adamant_host_audit::{HostAuditPolicy, audit_linux_host, default_host_report_dir};
use adamant_protocol::SecurityManifest;
use clap::Parser;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Debug, Parser)]
#[command(
    name = "adamant-host-audit",
    about = "Standalone 100-point Linux host vulnerability, package, process, open-port, and outbound egress auditor"
)]
struct Cli {
    /// Path to application's adamant.toml
    #[arg(short, long)]
    manifest: PathBuf,

    /// Target Linux root filesystem to inspect read-only (defaults to live `/`)
    #[arg(long, default_value = "/")]
    rootfs: PathBuf,

    /// Public listen port declared for adamant-capsule
    #[arg(long, default_value_t = 8443)]
    public_port: u16,

    /// Internal loopback port for wrapped application
    #[arg(long, default_value_t = 3000)]
    internal_port: u16,

    /// Whether SSH port 22 and sshd/openssh-server are permitted on this host
    #[arg(long, default_value_t = false)]
    allow_ssh: bool,

    /// Minimum passing score out of 100 (defaults to 100 for zero-compromise enforcement)
    #[arg(long, default_value_t = 100)]
    min_score: u32,

    /// Directory to write the 5-artifact host audit report bundle (HTML, Markdown, JSON, SARIF, CSV).
    /// Defaults to `./adamant-reports/host-<app_name>` unless `--no-report-bundle` is set.
    #[arg(long)]
    report_dir: Option<PathBuf>,

    /// Suppress automatic 5-artifact report bundle generation on disk
    #[arg(long, default_value_t = false)]
    no_report_bundle: bool,

    /// Print all 88 passed and failed host checks inline in the terminal output
    #[arg(long, default_value_t = false)]
    show_all_checks: bool,

    /// Optional explicit path to write standalone vector SVG scorecard (GitHub README/PR-ready)
    #[arg(long)]
    svg_out: Option<PathBuf>,

    /// Optional explicit path to write collapsible GitHub Summary Markdown
    #[arg(long)]
    github_summary_out: Option<PathBuf>,

    /// Optional explicit path to write standalone interactive HTML host audit report
    #[arg(long)]
    html_out: Option<PathBuf>,

    /// Optional explicit path to write standalone Markdown host audit report
    #[arg(long)]
    md_out: Option<PathBuf>,

    /// Optional explicit path to write standalone GRC CSV host evidence ledger
    #[arg(long)]
    csv_out: Option<PathBuf>,

    /// Optional explicit path to write JSON host audit report
    #[arg(long)]
    json_out: Option<PathBuf>,

    /// Optional explicit path to write SARIF 2.1.0 host audit report
    #[arg(long)]
    sarif_out: Option<PathBuf>,
}

fn main() -> anyhow::Result<ExitCode> {
    let cli = Cli::parse();
    let manifest = SecurityManifest::from_file(&cli.manifest)?;
    let policy = HostAuditPolicy::from_manifest_defaults(
        &manifest,
        cli.public_port,
        cli.internal_port,
        cli.allow_ssh,
    );

    let report = audit_linux_host(&cli.rootfs, &manifest, &policy)?;
    print!("{}", report.render_terminal_report(cli.show_all_checks));

    if !cli.no_report_bundle {
        let out_dir = cli.report_dir.unwrap_or_else(|| {
            default_host_report_dir(std::path::Path::new("."), &report.target_app)
        });
        let bundle = report.write_report_bundle(&out_dir)?;
        print!("{}", bundle.render_bundle_banner());
    }

    if let Some(svg_path) = cli.svg_out {
        std::fs::write(&svg_path, report.render_scorecard_svg())?;
        println!("Wrote host audit SVG scorecard to {}", svg_path.display());
    }

    if let Some(gh_path) = cli.github_summary_out {
        std::fs::write(&gh_path, report.render_github_summary_markdown(None))?;
        println!("Wrote host audit GitHub Summary Markdown to {}", gh_path.display());
    }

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
        println!("Wrote host audit HTML report to {}", html_path.display());
    }

    if let Some(md_path) = cli.md_out {
        std::fs::write(&md_path, report.render_markdown_report())?;
        println!("Wrote host audit Markdown report to {}", md_path.display());
    }

    if let Some(csv_path) = cli.csv_out {
        std::fs::write(&csv_path, report.render_csv_ledger())?;
        println!("Wrote host audit GRC CSV ledger to {}", csv_path.display());
    }

    if let Some(json_path) = cli.json_out {
        std::fs::write(&json_path, serde_json::to_string_pretty(&report)?)?;
        println!("Wrote host audit JSON report to {}", json_path.display());
    }

    if let Some(sarif_path) = cli.sarif_out {
        std::fs::write(
            &sarif_path,
            serde_json::to_string_pretty(&report.to_sarif_json())?,
        )?;
        println!(
            "Wrote host audit SARIF 2.1.0 report to {}",
            sarif_path.display()
        );
    }

    if report.final_score < cli.min_score || report.critical_cap_applied {
        Ok(ExitCode::from(1))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}
