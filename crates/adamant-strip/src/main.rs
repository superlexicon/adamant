use anyhow::Context;
use clap::Parser;
use adamant_strip::{HardeningOptions, apply_hardening_to_rootfs, build_hardening_plan};
use adamant_protocol::SecurityManifest;
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "adamant-strip",
    about = "Manifest-driven Ubuntu bare-bones package stripper, nftables ingress/egress firewall & systemd sandbox provisioner"
)]
struct Cli {
    /// Path to the application's adamant.toml
    #[arg(short, long)]
    manifest: PathBuf,

    /// Target root filesystem (defaults to `/`; pass a staging image path for offline provisioning)
    #[arg(long, default_value = "/")]
    rootfs: PathBuf,

    /// Public listen port for adamant-capsule
    #[arg(long, default_value_t = 8443)]
    public_port: u16,

    /// Internal loopback port for wrapped application
    #[arg(long, default_value_t = 3000)]
    internal_port: u16,

    /// Optional CIDR(s) allowed to reach SSH port 22 (if omitted, SSH is closed & openssh-server is purged!)
    #[arg(long)]
    allow_ssh_cidr: Vec<String>,

    /// Extra Ubuntu packages required by the application
    #[arg(long)]
    extra_package: Vec<String>,

    /// Apply changes to `--rootfs` (defaults to false = safe dry-run plan output)
    #[arg(long, default_value_t = false)]
    apply: bool,

    /// Required safety confirmation flag if `--apply` targets live `--rootfs /`
    #[arg(long, default_value_t = false)]
    confirm_live_host_mutation: bool,

    /// Application command executed inside adamant-capsule
    #[arg(last = true, required = true)]
    app_entrypoint: Vec<String>,
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let manifest = SecurityManifest::from_file(&cli.manifest)?;

    let dpkg_status_path = cli.rootfs.join("var/lib/dpkg/status");
    let dpkg_raw = std::fs::read_to_string(&dpkg_status_path).with_context(|| {
        format!(
            "could not read dpkg database at {} (expected Debian/Ubuntu rootfs)",
            dpkg_status_path.display()
        )
    })?;

    let opts = HardeningOptions {
        public_listen_port: cli.public_port,
        internal_app_port: cli.internal_port,
        capsule_binary_path: "/usr/local/bin/adamant-capsule".into(),
        app_entrypoint: cli.app_entrypoint,
        ssh_allowed_cidrs: cli.allow_ssh_cidr,
        extra_packages: cli.extra_package,
        allowed_egress_cidrs_and_ports: Vec::new(),
    };

    let plan = build_hardening_plan(&manifest, &dpkg_raw, &opts);

    println!("================================================================================");
    println!(
        " ADAMANT-STRIP HOST PROVISIONING PLAN: {} (runtime={:?})",
        plan.app_name, plan.runtime
    );
    println!("================================================================================");
    println!(
        " Kept Packages (Transitive Closure): {}",
        plan.purge_plan.transitive_keep_closure.len()
    );
    println!(
        " Purged Unnecessary Packages       : {}",
        plan.purge_plan.purge_packages.len()
    );
    if !plan.purge_plan.purge_packages.is_empty() {
        println!(" APT Purge Transaction:\n   {}", plan.apt_purge_command);
    }
    println!(
        " Masked Non-Essential Services     : {}",
        plan.masked_services.len()
    );
    println!(
        " Generated Configs                 : sysctl, modprobe, nftables (default-drop in+out), {}",
        plan.systemd_unit_name
    );

    if !cli.apply {
        println!("--------------------------------------------------------------------------------");
        println!(" [DRY-RUN ONLY] No filesystem changes written. Pass --apply to write configs.");
        println!("================================================================================");
        return Ok(());
    }

    let is_live_root = cli.rootfs == std::path::Path::new("/");
    if is_live_root && !cli.confirm_live_host_mutation {
        anyhow::bail!(
            "Refusing to mutate live '/' without --confirm-live-host-mutation safety flag"
        );
    }

    apply_hardening_to_rootfs(&cli.rootfs, &plan, !is_live_root)?;
    println!("--------------------------------------------------------------------------------");
    println!(
        " [APPLIED] Provisioned hardened configs into {}",
        cli.rootfs.display()
    );
    if is_live_root {
        println!(" Next step on live Ubuntu host: review and execute:\n   {}", plan.apt_purge_command);
        println!("   nft -f /etc/nftables.d/adamant.nft && sysctl --system && systemctl daemon-reload");
    }
    println!("================================================================================");

    Ok(())
}
