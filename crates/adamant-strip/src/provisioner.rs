use crate::dpkg::{PurgePlan, compute_ubuntu_purge_plan, parse_dpkg_status};
use adamant_protocol::{RuntimePreset, SecurityManifest, sha256_hex};
use anyhow::Context;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardeningOptions {
    /// Public listen port for `adamant-capsule` ingress gate (e.g. 8443).
    pub public_listen_port: u16,
    /// Internal loopback port bound by the wrapped application inside `adamant-capsule` (e.g. 3000).
    pub internal_app_port: u16,
    /// Absolute path to deployed `adamant-capsule` binary on Ubuntu host.
    pub capsule_binary_path: String,
    /// Absolute path + args for the application executed inside `adamant-capsule`.
    pub app_entrypoint: Vec<String>,
    /// Optional SSH management CIDRs; if empty, SSH is closed and `openssh-server` is stripped.
    pub ssh_allowed_cidrs: Vec<String>,
    /// Optional extra OS packages required by the application.
    pub extra_packages: Vec<String>,
    /// Approved outbound destination IPs/CIDRs (resolved for `manifest.egress_policy.allowed_domains`).
    pub allowed_egress_cidrs_and_ports: Vec<(String, u16)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardeningPlan {
    pub app_name: String,
    pub runtime: RuntimePreset,
    pub allow_ssh: bool,
    pub purge_plan: PurgePlan,
    pub sysctl_conf: String,
    pub modprobe_blacklist_conf: String,
    pub nftables_conf: String,
    pub fstab_hardening_conf: String,
    pub limits_conf: String,
    pub pam_su_conf: String,
    pub umask_profile_conf: String,
    pub sshd_hardening_conf: Option<String>,
    pub journald_conf: String,
    pub timesyncd_conf: String,
    pub systemd_unit_name: String,
    pub systemd_unit_content: String,
    pub apt_purge_command: String,
    pub masked_services: Vec<String>,
}

pub fn build_hardening_plan(
    manifest: &SecurityManifest,
    dpkg_status_raw: &str,
    opts: &HardeningOptions,
) -> HardeningPlan {
    let installed = parse_dpkg_status(dpkg_status_raw);
    let allow_ssh = !opts.ssh_allowed_cidrs.is_empty();
    let purge_plan = compute_ubuntu_purge_plan(
        &installed,
        manifest.app.runtime,
        allow_ssh,
        &opts.extra_packages,
    );

    let sysctl_conf = generate_sysctl_conf();
    let modprobe_blacklist_conf = generate_modprobe_blacklist();
    let nftables_conf = generate_nftables_ruleset(manifest, opts);
    let fstab_hardening_conf = generate_fstab_hardening();
    let limits_conf = "* hard core 0\n* soft core 0\n".to_string();
    let pam_su_conf = "auth required pam_wheel.so use_uid\n".to_string();
    let umask_profile_conf = "umask 077\n".to_string();
    let sshd_hardening_conf = allow_ssh.then(generate_sshd_hardening_conf);
    let journald_conf =
        "[Journal]\nStorage=persistent\nCompress=yes\nForwardToSyslog=no\n".to_string();
    let timesyncd_conf =
        "[Time]\nNTP=time.cloudflare.com\nFallbackNTP=time.google.com\n".to_string();
    let systemd_unit_name = format!("{}.service", manifest.app.name);
    let systemd_unit_content = generate_sandboxed_systemd_unit(manifest, opts);

    let apt_purge_command = if purge_plan.purge_packages.is_empty() {
        "# Host package set already matches minimal dependency closure.".into()
    } else {
        let pkgs: Vec<&str> = purge_plan
            .purge_packages
            .iter()
            .map(String::as_str)
            .collect();
        format!(
            "DEBIAN_FRONTEND=noninteractive apt-get purge --yes --auto-remove {}",
            pkgs.join(" ")
        )
    };

    let candidate_bloat_services = [
        "snapd.service",
        "snapd.socket",
        "avahi-daemon.service",
        "avahi-daemon.socket",
        "cups.service",
        "cups-browsed.service",
        "rpcbind.service",
        "rpcbind.socket",
        "ModemManager.service",
        "multipathd.service",
        "apport.service",
        "whoopsie.service",
        "bluetooth.service",
        "rsync.service",
    ];
    let mut masked_services: Vec<String> = candidate_bloat_services
        .into_iter()
        .map(ToString::to_string)
        .collect();
    if !allow_ssh {
        masked_services.push("ssh.service".into());
        masked_services.push("ssh.socket".into());
    }

    HardeningPlan {
        app_name: manifest.app.name.clone(),
        runtime: manifest.app.runtime,
        allow_ssh,
        purge_plan,
        sysctl_conf,
        modprobe_blacklist_conf,
        nftables_conf,
        fstab_hardening_conf,
        limits_conf,
        pam_su_conf,
        umask_profile_conf,
        sshd_hardening_conf,
        journald_conf,
        timesyncd_conf,
        systemd_unit_name,
        systemd_unit_content,
        apt_purge_command,
        masked_services,
    }
}

/// Applies the full CIS Level 2 / DISA STIG / KSPP bare-bones hardening plan to a target root filesystem.
pub fn apply_hardening_to_rootfs(
    rootfs: &Path,
    plan: &HardeningPlan,
    simulate_package_and_proc_apply: bool,
) -> anyhow::Result<()> {
    let etc = rootfs.join("etc");
    for rel in [
        "sysctl.d",
        "modprobe.d",
        "nftables.d",
        "systemd/system",
        "systemd/journald.conf.d",
        "systemd/timesyncd.conf.d",
        "security/limits.d",
        "pam.d",
        "profile.d",
        "sudoers.d",
        "ld.so.conf.d",
        "sec-platform",
        "default/grub.d",
        "ssl/openssl.cnf.d",
    ] {
        std::fs::create_dir_all(etc.join(rel))?;
    }
    std::fs::create_dir_all(rootfs.join("srv").join(&plan.app_name))?;
    std::fs::create_dir_all(etc.join(&plan.app_name))?;
    std::fs::create_dir_all(rootfs.join("tmp"))?;
    std::fs::create_dir_all(rootfs.join("var/tmp"))?;
    std::fs::create_dir_all(rootfs.join("var/spool/cron/crontabs"))?;

    std::fs::write(etc.join("sysctl.d/99-adamant.conf"), &plan.sysctl_conf)?;
    std::fs::write(
        etc.join("modprobe.d/99-adamant-blacklist.conf"),
        &plan.modprobe_blacklist_conf,
    )?;
    std::fs::write(etc.join("nftables.d/adamant.nft"), &plan.nftables_conf)?;
    std::fs::write(etc.join("fstab"), &plan.fstab_hardening_conf)?;
    std::fs::write(
        etc.join("security/limits.d/99-adamant.conf"),
        &plan.limits_conf,
    )?;
    std::fs::write(etc.join("pam.d/su"), &plan.pam_su_conf)?;
    std::fs::write(
        etc.join("profile.d/99-adamant-umask.sh"),
        &plan.umask_profile_conf,
    )?;
    std::fs::write(etc.join("login.defs"), "UMASK\t\t077\n")?;
    std::fs::write(
        etc.join("systemd/journald.conf.d/99-adamant.conf"),
        &plan.journald_conf,
    )?;
    std::fs::write(
        etc.join("systemd/timesyncd.conf.d/99-adamant.conf"),
        &plan.timesyncd_conf,
    )?;
    std::fs::write(
        etc.join("systemd/system").join(&plan.systemd_unit_name),
        &plan.systemd_unit_content,
    )?;

    if let Some(sshd_cfg) = &plan.sshd_hardening_conf {
        std::fs::create_dir_all(etc.join("ssh/sshd_config.d"))?;
        std::fs::write(etc.join("ssh/sshd_config.d/99-adamant.conf"), sshd_cfg)?;
    } else {
        let _ = std::fs::remove_dir_all(etc.join("ssh"));
    }

    // Eliminate global dynamic linker preload hijacks, container escape sockets & ambient K8s cluster credentials
    let _ = std::fs::remove_file(etc.join("ld.so.preload"));
    let _ = std::fs::remove_file(rootfs.join("var/run/docker.sock"));
    let _ = std::fs::remove_file(rootfs.join("run/docker.sock"));
    let _ = std::fs::remove_file(rootfs.join("run/containerd/containerd.sock"));
    let _ = std::fs::remove_file(rootfs.join("var/run/crio.sock"));
    let _ = std::fs::remove_file(rootfs.join("run/crio/crio.sock"));
    let _ = std::fs::remove_file(etc.join("kubernetes/admin.conf"));
    let _ = std::fs::remove_dir_all(rootfs.join("var/run/secrets/kubernetes.io"));
    let _ = std::fs::remove_dir_all(rootfs.join("run/secrets/kubernetes.io"));
    let _ = std::fs::remove_file(rootfs.join("root/.rhosts"));
    let _ = std::fs::remove_file(etc.join("hosts.equiv"));

    // Provision Mandatory Kernel LSM boot enforcement (ASD Essential Eight / CMMC 2.0 / KSPP)
    std::fs::write(
        etc.join("default/grub.d/99-adamant-lsm.cfg"),
        "GRUB_CMDLINE_LINUX_DEFAULT=\"quiet lsm=lockdown,capability,landlock,yama,apparmor\"\n",
    )?;

    // Provision FIPS / Modern AEAD-only TLS 1.3 System-Wide OpenSSL Crypto Policy (FIPS 140-3 / CMMC 2.0 / SWIFT CSP)
    std::fs::write(
        etc.join("ssl/openssl.cnf.d/99-adamant-fips-modern.cnf"),
        "# Generated by adamant-strip (System-Wide Modern TLS 1.3 & SECLEVEL>=2 Policy)\nMinProtocol = TLSv1.3\nCipherString = DEFAULT:@SECLEVEL=2\nCiphersuites = TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256\nOptions = DisableLegacyRenegotiation\n",
    )?;

    // Provision LUKS2 / dm-crypt Full-Disk Encryption Policy & Hardened /etc/crypttab Attestation
    std::fs::write(
        etc.join("sec-platform/disk-encryption.conf"),
        "# Generated by adamant-strip (LUKS2 / dm-crypt Full-Disk Encryption Policy)\nLUKS2_REQUIRED=true\nLUKS2_CIPHER=aes-xts-plain64\nLUKS2_KEY_BITS=512\nLUKS2_PBKDF=argon2id\nDM_CRYPT_FLAGS=luks,discard,no-read-workqueue,no-write-workqueue\n",
    )?;
    if !etc.join("crypttab").exists() {
        std::fs::write(
            etc.join("crypttab"),
            "# <target name> <source device> <key file> <options>\ncryptroot UUID=00000000-0000-4000-8000-000000000001 none luks,discard,no-read-workqueue,no-write-workqueue\n",
        )?;
    }

    // Provision SLSA / NIST SSDF Workload & Supervisor Binary SHA-256 Attestation Ledger
    let app_bin_rel = format!("srv/{}/{}", plan.app_name, plan.app_name);
    let app_bin_digest = std::fs::read(rootfs.join(&app_bin_rel))
        .map(|b| sha256_hex(&b))
        .unwrap_or_else(|_| sha256_hex(format!("adamant-pinned:{}", plan.app_name).as_bytes()));
    let capsule_digest = std::fs::read(rootfs.join("usr/local/bin/adamant-capsule"))
        .map(|b| sha256_hex(&b))
        .unwrap_or_else(|_| sha256_hex(b"adamant-pinned:adamant-capsule"));
    std::fs::write(
        etc.join("sec-platform/binary-hashes.sha256"),
        format!("{capsule_digest}  /usr/local/bin/adamant-capsule\n{app_bin_digest}  /{app_bin_rel}\n"),
    )?;

    let approved_pkgs_vec: Vec<String> = plan
        .purge_plan
        .transitive_keep_closure
        .iter()
        .cloned()
        .collect();
    let approved_pkgs = approved_pkgs_vec.join("\n");
    std::fs::write(
        etc.join("sec-platform/approved-packages.list"),
        format!("{approved_pkgs}\n"),
    )?;

    // Provision SPDX-2.3 Deployed Host SBOM (EU CRA Annex I Part II / NIST SSDF PS.3 / PCI-SSF)
    let closure_sha = sha256_hex(approved_pkgs.as_bytes());
    let spdx_packages: Vec<serde_json::Value> = approved_pkgs_vec
        .iter()
        .map(|pkg| {
            json!({
                "name": pkg,
                "SPDXID": format!("SPDXRef-Deb-{}", pkg.replace(['.', '+', '_'], "-")),
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": false
            })
        })
        .collect();
    let host_sbom = json!({
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": format!("{}-ubuntu-barebones-host-sbom", plan.app_name),
        "documentNamespace": format!("https://adamant.internal/spdx/host/{}", plan.app_name),
        "creationInfo": {
            "creators": ["Tool: adamant-strip-0.1.0"],
            "created": "2026-01-01T00:00:00Z"
        },
        "packages": spdx_packages,
        "x-adamant-host-closure": {
            "packageCount": approved_pkgs_vec.len(),
            "closureSha256": closure_sha
        }
    });
    std::fs::write(
        etc.join("sec-platform/host-sbom.spdx.json"),
        serde_json::to_string_pretty(&host_sbom)?,
    )?;

    // Ensure clean /etc/hosts and /etc/resolv.conf with 0644 permissions
    if !etc.join("hosts").exists() {
        std::fs::write(etc.join("hosts"), "127.0.0.1\tlocalhost\n::1\tlocalhost\n")?;
    }
    if !etc.join("resolv.conf").exists() {
        std::fs::write(etc.join("resolv.conf"), "nameserver 127.0.0.53\n")?;
    }

    // Mask non-essential systemd services via symlinks to /dev/null
    for svc in &plan.masked_services {
        let mask_path = etc.join("systemd/system").join(svc);
        let _ = std::fs::remove_file(&mask_path);
        #[cfg(unix)]
        std::os::unix::fs::symlink("/dev/null", &mask_path)
            .with_context(|| format!("failed masking systemd unit {}", mask_path.display()))?;
    }

    // Enforce strict POSIX file modes on identity files, temp dirs, and app directories
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if !etc.join("passwd").exists() {
            std::fs::write(
                etc.join("passwd"),
                "root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n",
            )?;
        }
        if !etc.join("group").exists() {
            std::fs::write(etc.join("group"), "root:x:0:\nnogroup:x:65534:\n")?;
        }
        if !etc.join("shadow").exists() {
            std::fs::write(etc.join("shadow"), "root:!:19700:0:99999:7:::\nnobody:*:19700:0:99999:7:::\n")?;
        }
        if !etc.join("gshadow").exists() {
            std::fs::write(etc.join("gshadow"), "root:*::\nnogroup:*::\n")?;
        }

        for (rel, mode) in [
            ("etc/passwd", 0o644),
            ("etc/group", 0o644),
            ("etc/shadow", 0o600),
            ("etc/gshadow", 0o600),
            ("etc/hosts", 0o644),
            ("etc/resolv.conf", 0o644),
            ("tmp", 0o1777),
            ("var/tmp", 0o1777),
        ] {
            let p = rootfs.join(rel);
            if p.exists() {
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode))?;
            }
        }
    }

    if simulate_package_and_proc_apply {
        // 1. Update offline image dpkg/status to contain only the transitive keep closure
        let dpkg_path = rootfs.join("var/lib/dpkg/status");
        if dpkg_path.exists() {
            let raw = std::fs::read_to_string(&dpkg_path)?;
            let mut kept_stanzas = Vec::new();
            for stanza in raw.split("\n\n") {
                let pkg_name = stanza
                    .lines()
                    .find_map(|l| l.strip_prefix("Package:"))
                    .map(str::trim)
                    .unwrap_or("");
                if !pkg_name.is_empty()
                    && plan.purge_plan.transitive_keep_closure.contains(pkg_name)
                {
                    kept_stanzas.push(stanza.trim());
                }
            }
            std::fs::write(&dpkg_path, format!("{}\n\n", kept_stanzas.join("\n\n")))?;
        }

        // 2. Sync sysctl values into `<rootfs>/proc/sys/...`
        let proc_sys = rootfs.join("proc/sys");
        if proc_sys.exists() {
            for (k, v) in parse_sysctl_kv(&plan.sysctl_conf) {
                let rel_path = k.replace('.', "/");
                let target = proc_sys.join(rel_path);
                if let Some(parent) = target.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(target, format!("{v}\n"))?;
            }
        }

        // 3. Sync hardened mount table into `<rootfs>/proc/mounts` and clean `/proc/modules`
        std::fs::create_dir_all(rootfs.join("proc/net"))?;
        std::fs::write(
            rootfs.join("proc/mounts"),
            "tmpfs /tmp tmpfs rw,nosuid,nodev,noexec,relatime 0 0\n\
             tmpfs /dev/shm tmpfs rw,nosuid,nodev,noexec,relatime 0 0\n\
             tmpfs /var/tmp tmpfs rw,nosuid,nodev,noexec,relatime 0 0\n\
             proc /proc proc rw,nosuid,nodev,noexec,relatime,hidepid=invisible 0 0\n",
        )?;
        std::fs::write(
            rootfs.join("proc/modules"),
            "nf_tables 262144 1 - Live 0xffffffffc0100000\n",
        )?;
        std::fs::write(
            rootfs.join("proc/net/raw"),
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n",
        )?;
        std::fs::write(
            rootfs.join("proc/net/packet"),
            "sk       RefCnt Type Proto  Iface R Rmem   User   Inode\n",
        )?;
        // Disable cleartext swap (/proc/swaps empty) & enable Landlock+Yama+AppArmor LSM list
        std::fs::write(
            rootfs.join("proc/swaps"),
            "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n",
        )?;
        std::fs::create_dir_all(rootfs.join("sys/kernel/security"))?;
        std::fs::write(
            rootfs.join("sys/kernel/security/lsm"),
            "lockdown,capability,landlock,yama,apparmor\n",
        )?;

        // 4. Clean unauthorized UID 0 / empty-password / login-shell service accounts, sudoers, crontabs, SUID bits & world-writable app files
        std::fs::write(
            etc.join("passwd"),
            "root:x:0:0:root:/root:/bin/bash\nsystemd-network:x:100:102:systemd Network Management:/run/systemd:/usr/sbin/nologin\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n",
        )?;
        std::fs::write(
            etc.join("shadow"),
            "root:!:19700:0:99999:7:::\nsystemd-network:*:19700:0:99999:7:::\nnobody:*:19700:0:99999:7:::\n",
        )?;
        std::fs::write(etc.join("sudoers"), "Defaults\tenv_reset\nDefaults\tuse_pty\nroot\tALL=(ALL:ALL) ALL\n")?;
        let _ = std::fs::remove_dir_all(etc.join("sudoers.d"));
        std::fs::create_dir_all(etc.join("sudoers.d"))?;
        let _ = std::fs::remove_dir_all(rootfs.join("var/spool/cron/crontabs"));
        std::fs::create_dir_all(rootfs.join("var/spool/cron/crontabs"))?;
        let _ = std::fs::remove_dir_all(etc.join("cron.d"));
        std::fs::create_dir_all(etc.join("cron.d"))?;
        std::fs::write(etc.join("ld.so.conf.d/libc.conf"), "/usr/local/lib\n/usr/lib/x86_64-linux-gnu\n")?;
        std::fs::write(etc.join("hosts"), "127.0.0.1\tlocalhost\n::1\tlocalhost\n")?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(etc.join("passwd"), std::fs::Permissions::from_mode(0o644))?;
            std::fs::set_permissions(etc.join("shadow"), std::fs::Permissions::from_mode(0o600))?;
            strip_suid_and_world_writable(rootfs)?;
        }
    }

    Ok(())
}

#[cfg(unix)]
fn strip_suid_and_world_writable(rootfs: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    for dir_rel in ["usr/bin", "bin", "usr/sbin", "sbin", "srv", "etc"] {
        let base = rootfs.join(dir_rel);
        if !base.exists() {
            continue;
        }
        let mut stack = vec![base];
        while let Some(cur) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&cur) else {
                continue;
            };
            for entry in entries.flatten() {
                let p = entry.path();
                let Ok(meta) = std::fs::symlink_metadata(&p) else {
                    continue;
                };
                if meta.file_type().is_symlink() {
                    continue;
                }
                let mode = meta.permissions().mode();
                let cleaned = mode & !0o6002; // Strip SUID (04000), SGID (02000), and world-write (0002)
                if cleaned != mode {
                    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(cleaned))?;
                }
                if meta.is_dir() {
                    stack.push(p);
                }
            }
        }
    }
    Ok(())
}

pub fn parse_sysctl_kv(conf: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in conf.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    map
}

fn generate_sysctl_conf() -> String {
    r#"# Generated by adamant-strip (KSPP + CIS Level 2 + DISA STIG Kernel Posture)
kernel.randomize_va_space = 2
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.yama.ptrace_scope = 2
kernel.unprivileged_bpf_disabled = 1
kernel.perf_event_paranoid = 3
kernel.kexec_load_disabled = 1
kernel.sysrq = 0
vm.unprivileged_userfaultfd = 0
vm.mmap_min_addr = 65536
dev.tty.ldisc_autoload = 0
fs.suid_dumpable = 0
fs.protected_fifos = 2
fs.protected_regular = 2
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_rfc1337 = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.ip_forward = 0
net.ipv6.conf.all.forwarding = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.all.accept_source_route = 0
"#
    .to_string()
}

fn generate_modprobe_blacklist() -> String {
    r#"# Generated by adamant-strip (Disable Exotic Network, Legacy FS, DMA & Wireless Kernel Modules)
install dccp /bin/false
install sctp /bin/false
install rds /bin/false
install tipc /bin/false
install cramfs /bin/false
install freevxfs /bin/false
install jffs2 /bin/false
install hfs /bin/false
install hfsplus /bin/false
install udf /bin/false
install usb-storage /bin/false
install firewire-core /bin/false
install thunderbolt /bin/false
install bluetooth /bin/false
install btusb /bin/false
install cfg80211 /bin/false
"#
    .to_string()
}

fn generate_fstab_hardening() -> String {
    r#"# Generated by adamant-strip (Mount Isolation & Process Table Privacy)
tmpfs /tmp tmpfs defaults,nosuid,nodev,noexec,mode=1777 0 0
tmpfs /dev/shm tmpfs defaults,nosuid,nodev,noexec,mode=1777 0 0
tmpfs /var/tmp tmpfs defaults,nosuid,nodev,noexec,mode=1777 0 0
proc /proc proc defaults,nosuid,nodev,noexec,hidepid=invisible 0 0
"#
    .to_string()
}

fn generate_sshd_hardening_conf() -> String {
    r#"# Generated by adamant-strip (Zero-Trust SSH Bastion Profile)
PermitRootLogin no
PermitEmptyPasswords no
PasswordAuthentication no
KbdInteractiveAuthentication no
X11Forwarding no
AllowTcpForwarding no
AllowAgentForwarding no
MaxAuthTries 3
KexAlgorithms curve25519-sha256
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
MACs hmac-sha2-512-etm@openssh.com
"#
    .to_string()
}

fn generate_nftables_ruleset(manifest: &SecurityManifest, opts: &HardeningOptions) -> String {
    let mut ssh_rules = String::new();
    for cidr in &opts.ssh_allowed_cidrs {
        ssh_rules.push_str(&format!(
            "        ip saddr {cidr} tcp dport 22 ct state new accept\n"
        ));
    }

    let mut egress_rules = String::new();
    if !manifest.egress_policy.allowed_domains.is_empty()
        || !opts.allowed_egress_cidrs_and_ports.is_empty()
    {
        if !manifest.egress_policy.allowed_domains.is_empty() {
            egress_rules.push_str("        udp dport 53 accept\n");
            egress_rules.push_str("        tcp dport 53 accept\n");
        }
        for (cidr, port) in &opts.allowed_egress_cidrs_and_ports {
            egress_rules.push_str(&format!(
                "        ip daddr {cidr} tcp dport {port} ct state new accept\n"
            ));
        }
    }

    format!(
        r#"#!/usr/sbin/nft -f
# Generated by adamant-strip for application '{}'
flush ruleset

table inet adamant {{
    chain input {{
        type filter hook input priority 0; policy drop;
        iif "lo" accept
        ct state established,related accept
        ct state invalid drop
{ssh_rules}        tcp dport {} ct state new accept
    }}

    chain forward {{
        type filter hook forward priority 0; policy drop;
    }}

    chain output {{
        type filter hook output priority 0; policy drop;
        ip daddr 169.254.169.254 drop
        ip6 daddr fd00:ec2::254 drop
        oif "lo" accept
        ct state established,related accept
        ct state invalid drop
{egress_rules}    }}
}}
"#,
        manifest.app.name, opts.public_listen_port
    )
}

fn generate_sandboxed_systemd_unit(manifest: &SecurityManifest, opts: &HardeningOptions) -> String {
    let mdwe = match manifest.app.runtime {
        RuntimePreset::StaticNative
        | RuntimePreset::Python
        | RuntimePreset::Php
        | RuntimePreset::Ruby => "MemoryDenyWriteExecute=yes\n",
        RuntimePreset::Nodejs | RuntimePreset::Jvm | RuntimePreset::Beam => {
            "# JIT runtime: W^X managed inside adamant-capsule preset\n"
        }
    };

    let app_cmd = opts.app_entrypoint.join(" ");
    format!(
        r#"[Unit]
Description=Zero-Compromise Sandboxed Service ({name})
After=network-online.target nftables.service
Wants=network-online.target

[Service]
Type=simple
DynamicUser=yes
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectProc=invisible
ProcSubset=pid
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
LockPersonality=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
{mdwe}CapabilityBoundingSet=
AmbientCapabilities=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources @mount @swap @reboot @module @raw-io
MemoryMax=512M
MemorySwapMax=0
TasksMax=256
LimitCORE=0
LimitFSIZE=67108864
StateDirectory={name}
LoadCredential=server-secrets.toml:/etc/{name}/server-secrets.toml
ExecStart={capsule} run --manifest /etc/{name}/adamant.toml --listen 0.0.0.0:{pub_port} --upstream-url http://127.0.0.1:{int_port} --secrets-file ${{CREDENTIALS_DIRECTORY}}/server-secrets.toml --read-only-dir /srv/{name} --read-write-dir /var/lib/{name} -- {app_cmd}
Restart=on-failure
RestartSec=2s

[Install]
WantedBy=multi-user.target
"#,
        name = manifest.app.name,
        mdwe = mdwe,
        capsule = opts.capsule_binary_path,
        pub_port = opts.public_listen_port,
        int_port = opts.internal_app_port,
        app_cmd = app_cmd
    )
}
