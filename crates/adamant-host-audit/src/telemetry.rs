use adamant_strip::{DpkgPackage, parse_dpkg_status, provisioner::parse_sysctl_kv};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessEntry {
    pub pid: u32,
    pub comm: String,
    pub cmdline: String,
    pub uid: u32,
    pub exe_target: Option<String>,
    pub exe_is_deleted: bool,
    pub no_new_privs: bool,
    pub seccomp_mode: u8,
    pub cap_eff_hex: String,
    pub cap_prm_hex: String,
    pub environ_vars: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SocketProto {
    Tcp,
    Tcp6,
    Udp,
    Udp6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SocketState {
    Listen,
    Established,
    SynSent,
    Other(u8),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelSocketEntry {
    pub proto: SocketProto,
    pub local_ip: IpAddr,
    pub local_port: u16,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    pub state: SocketState,
    pub inode: u64,
    pub owner_pid: Option<u32>,
    pub owner_comm: Option<String>,
    pub owner_uid: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswdAccount {
    pub username: String,
    pub passwd_field: String,
    pub uid: u32,
    pub shell: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostSnapshot {
    pub rootfs: String,
    pub dpkg_available: bool,
    pub installed_packages: BTreeMap<String, DpkgPackage>,
    pub processes: Vec<ProcessEntry>,
    pub sockets: Vec<KernelSocketEntry>,
    pub raw_and_packet_sockets: usize,
    pub exposed_container_sockets: Vec<String>,
    pub sysctls: BTreeMap<String, String>,
    pub modprobe_rules: String,
    pub loaded_kernel_modules: BTreeSet<String>,
    pub ld_so_preload: Option<String>,
    pub ld_so_conf_lines: Vec<String>,
    pub mount_options: BTreeMap<String, BTreeSet<String>>,
    pub file_modes: BTreeMap<String, u32>,
    pub unauthorized_suid_sgid_files: Vec<String>,
    pub world_writable_app_files: Vec<String>,
    pub dangerous_trust_files: Vec<String>,
    pub default_umask: Option<String>,
    pub passwd_accounts: Vec<PasswdAccount>,
    pub empty_shadow_users: Vec<String>,
    pub sudoers_combined: String,
    pub limits_conf: String,
    pub pam_su_conf: String,
    pub sshd_conf: Option<String>,
    pub cron_anomalies: Vec<String>,
    pub masked_systemd_units: BTreeSet<String>,
    pub writable_or_tmp_systemd_units: Vec<String>,
    pub journald_conf: String,
    pub timesyncd_conf: String,
    pub hosts_content: String,
    pub nftables_conf: Option<String>,
    pub app_systemd_unit: Option<String>,
    pub proc_swaps_present: bool,
    pub active_cleartext_swaps: Vec<String>,
    pub fstab_has_cleartext_swap: bool,
    pub exposed_k8s_artifacts: Vec<String>,
    pub active_lsm_list: String,
    pub grub_lsm_conf: String,
    pub binary_hashes_conf: Option<String>,
    pub openssl_crypto_policy: Option<String>,
    pub host_sbom_json: Option<String>,
    pub crypttab_conf: Option<String>,
    pub disk_encryption_conf: Option<String>,
}

/// Pure-Rust read-only Linux host collector inspecting `<rootfs>/proc`, `<rootfs>/var/lib/dpkg/status`,
/// `<rootfs>/etc/*`, filesystem modes, mounts, PAM/SSH/sudoers, cron, and systemd sandboxing.
pub fn collect_host_snapshot(rootfs: &Path, app_name: &str) -> anyhow::Result<HostSnapshot> {
    // 1. Installed packages (/var/lib/dpkg/status)
    let dpkg_path = rootfs.join("var/lib/dpkg/status");
    let (dpkg_available, installed_packages) = if dpkg_path.exists() {
        let raw = std::fs::read_to_string(&dpkg_path)?;
        (true, parse_dpkg_status(&raw))
    } else {
        (false, BTreeMap::new())
    };

    // 2. Running processes & socket inode ownership map (/proc/<pid>/*)
    let proc_dir = rootfs.join("proc");
    let mut processes = Vec::new();
    let mut inode_owners: HashMap<u64, (u32, String, u32)> = HashMap::new();

    if proc_dir.exists()
        && let Ok(entries) = std::fs::read_dir(&proc_dir)
    {
        for entry in entries.flatten() {
            let fname = entry.file_name();
            let Some(pid_str) = fname.to_str() else {
                continue;
            };
            let Ok(pid) = pid_str.parse::<u32>() else {
                continue;
            };

            let p_dir = entry.path();
            let comm = std::fs::read_to_string(p_dir.join("comm"))
                .unwrap_or_default()
                .trim()
                .to_string();
            if comm.is_empty() {
                continue;
            }

            let cmdline_raw = std::fs::read(p_dir.join("cmdline")).unwrap_or_default();
            let cmdline = cmdline_raw
                .split(|&b| b == 0)
                .filter(|s| !s.is_empty())
                .map(|s| String::from_utf8_lossy(s).to_string())
                .collect::<Vec<_>>()
                .join(" ");

            let environ_raw = std::fs::read(p_dir.join("environ")).unwrap_or_default();
            let environ_vars = environ_raw
                .split(|&b| b == 0)
                .filter(|s| !s.is_empty())
                .map(|s| String::from_utf8_lossy(s).to_string())
                .collect::<Vec<_>>();

            let status_text = std::fs::read_to_string(p_dir.join("status")).unwrap_or_default();
            let mut uid = 0u32;
            let mut no_new_privs = false;
            let mut seccomp_mode = 0u8;
            let mut cap_eff_hex = String::from("0000000000000000");
            let mut cap_prm_hex = String::from("0000000000000000");

            for line in status_text.lines() {
                if let Some(rest) = line.strip_prefix("Uid:") {
                    if let Some(real_uid) = rest
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse::<u32>().ok())
                    {
                        uid = real_uid;
                    }
                } else if let Some(rest) = line.strip_prefix("NoNewPrivs:") {
                    no_new_privs = rest.trim() == "1";
                } else if let Some(rest) = line.strip_prefix("Seccomp:") {
                    seccomp_mode = rest.trim().parse::<u8>().unwrap_or(0);
                } else if let Some(rest) = line.strip_prefix("CapEff:") {
                    cap_eff_hex = rest.trim().to_string();
                } else if let Some(rest) = line.strip_prefix("CapPrm:") {
                    cap_prm_hex = rest.trim().to_string();
                }
            }

            let exe_target = std::fs::read_link(p_dir.join("exe"))
                .ok()
                .map(|p| p.to_string_lossy().to_string())
                .or_else(|| {
                    std::fs::read_to_string(p_dir.join("exe_link"))
                        .ok()
                        .map(|s| s.trim().to_string())
                });
            let exe_is_deleted = exe_target
                .as_deref()
                .is_some_and(|t| t.ends_with(" (deleted)"));

            let fd_dir = p_dir.join("fd");
            if let Ok(fds) = std::fs::read_dir(&fd_dir) {
                for fd_entry in fds.flatten() {
                    let link_str = std::fs::read_link(fd_entry.path())
                        .ok()
                        .map(|p| p.to_string_lossy().to_string())
                        .or_else(|| {
                            std::fs::read_to_string(fd_entry.path())
                                .ok()
                                .map(|s| s.trim().to_string())
                        });
                    if let Some(target) = link_str
                        && let Some(ino_str) = target
                            .strip_prefix("socket:[")
                            .and_then(|s| s.strip_suffix(']'))
                        && let Ok(ino) = ino_str.parse::<u64>()
                    {
                        inode_owners.insert(ino, (pid, comm.clone(), uid));
                    }
                }
            }

            processes.push(ProcessEntry {
                pid,
                comm,
                cmdline,
                uid,
                exe_target,
                exe_is_deleted,
                no_new_privs,
                seccomp_mode,
                cap_eff_hex,
                cap_prm_hex,
                environ_vars,
            });
        }
    }

    // 3. Kernel socket tables (/proc/net/tcp, tcp6, udp, udp6, raw, raw6, packet)
    let mut sockets = Vec::new();
    for (rel, proto, is_v6, is_udp) in [
        ("proc/net/tcp", SocketProto::Tcp, false, false),
        ("proc/net/tcp6", SocketProto::Tcp6, true, false),
        ("proc/net/udp", SocketProto::Udp, false, true),
        ("proc/net/udp6", SocketProto::Udp6, true, true),
    ] {
        let p = rootfs.join(rel);
        if let Ok(content) = std::fs::read_to_string(p) {
            parse_proc_net_table(&content, proto, is_v6, is_udp, &inode_owners, &mut sockets);
        }
    }

    let mut raw_and_packet_sockets = 0usize;
    for rel in ["proc/net/raw", "proc/net/raw6", "proc/net/packet"] {
        if let Ok(content) = std::fs::read_to_string(rootfs.join(rel)) {
            raw_and_packet_sockets += content
                .lines()
                .skip(1)
                .filter(|l| !l.trim().is_empty())
                .count();
        }
    }

    let mut exposed_container_sockets = Vec::new();
    for sock_rel in [
        "var/run/docker.sock",
        "run/docker.sock",
        "run/containerd/containerd.sock",
        "run/podman/podman.sock",
        "var/run/crio.sock",
        "run/crio/crio.sock",
    ] {
        if rootfs.join(sock_rel).exists() {
            exposed_container_sockets.push(format!("/{sock_rel}"));
        }
    }

    // 4. Kernel sysctl posture (/proc/sys/... + /etc/sysctl.d/*.conf)
    let mut sysctls = BTreeMap::new();
    let sysctl_keys = [
        "kernel.randomize_va_space",
        "kernel.kptr_restrict",
        "kernel.dmesg_restrict",
        "kernel.yama.ptrace_scope",
        "kernel.unprivileged_bpf_disabled",
        "kernel.perf_event_paranoid",
        "kernel.kexec_load_disabled",
        "kernel.sysrq",
        "vm.unprivileged_userfaultfd",
        "vm.mmap_min_addr",
        "dev.tty.ldisc_autoload",
        "fs.suid_dumpable",
        "fs.protected_fifos",
        "fs.protected_regular",
        "fs.protected_hardlinks",
        "fs.protected_symlinks",
        "net.ipv4.tcp_syncookies",
        "net.ipv4.tcp_rfc1337",
        "net.ipv4.conf.all.rp_filter",
        "net.ipv4.conf.default.rp_filter",
        "net.ipv4.conf.all.accept_redirects",
        "net.ipv4.conf.default.accept_redirects",
        "net.ipv4.conf.all.secure_redirects",
        "net.ipv4.conf.all.send_redirects",
        "net.ipv4.icmp_ignore_bogus_error_responses",
        "net.ipv4.conf.all.accept_source_route",
        "net.ipv4.conf.all.log_martians",
        "net.ipv4.ip_forward",
        "net.ipv6.conf.all.forwarding",
        "net.ipv6.conf.all.accept_redirects",
        "net.ipv6.conf.all.accept_source_route",
    ];
    for key in sysctl_keys {
        let proc_file = rootfs.join("proc/sys").join(key.replace('.', "/"));
        if let Ok(val) = std::fs::read_to_string(proc_file) {
            sysctls.insert(key.to_string(), val.trim().to_string());
        }
    }
    if let Ok(entries) = std::fs::read_dir(rootfs.join("etc/sysctl.d")) {
        for e in entries.flatten() {
            if e.path().extension().and_then(|x| x.to_str()) == Some("conf")
                && let Ok(text) = std::fs::read_to_string(e.path())
            {
                for (k, v) in parse_sysctl_kv(&text) {
                    sysctls.entry(k).or_insert(v);
                }
            }
        }
    }

    // 5. Modprobe blacklists, loaded /proc/modules & dynamic linker preload
    let modprobe_rules = read_all_files_in_dir(&rootfs.join("etc/modprobe.d"));
    let mut loaded_kernel_modules = BTreeSet::new();
    if let Ok(mods) = std::fs::read_to_string(rootfs.join("proc/modules")) {
        for line in mods.lines() {
            if let Some(name) = line.split_whitespace().next() {
                loaded_kernel_modules.insert(name.replace('-', "_"));
            }
        }
    }
    let ld_so_preload = std::fs::read_to_string(rootfs.join("etc/ld.so.preload"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let ld_so_conf_lines = read_all_files_in_dir(&rootfs.join("etc/ld.so.conf.d"))
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(ToString::to_string)
        .collect();

    // 6. Mount options (/proc/mounts + /etc/fstab fallback)
    let mut mount_options: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for rel in ["etc/fstab", "proc/mounts"] {
        if let Ok(text) = std::fs::read_to_string(rootfs.join(rel)) {
            for line in text.lines() {
                let t = line.trim();
                if t.is_empty() || t.starts_with('#') {
                    continue;
                }
                let cols: Vec<&str> = t.split_whitespace().collect();
                if cols.len() >= 4 {
                    let mnt = cols[1].to_string();
                    let opts: BTreeSet<String> =
                        cols[3].split(',').map(|s| s.trim().to_string()).collect();
                    mount_options.insert(mnt, opts);
                }
            }
        }
    }

    // 7. File modes, SUID/SGID binaries, world-writable app files, trust files & umask
    let mut file_modes = BTreeMap::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for rel in [
            "etc/passwd",
            "etc/group",
            "etc/shadow",
            "etc/gshadow",
            "etc/hosts",
            "etc/resolv.conf",
            "tmp",
            "var/tmp",
        ] {
            if let Ok(meta) = std::fs::metadata(rootfs.join(rel)) {
                file_modes.insert(format!("/{rel}"), meta.permissions().mode() & 0o7777);
            }
        }
    }

    let (unauthorized_suid_sgid_files, world_writable_app_files) =
        scan_suid_and_app_permissions(rootfs, app_name);

    let mut dangerous_trust_files = Vec::new();
    for rel in [
        "etc/hosts.equiv",
        "root/.rhosts",
        "root/.shosts",
        "root/.ssh/id_rsa",
        "srv/.rhosts",
    ] {
        if rootfs.join(rel).exists() {
            dangerous_trust_files.push(format!("/{rel}"));
        }
    }

    let default_umask = extract_default_umask(rootfs);

    // 8. Identity accounts (/etc/passwd, /etc/shadow, /etc/sudoers*, PAM, limits, sshd)
    let mut passwd_accounts = Vec::new();
    if let Ok(pw) = std::fs::read_to_string(rootfs.join("etc/passwd")) {
        for line in pw.lines() {
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() >= 7
                && let Ok(uid) = parts[2].parse::<u32>()
            {
                passwd_accounts.push(PasswdAccount {
                    username: parts[0].into(),
                    passwd_field: parts[1].into(),
                    uid,
                    shell: parts[6].trim().into(),
                });
            }
        }
    }

    let mut empty_shadow_users = Vec::new();
    if let Ok(sh) = std::fs::read_to_string(rootfs.join("etc/shadow")) {
        for line in sh.lines() {
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() >= 2 && parts[1].trim().is_empty() {
                empty_shadow_users.push(parts[0].to_string());
            }
        }
    }

    let mut sudoers_combined =
        std::fs::read_to_string(rootfs.join("etc/sudoers")).unwrap_or_default();
    sudoers_combined.push('\n');
    sudoers_combined.push_str(&read_all_files_in_dir(&rootfs.join("etc/sudoers.d")));

    let limits_conf = read_all_files_in_dir(&rootfs.join("etc/security/limits.d"));
    let pam_su_conf = std::fs::read_to_string(rootfs.join("etc/pam.d/su")).unwrap_or_default();
    let sshd_conf = read_sshd_combined(rootfs);

    // 9. Cron persistence, systemd masked units, writable units, journald & timesyncd
    let cron_anomalies = scan_cron_anomalies(rootfs);
    let (masked_systemd_units, writable_or_tmp_systemd_units) =
        scan_systemd_units(&rootfs.join("etc/systemd/system"));
    let journald_conf = read_all_files_in_dir(&rootfs.join("etc/systemd/journald.conf.d"));
    let timesyncd_conf = read_all_files_in_dir(&rootfs.join("etc/systemd/timesyncd.conf.d"));
    let hosts_content = std::fs::read_to_string(rootfs.join("etc/hosts")).unwrap_or_default();

    // 10. nftables & app systemd unit
    let nftables_conf = std::fs::read_to_string(rootfs.join("etc/nftables.d/adamant.nft"))
        .or_else(|_| std::fs::read_to_string(rootfs.join("etc/nftables.conf")))
        .ok();
    let app_systemd_unit =
        std::fs::read_to_string(rootfs.join(format!("etc/systemd/system/{app_name}.service"))).ok();

    // 11. Cloud/container boundaries, swap at-rest posture, active LSMs, crypto floor, binary hashes & host SBOM
    let swaps_path = rootfs.join("proc/swaps");
    let (proc_swaps_present, active_cleartext_swaps) = if let Ok(raw_swaps) =
        std::fs::read_to_string(&swaps_path)
    {
        let active: Vec<String> = raw_swaps
            .lines()
            .skip(1)
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .filter_map(|l| l.split_whitespace().next())
            .filter(|dev| !dev.contains("crypt") && !dev.contains("zram"))
            .map(ToString::to_string)
            .collect();
        (true, active)
    } else {
        (false, Vec::new())
    };

    let fstab_has_cleartext_swap = std::fs::read_to_string(rootfs.join("etc/fstab"))
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .any(|l| {
            let cols: Vec<&str> = l.split_whitespace().collect();
            cols.len() >= 3 && (cols[1] == "swap" || cols[2] == "swap") && !cols[0].contains("crypt")
        });

    let mut exposed_k8s_artifacts = Vec::new();
    for k8s_rel in [
        "var/run/secrets/kubernetes.io/serviceaccount/token",
        "run/secrets/kubernetes.io/serviceaccount/token",
        "etc/kubernetes/admin.conf",
        "etc/kubernetes/kubelet.conf",
        "var/lib/kubelet/config.yaml",
    ] {
        if rootfs.join(k8s_rel).exists() {
            exposed_k8s_artifacts.push(format!("/{k8s_rel}"));
        }
    }

    let active_lsm_list = std::fs::read_to_string(rootfs.join("sys/kernel/security/lsm"))
        .unwrap_or_default()
        .trim()
        .to_string();
    let grub_lsm_conf = read_all_files_in_dir(&rootfs.join("etc/default/grub.d"));
    let binary_hashes_conf =
        std::fs::read_to_string(rootfs.join("etc/sec-platform/binary-hashes.sha256")).ok();
    let openssl_crypto_policy =
        std::fs::read_to_string(rootfs.join("etc/ssl/openssl.cnf.d/99-adamant-fips-modern.cnf"))
            .ok();
    let host_sbom_json =
        std::fs::read_to_string(rootfs.join("etc/sec-platform/host-sbom.spdx.json")).ok();
    let crypttab_conf = std::fs::read_to_string(rootfs.join("etc/crypttab")).ok();
    let disk_encryption_conf =
        std::fs::read_to_string(rootfs.join("etc/sec-platform/disk-encryption.conf")).ok();

    Ok(HostSnapshot {
        rootfs: rootfs.to_string_lossy().to_string(),
        dpkg_available,
        installed_packages,
        processes,
        sockets,
        raw_and_packet_sockets,
        exposed_container_sockets,
        sysctls,
        modprobe_rules,
        loaded_kernel_modules,
        ld_so_preload,
        ld_so_conf_lines,
        mount_options,
        file_modes,
        unauthorized_suid_sgid_files,
        world_writable_app_files,
        dangerous_trust_files,
        default_umask,
        passwd_accounts,
        empty_shadow_users,
        sudoers_combined,
        limits_conf,
        pam_su_conf,
        sshd_conf,
        cron_anomalies,
        masked_systemd_units,
        writable_or_tmp_systemd_units,
        journald_conf,
        timesyncd_conf,
        hosts_content,
        nftables_conf,
        app_systemd_unit,
        proc_swaps_present,
        active_cleartext_swaps,
        fstab_has_cleartext_swap,
        exposed_k8s_artifacts,
        active_lsm_list,
        grub_lsm_conf,
        binary_hashes_conf,
        openssl_crypto_policy,
        host_sbom_json,
        crypttab_conf,
        disk_encryption_conf,
    })
}

fn read_all_files_in_dir(dir: &Path) -> String {
    let mut out = String::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for e in entries.flatten() {
            if let Ok(t) = std::fs::read_to_string(e.path()) {
                out.push_str(&t);
                out.push('\n');
            }
        }
    }
    out
}

fn read_sshd_combined(rootfs: &Path) -> Option<String> {
    let main_cfg = std::fs::read_to_string(rootfs.join("etc/ssh/sshd_config")).ok();
    let dropin = read_all_files_in_dir(&rootfs.join("etc/ssh/sshd_config.d"));
    if main_cfg.is_none() && dropin.trim().is_empty() {
        None
    } else {
        Some(format!("{}\n{dropin}", main_cfg.unwrap_or_default()))
    }
}

fn extract_default_umask(rootfs: &Path) -> Option<String> {
    let prof = read_all_files_in_dir(&rootfs.join("etc/profile.d"));
    for line in prof.lines() {
        let t = line.trim();
        if let Some(val) = t.strip_prefix("umask") {
            let v = val.trim();
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    if let Ok(defs) = std::fs::read_to_string(rootfs.join("etc/login.defs")) {
        for line in defs.lines() {
            let t = line.trim();
            if t.starts_with("UMASK")
                && let Some(v) = t.split_whitespace().nth(1)
            {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn scan_suid_and_app_permissions(rootfs: &Path, app_name: &str) -> (Vec<String>, Vec<String>) {
    let mut suid_hits = Vec::new();
    let mut writable_app_hits = Vec::new();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Avoid walking huge live `/` usr trees during quick live smoke test unless isolated rootfs
        let is_live_root = rootfs == Path::new("/");
        let bin_dirs: &[&str] = if is_live_root {
            &[]
        } else {
            &["usr/bin", "bin", "usr/sbin", "sbin", "srv"]
        };
        for rel in bin_dirs {
            let dir = rootfs.join(rel);
            if let Ok(entries) = std::fs::read_dir(&dir) {
                for e in entries.flatten() {
                    if let Ok(meta) = std::fs::symlink_metadata(e.path())
                        && !meta.file_type().is_symlink()
                    {
                        let mode = meta.permissions().mode();
                        if (mode & 0o6000) != 0 {
                            suid_hits.push(format!(
                                "/{}/{} ({:o})",
                                rel,
                                e.file_name().to_string_lossy(),
                                mode & 0o7777
                            ));
                        }
                    }
                }
            }
        }

        for app_rel in [format!("srv/{app_name}"), format!("etc/{app_name}")] {
            let dir = rootfs.join(&app_rel);
            if let Ok(entries) = std::fs::read_dir(&dir) {
                for e in entries.flatten() {
                    if let Ok(meta) = std::fs::symlink_metadata(e.path())
                        && !meta.file_type().is_symlink()
                    {
                        let mode = meta.permissions().mode();
                        if (mode & 0o0002) != 0 {
                            writable_app_hits.push(format!(
                                "/{}/{}",
                                app_rel,
                                e.file_name().to_string_lossy()
                            ));
                        }
                    }
                }
            }
        }
    }
    (suid_hits, writable_app_hits)
}

fn scan_cron_anomalies(rootfs: &Path) -> Vec<String> {
    let mut hits = Vec::new();
    for rel in ["var/spool/cron/crontabs", "etc/cron.d", "etc/cron.hourly"] {
        let dir = rootfs.join(rel);
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for e in entries.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                if name.starts_with('.') {
                    continue;
                }
                if rel == "var/spool/cron/crontabs" {
                    hits.push(format!("user crontab present: {name}"));
                }
                if let Ok(body) = std::fs::read_to_string(e.path())
                    && (body.contains("curl ")
                        || body.contains("wget ")
                        || body.contains("/tmp/")
                        || body.contains("| sh")
                        || body.contains("| bash"))
                {
                    hits.push(format!("suspicious cron job in /{rel}/{name}"));
                }
            }
        }
    }
    hits
}

fn scan_systemd_units(systemd_dir: &Path) -> (BTreeSet<String>, Vec<String>) {
    let mut masked = BTreeSet::new();
    let mut bad_units = Vec::new();
    let Ok(entries) = std::fs::read_dir(systemd_dir) else {
        return (masked, bad_units);
    };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        let p = e.path();
        if let Ok(target) = std::fs::read_link(&p) {
            if target == Path::new("/dev/null") {
                masked.insert(name);
            }
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = std::fs::metadata(&p)
                && (meta.permissions().mode() & 0o0002) != 0
            {
                bad_units.push(format!("{name} is world-writable"));
            }
        }
        if name.ends_with(".service")
            && let Ok(text) = std::fs::read_to_string(&p)
            && (text.contains("ExecStart=/tmp/") || text.contains("ExecStart=/dev/shm/"))
        {
            bad_units.push(format!("{name} executes from volatile temp directory"));
        }
    }
    (masked, bad_units)
}

fn parse_proc_net_table(
    content: &str,
    proto: SocketProto,
    is_v6: bool,
    is_udp: bool,
    inode_owners: &HashMap<u64, (u32, String, u32)>,
    out: &mut Vec<KernelSocketEntry>,
) {
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let Some((local_ip, local_port)) = parse_hex_addr_port(cols[1], is_v6) else {
            continue;
        };
        let Some((remote_ip, remote_port)) = parse_hex_addr_port(cols[2], is_v6) else {
            continue;
        };
        let Ok(st_byte) = u8::from_str_radix(cols[3], 16) else {
            continue;
        };
        let inode = cols[9].parse::<u64>().unwrap_or(0);

        let state = match (is_udp, st_byte) {
            (false, 0x0A) => SocketState::Listen,
            (true, 0x07) if local_port > 0 && remote_port == 0 => SocketState::Listen,
            (_, 0x01) => SocketState::Established,
            (_, 0x02) => SocketState::SynSent,
            (_, other) => SocketState::Other(other),
        };

        let (owner_pid, owner_comm, owner_uid) = match inode_owners.get(&inode) {
            Some((pid, comm, uid)) => (Some(*pid), Some(comm.clone()), Some(*uid)),
            None => (None, None, None),
        };

        out.push(KernelSocketEntry {
            proto,
            local_ip,
            local_port,
            remote_ip,
            remote_port,
            state,
            inode,
            owner_pid,
            owner_comm,
            owner_uid,
        });
    }
}

fn parse_hex_addr_port(token: &str, is_v6: bool) -> Option<(IpAddr, u16)> {
    let (ip_hex, port_hex) = token.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;

    if !is_v6 {
        if ip_hex.len() != 8 {
            return None;
        }
        let raw_le = u32::from_str_radix(ip_hex, 16).ok()?;
        let octets = raw_le.to_le_bytes();
        Some((
            IpAddr::V4(Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3])),
            port,
        ))
    } else {
        if ip_hex.len() != 32 {
            return None;
        }
        let mut bytes = [0u8; 16];
        for i in 0..4 {
            let word_hex = &ip_hex[i * 8..(i + 1) * 8];
            let word = u32::from_str_radix(word_hex, 16).ok()?;
            bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
        }
        Some((IpAddr::V6(Ipv6Addr::from(bytes)), port))
    }
}
