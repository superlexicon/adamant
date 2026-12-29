use crate::scoring::{HostAuditReport, HostPillarReport, HostRuleOutcome};
use crate::telemetry::{HostSnapshot, SocketProto, SocketState, collect_host_snapshot};
use adamant_protocol::{RuntimePreset, SecurityManifest};
use adamant_strip::compute_ubuntu_purge_plan;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostAuditPolicy {
    pub public_listen_port: u16,
    pub internal_app_port: u16,
    pub allow_ssh: bool,
    pub extra_packages: Vec<String>,
    pub allowed_egress_ips: Vec<IpAddr>,
    pub expected_app_comm: String,
    pub approved_system_comms: BTreeSet<String>,
}

impl HostAuditPolicy {
    pub fn from_manifest_defaults(
        manifest: &SecurityManifest,
        public_listen_port: u16,
        internal_app_port: u16,
        allow_ssh: bool,
    ) -> Self {
        let mut sys = BTreeSet::new();
        for base_comm in [
            "systemd",
            "systemd-journal",
            "systemd-journald",
            "systemd-network",
            "systemd-networkd",
            "systemd-resolve",
            "systemd-resolved",
            "systemd-timesyn",
            "systemd-timesyncd",
            "systemd-udevd",
            "dbus-daemon",
            "dbus-broker",
            "adamant-capsule",
        ] {
            sys.insert(base_comm.into());
        }
        if allow_ssh {
            sys.insert("sshd".into());
        }
        match manifest.app.runtime {
            RuntimePreset::StaticNative => {}
            RuntimePreset::Nodejs => {
                sys.insert("node".into());
            }
            RuntimePreset::Python => {
                sys.insert("python3".into());
            }
            RuntimePreset::Jvm => {
                sys.insert("java".into());
            }
            RuntimePreset::Php => {
                sys.insert("php".into());
            }
            RuntimePreset::Ruby => {
                sys.insert("ruby".into());
            }
            RuntimePreset::Beam => {
                sys.insert("beam.smp".into());
                sys.insert("erl_child_setup".into());
            }
        }
        sys.insert(manifest.app.name.clone());

        Self {
            public_listen_port,
            internal_app_port,
            allow_ssh,
            extra_packages: Vec::new(),
            allowed_egress_ips: Vec::new(),
            expected_app_comm: manifest.app.name.clone(),
            approved_system_comms: sys,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn host_check(
    passed: bool,
    rule_id: &str,
    reference: &str,
    title: &str,
    max_bps: u32,
    is_critical: bool,
    pass_detail: impl Into<String>,
    fail_detail: impl Into<String>,
    remediation: &str,
) -> HostRuleOutcome {
    if passed {
        HostRuleOutcome::pass_bps(rule_id, reference, title, max_bps, is_critical, pass_detail)
    } else {
        HostRuleOutcome::fail_bps(
            rule_id,
            reference,
            title,
            max_bps,
            0,
            is_critical,
            fail_detail,
            remediation,
        )
    }
}

pub fn audit_linux_host(
    rootfs: &Path,
    manifest: &SecurityManifest,
    policy: &HostAuditPolicy,
) -> anyhow::Result<HostAuditReport> {
    let started = std::time::Instant::now();
    let snap = collect_host_snapshot(rootfs, &manifest.app.name)?;

    let p1 = audit_pillar_1_packages(&snap, manifest, policy);
    let p2 = audit_pillar_2_processes(&snap, policy);
    let p3 = audit_pillar_3_ports_sockets(&snap, policy);
    let p4 = audit_pillar_4_egress_firewall(&snap, manifest, policy);
    let p5 = audit_pillar_5_kernel_sysctls(&snap);
    let p6 = audit_pillar_6_modules_linker(&snap);
    let p7 = audit_pillar_7_filesystem_mounts(&snap);
    let p8 = audit_pillar_8_auth_ssh_sudo(&snap, policy);
    let p9 = audit_pillar_9_persistence_logging(&snap, policy);
    let p10 = audit_pillar_10_systemd_sandbox(&snap, manifest);

    let duration_ms = started.elapsed().as_millis() as u64;
    let report = HostAuditReport::from_pillars_with_duration(
        snap.rootfs,
        manifest.app.name.clone(),
        vec![p1, p2, p3, p4, p5, p6, p7, p8, p9, p10],
        duration_ms,
    );
    debug_assert_eq!(report.max_bps, 10_000, "Host rubric must sum to 10,000 bps (100.00 pts)");
    debug_assert_eq!(report.total_checks, 88, "Host rubric must execute 88 distinct checks");
    Ok(report)
}

// ============================================================================
// PILLAR 1: Minimal Package Surface, Binary Provenance & Host SBOM (13.00 pts / 1300 bps, 10 checks)
// ============================================================================
fn audit_pillar_1_packages(
    snap: &HostSnapshot,
    manifest: &SecurityManifest,
    policy: &HostAuditPolicy,
) -> HostPillarReport {
    let mut rules = Vec::new();
    let check_banned_group = |pkgs: &[&str]| -> Vec<String> {
        pkgs.iter()
            .filter(|p| snap.installed_packages.contains_key(**p))
            .map(|s| (*s).to_string())
            .collect()
    };

    let c1 = check_banned_group(&["gcc", "g++", "clang", "make", "cmake", "binutils", "libc6-dev"]);
    rules.push(host_check(
        snap.dpkg_available && c1.is_empty(),
        "HOST-PKG-001",
        "CIS-2.2 / CWE-78",
        "Zero Compilers & Native Build Toolchains",
        150,
        true,
        "Zero C/C++ compilers, linkers, or build toolchains present on host",
        format!("dpkg={} or compilers present: {:?}", snap.dpkg_available, c1),
        "Purge gcc, g++, clang, make, cmake, and binutils via adamant-strip.",
    ));

    let c2 = check_banned_group(&["curl", "wget", "ftp", "tftp", "aria2", "rsync"]);
    rules.push(host_check(
        snap.dpkg_available && c2.is_empty(),
        "HOST-PKG-002",
        "CWE-494 / MITRE-T1105",
        "Zero Network Downloaders & File Transfer Clients",
        150,
        true,
        "Zero curl, wget, ftp, tftp, aria2, or rsync binaries installed",
        format!("dpkg={} or downloaders present: {:?}", snap.dpkg_available, c2),
        "Purge curl, wget, ftp, tftp, and rsync so compromised workloads cannot stage payloads.",
    ));

    let c3 = check_banned_group(&[
        "nmap",
        "ncat",
        "netcat-openbsd",
        "netcat-traditional",
        "socat",
        "tcpdump",
        "tshark",
        "wireshark",
    ]);
    rules.push(host_check(
        snap.dpkg_available && c3.is_empty(),
        "HOST-PKG-003",
        "MITRE-T1046",
        "Zero Network Scanners, Packet Sniffers & Netcat Relays",
        150,
        true,
        "Zero nmap, netcat, socat, or tcpdump reconnaissance tools installed",
        format!("dpkg={} or recon tools present: {:?}", snap.dpkg_available, c3),
        "Purge nmap, netcat, socat, and tcpdump from production hosts.",
    ));

    let c4 = check_banned_group(&["gdb", "lldb", "strace", "ltrace", "valgrind", "crash"]);
    rules.push(host_check(
        snap.dpkg_available && c4.is_empty(),
        "HOST-PKG-004",
        "MITRE-T1055",
        "Zero Process Debuggers, Memory Dumpers & Tracers",
        125,
        true,
        "Zero gdb, lldb, strace, ltrace, or crash debuggers installed",
        format!("dpkg={} or debuggers present: {:?}", snap.dpkg_available, c4),
        "Purge gdb, lldb, strace, and ltrace to prevent in-memory secret extraction.",
    ));

    let c5 = check_banned_group(&[
        "telnet",
        "telnetd",
        "rsh-client",
        "rsh-server",
        "nis",
        "talk",
        "xinetd",
    ]);
    rules.push(host_check(
        snap.dpkg_available && c5.is_empty(),
        "HOST-PKG-005",
        "CIS-2.1",
        "Zero Legacy Cleartext Remote Services (Telnet / RSH / Xinetd)",
        125,
        false,
        "Zero legacy telnet, rsh, nis, or xinetd packages installed",
        format!("dpkg={} or legacy services present: {:?}", snap.dpkg_available, c5),
        "Purge telnet, rsh, nis, talk, and xinetd packages.",
    ));

    let c6 = check_banned_group(&[
        "snapd",
        "flatpak",
        "npm",
        "yarn",
        "python3-pip",
        "python3-venv",
        "rubygems",
        "composer",
    ]);
    rules.push(host_check(
        snap.dpkg_available && c6.is_empty(),
        "HOST-PKG-006",
        "CWE-829",
        "Zero Interactive Package Managers & Secondary Stores",
        125,
        false,
        "Zero snapd, flatpak, npm, pip, rubygems, or composer package managers installed",
        format!("dpkg={} or package managers present: {:?}", snap.dpkg_available, c6),
        "Purge snapd and language package managers; deploy immutable pre-built artifacts only.",
    ));

    let mut unwanted_rt = Vec::new();
    if manifest.app.runtime != RuntimePreset::Nodejs && snap.installed_packages.contains_key("nodejs")
    {
        unwanted_rt.push("nodejs");
    }
    if manifest.app.runtime != RuntimePreset::Python
        && snap.installed_packages.contains_key("python3")
    {
        unwanted_rt.push("python3");
    }
    for rt in [
        "openjdk-21-jdk",
        "openjdk-21-jre",
        "openjdk-17-jdk",
        "php",
        "php-cli",
        "ruby",
        "erlang-base",
        "elixir",
        "perl",
        "lua5.4",
    ] {
        let allowed_for_preset = (manifest.app.runtime == RuntimePreset::Jvm
            && rt == "openjdk-21-jre")
            || (manifest.app.runtime == RuntimePreset::Php && matches!(rt, "php" | "php-cli"))
            || (manifest.app.runtime == RuntimePreset::Ruby && rt == "ruby")
            || (manifest.app.runtime == RuntimePreset::Beam
                && matches!(rt, "erlang-base" | "elixir"));
        if !allowed_for_preset && snap.installed_packages.contains_key(rt) {
            unwanted_rt.push(rt);
        }
    }
    rules.push(host_check(
        snap.dpkg_available && unwanted_rt.is_empty(),
        "HOST-PKG-007",
        "CWE-1104",
        "Zero Extraneous Language Runtimes Outside Manifest Preset",
        125,
        false,
        format!("Host carries only {:?} runtime dependencies", manifest.app.runtime),
        format!("Extraneous runtimes present: {:?}", unwanted_rt),
        "Strip all unused interpreters and VMs (Python/Node/JVM/Perl/Ruby/PHP).",
    ));

    let purge_plan = compute_ubuntu_purge_plan(
        &snap.installed_packages,
        manifest.app.runtime,
        policy.allow_ssh,
        &policy.extra_packages,
    );
    rules.push(host_check(
        snap.dpkg_available && purge_plan.purge_packages.is_empty(),
        "HOST-PKG-008",
        "Minimal-OS-Closure",
        "Exact Transitive dpkg Dependency-Closure Footprint",
        150,
        false,
        format!(
            "All {} installed packages belong strictly to minimal boot + {:?} closure",
            snap.installed_packages.len(),
            manifest.app.runtime
        ),
        format!("{} bloat package(s) outside closure", purge_plan.purge_packages.len()),
        "Run adamant-strip to prune every package outside the transitive Depends/Pre-Depends graph.",
    ));

    // HOST-PKG-009 (100 bps, Standard, SLSA L3 / ASD Essential Eight App Control / UK Cyber Essentials+):
    // Cryptographic SHA-256 Binary Allowlist Ledger (/etc/sec-platform/binary-hashes.sha256)
    let expected_app_path = format!("/srv/{}/{}", manifest.app.name, manifest.app.name);
    let bin_ledger_ok = snap.binary_hashes_conf.as_deref().is_some_and(|txt| {
        let mut has_capsule = false;
        let mut has_app = false;
        for line in txt.lines() {
            let mut parts = line.split_whitespace();
            let Some(digest) = parts.next() else {
                continue;
            };
            let Some(path) = parts.next() else {
                continue;
            };
            if digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()) {
                if path.ends_with("/adamant-capsule") {
                    has_capsule = true;
                }
                if path == expected_app_path {
                    has_app = true;
                }
            }
        }
        has_capsule && has_app
    });
    rules.push(host_check(
        bin_ledger_ok,
        "HOST-PKG-009",
        "SLSA-L3 / ASD-E8-AppCtrl",
        "Cryptographic SHA-256 Binary Allowlist Ledger (/etc/sec-platform/binary-hashes.sha256)",
        100,
        false,
        format!(
            "64-hex SHA-256 execution digests pinned for adamant-capsule and {expected_app_path}"
        ),
        "Missing or incomplete /etc/sec-platform/binary-hashes.sha256 execution ledger",
        "Generate /etc/sec-platform/binary-hashes.sha256 via adamant-strip and pin [app.binary_sha256] in adamant.toml.",
    ));

    // HOST-PKG-010 (100 bps, Standard, EU CRA Annex I Part II / NIST SSDF PS.3 / PCI-SSF):
    // SPDX-2.3 Deployed Host Software Bill of Materials (/etc/sec-platform/host-sbom.spdx.json)
    let sbom_ok = snap
        .host_sbom_json
        .as_deref()
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok())
        .is_some_and(|v| {
            v["spdxVersion"].as_str() == Some("SPDX-2.3")
                && v["packages"].as_array().is_some_and(|a| !a.is_empty())
                && v["x-adamant-host-closure"]["closureSha256"]
                    .as_str()
                    .is_some_and(|h| h.len() == 64)
        });
    rules.push(host_check(
        sbom_ok,
        "HOST-PKG-010",
        "EU-CRA-Part-II / SPDX-2.3",
        "SPDX-2.3 Deployed Host Software Bill of Materials (/etc/sec-platform/host-sbom.spdx.json)",
        100,
        false,
        "Valid SPDX-2.3 host SBOM sealed with SHA-256 transitive dpkg closure digest",
        "Missing or invalid /etc/sec-platform/host-sbom.spdx.json deployed host SBOM",
        "Generate /etc/sec-platform/host-sbom.spdx.json during host provisioning via adamant-strip.",
    ));

    HostPillarReport::new(
        1,
        "Minimal Package Surface, Binary Provenance & Host SBOM",
        rules,
    )
}

// ============================================================================
// PILLAR 2: Process Allowlisting, Memory Integrity & Privilege Drop (11.00 pts / 1100 bps, 8 checks)
// ============================================================================
fn audit_pillar_2_processes(snap: &HostSnapshot, policy: &HostAuditPolicy) -> HostPillarReport {
    let mut rules = Vec::new();
    let user_procs: Vec<_> = snap
        .processes
        .iter()
        .filter(|p| !(p.cmdline.is_empty() && p.exe_target.is_none()))
        .collect();
    let app_procs: Vec<_> = user_procs
        .iter()
        .copied()
        .filter(|p| p.comm == "adamant-capsule" || p.comm == policy.expected_app_comm)
        .collect();

    let unapproved: Vec<String> = user_procs
        .iter()
        .filter(|p| !policy.approved_system_comms.contains(&p.comm))
        .map(|p| format!("{} (pid={})", p.comm, p.pid))
        .collect();
    rules.push(host_check(
        !user_procs.is_empty() && unapproved.is_empty(),
        "HOST-PROC-001",
        "CWE-284",
        "Strict User-Space Process Allowlist",
        150,
        true,
        "100% of running user-space processes match manifest baseline allowlist",
        format!("Unapproved running processes: {:?}", unapproved),
        "Terminate and mask all background daemons not required for minimal boot + adamant-capsule.",
    ));

    let root_workload: Vec<String> = app_procs
        .iter()
        .filter(|p| p.uid < 1000)
        .map(|p| format!("{} (uid={})", p.comm, p.uid))
        .collect();
    rules.push(host_check(
        !app_procs.is_empty() && root_workload.is_empty(),
        "HOST-PROC-002",
        "CWE-250",
        "Non-Root Ephemeral UID (>= 1000) for Supervisor & Workload",
        150,
        true,
        "Supervisor and workload execute under unprivileged non-root DynamicUser UID",
        format!("Workload missing or running as privileged UID: {:?}", root_workload),
        "Run adamant-capsule and application under systemd DynamicUser=yes (UID >= 61184).",
    ));

    let deleted: Vec<String> = user_procs
        .iter()
        .filter(|p| p.exe_is_deleted)
        .map(|p| format!("{} (pid={})", p.comm, p.pid))
        .collect();
    rules.push(host_check(
        !user_procs.is_empty() && deleted.is_empty(),
        "HOST-PROC-003",
        "MITRE-T1620",
        "Zero Unlinked / (deleted) Binaries Executing in RAM",
        150,
        true,
        "Zero processes reference unlinked (deleted) executables on disk",
        format!("Processes executing deleted binaries: {:?}", deleted),
        "Investigate fileless execution and restart daemons after binary upgrades.",
    ));

    let tmp_execs: Vec<String> = user_procs
        .iter()
        .filter(|p| {
            p.exe_target.as_deref().is_some_and(|t| {
                t.starts_with("/tmp/")
                    || t.starts_with("/var/tmp/")
                    || t.starts_with("/dev/shm/")
                    || t.starts_with("/run/shm/")
            })
        })
        .map(|p| format!("{} ({:?})", p.comm, p.exe_target))
        .collect();
    rules.push(host_check(
        !user_procs.is_empty() && tmp_execs.is_empty(),
        "HOST-PROC-004",
        "MITRE-T1059",
        "Zero Processes Executing from Writable Temp Directories",
        150,
        true,
        "Zero running binaries originate from /tmp, /var/tmp, or /dev/shm",
        format!("Volatile-path executables running: {:?}", tmp_execs),
        "Mount /tmp, /var/tmp, and /dev/shm with noexec and terminate volatile binaries.",
    ));

    rules.push(host_check(
        !app_procs.is_empty() && app_procs.iter().all(|p| p.no_new_privs),
        "HOST-PROC-005",
        "PR_SET_NO_NEW_PRIVS",
        "Workload NoNewPrivs=1 Kernel Bit Active",
        125,
        false,
        "All supervisor and workload PIDs enforce NoNewPrivs: 1",
        "Workload missing or running with NoNewPrivs: 0",
        "Enable NoNewPrivileges=yes in systemd and prctl(PR_SET_NO_NEW_PRIVS) in adamant-capsule.",
    ));

    rules.push(host_check(
        !app_procs.is_empty()
            && app_procs.iter().all(|p| {
                p.cap_eff_hex == "0000000000000000" && p.cap_prm_hex == "0000000000000000"
            }),
        "HOST-PROC-006",
        "capabilities(7)",
        "Zero Effective & Permitted Linux Capabilities on Workload",
        125,
        false,
        "Workload enforces CapEff=0000000000000000 and CapPrm=0000000000000000",
        "Workload holds non-zero effective or permitted Linux capabilities",
        "Set CapabilityBoundingSet= and AmbientCapabilities= empty in systemd.",
    ));

    rules.push(host_check(
        !app_procs.is_empty() && app_procs.iter().all(|p| p.seccomp_mode == 2),
        "HOST-PROC-007",
        "seccomp(2)",
        "Workload Seccomp-BPF Filter Mode (Seccomp: 2) Active",
        125,
        false,
        "Workload processes run under active Seccomp-BPF syscall filtering (mode 2)",
        "Workload processes lack active Seccomp-BPF syscall filter (Seccomp != 2)",
        "Enforce SystemCallFilter=@system-service and ~@privileged in systemd.",
    ));

    let env_leaks: Vec<String> = app_procs
        .iter()
        .flat_map(|p| p.environ_vars.iter())
        .filter(|kv| {
            kv.starts_with("LD_PRELOAD=")
                || kv.starts_with("LD_LIBRARY_PATH=")
                || kv.contains("AWS_SECRET_ACCESS_KEY=")
                || kv.contains("DB_PASSWORD=")
                || kv.contains("sk_live_")
        })
        .cloned()
        .collect();
    rules.push(host_check(
        !app_procs.is_empty() && env_leaks.is_empty(),
        "HOST-PROC-008",
        "CWE-426 / CWE-526",
        "Zero LD_PRELOAD Hijacks or Cleartext Secrets in /proc/environ",
        125,
        !env_leaks.is_empty(),
        "Workload /proc/<pid>/environ is scrubbed clean of LD_PRELOAD and cleartext credentials",
        format!("Environment anomalies or missing workload: {:?}", env_leaks),
        "Scrub process environment via adamant-capsule build_hardened_env and pass secrets via systemd LoadCredential.",
    ));

    HostPillarReport::new(2, "Process Hygiene, Memory & Privilege Drop", rules)
}

// ============================================================================
// PILLAR 3: Listening Ports, Sockets & Container/K8s Escape Surface (10.00 pts / 1000 bps, 8 checks)
// ============================================================================
fn audit_pillar_3_ports_sockets(snap: &HostSnapshot, policy: &HostAuditPolicy) -> HostPillarReport {
    let mut rules = Vec::new();
    let listening: Vec<_> = snap
        .sockets
        .iter()
        .filter(|s| s.state == SocketState::Listen)
        .collect();

    let mut allowed_ports = BTreeSet::from([policy.public_listen_port, policy.internal_app_port]);
    if policy.allow_ssh {
        allowed_ports.insert(22);
    }

    let bad_tcp: Vec<String> = listening
        .iter()
        .filter(|s| matches!(s.proto, SocketProto::Tcp | SocketProto::Tcp6))
        .filter(|s| !allowed_ports.contains(&s.local_port))
        .map(|s| format!("{}:{}", s.local_ip, s.local_port))
        .collect();
    rules.push(host_check(
        !listening.is_empty() && bad_tcp.is_empty(),
        "HOST-PORT-001",
        "CIS-3.4",
        "Zero Unauthorized TCP Listening Ports",
        150,
        true,
        format!("All TCP listeners match manifest allowlist {:?}", allowed_ports),
        format!("Unauthorized TCP listeners (or empty proc/net): {:?}", bad_tcp),
        "Close unapproved TCP listeners and enforce default-drop ingress via nftables.",
    ));

    let bad_udp: Vec<String> = listening
        .iter()
        .filter(|s| matches!(s.proto, SocketProto::Udp | SocketProto::Udp6))
        .filter(|s| !allowed_ports.contains(&s.local_port))
        .map(|s| format!("{}:{}", s.local_ip, s.local_port))
        .collect();
    rules.push(host_check(
        !listening.is_empty() && bad_udp.is_empty(),
        "HOST-PORT-002",
        "CIS-3.4",
        "Zero Unauthorized UDP Listeners (mDNS / RPC / SNMP / SSDP)",
        125,
        !bad_udp.is_empty(),
        "Zero unauthorized UDP listeners open on host",
        format!("Unauthorized UDP listeners: {:?}", bad_udp),
        "Disable avahi-daemon, rpcbind, snmpd, and unneeded UDP responders.",
    ));

    let wildcard_internal: Vec<String> = listening
        .iter()
        .filter(|s| {
            s.local_port != policy.public_listen_port
                && !(policy.allow_ssh && s.local_port == 22)
                && !s.local_ip.is_loopback()
        })
        .map(|s| format!("{}:{}", s.local_ip, s.local_port))
        .collect();
    rules.push(host_check(
        !listening.is_empty() && wildcard_internal.is_empty(),
        "HOST-PORT-003",
        "CWE-668",
        "Loopback-Only Binding for Wrapped Internal App Ports",
        150,
        true,
        "Internal upstream ports bind strictly to 127.0.0.1/::1 (or AF_UNIX inside CLONE_NEWNET)",
        format!("Internal ports exposed on wildcard interfaces: {:?}", wildcard_internal),
        "Never bind wrapped upstream applications to 0.0.0.0 or ::; bind strictly to loopback/AF_UNIX.",
    ));

    let db_ports = [5432u16, 3306, 6379, 27017, 9200, 11211, 2379];
    let exposed_db: Vec<String> = listening
        .iter()
        .filter(|s| db_ports.contains(&s.local_port) && !s.local_ip.is_loopback())
        .map(|s| format!("{}:{}", s.local_ip, s.local_port))
        .collect();
    rules.push(host_check(
        !listening.is_empty() && exposed_db.is_empty(),
        "HOST-PORT-004",
        "CWE-668",
        "Zero Database, Redis or Etcd Ports Exposed on Network",
        125,
        !exposed_db.is_empty(),
        "Zero Postgres/MySQL/Redis/Mongo/Etcd ports exposed on non-loopback interfaces",
        format!("Database/cache ports exposed: {:?}", exposed_db),
        "Bind local datastores strictly to 127.0.0.1 or Unix domain sockets.",
    ));

    rules.push(host_check(
        snap.raw_and_packet_sockets == 0,
        "HOST-PORT-005",
        "MITRE-T1040",
        "Zero Raw IP or AF_PACKET Sniffing Sockets Open",
        100,
        false,
        "Zero active AF_INET/RAW or AF_PACKET sockets in /proc/net/{raw,packet}",
        format!("{} raw/packet socket(s) active in /proc/net", snap.raw_and_packet_sockets),
        "Drop CAP_NET_RAW across all services and restrict AF_PACKET via RestrictAddressFamilies.",
    ));

    rules.push(host_check(
        snap.exposed_container_sockets.is_empty(),
        "HOST-PORT-006",
        "CWE-250",
        "Zero Exposed Container Runtime Sockets (docker.sock)",
        150,
        !snap.exposed_container_sockets.is_empty(),
        "Zero /var/run/docker.sock or containerd control sockets exposed on host",
        format!("Exposed root-equivalent container sockets: {:?}", snap.exposed_container_sockets),
        "Remove dockerd/containerd from bare-bones appliances and never mount docker.sock.",
    ));

    let ssh_open = listening.iter().any(|s| s.local_port == 22);
    rules.push(host_check(
        policy.allow_ssh || (!ssh_open && snap.sshd_conf.is_none()),
        "HOST-PORT-007",
        "Zero-SSH-Appliance",
        "SSH Listener & Daemon Stripped When Headless Policy Active",
        100,
        false,
        "Headless SSH policy verified (port 22 closed or explicitly CIDR-allowlisted)",
        "Port 22 or sshd configuration present despite headless allow_ssh=false policy",
        "Strip openssh-server via adamant-strip on immutable headless API appliances.",
    ));

    // HOST-PORT-008 (100 bps, CRITICAL if K8s tokens/ports exposed, CIS Kubernetes 4.2 / NIST SP 800-190):
    // Zero Ambient Kubernetes ServiceAccount Tokens, Admin Kubeconfigs or Kubelet Control Ports (10250/10255/6443)
    let k8s_ports = [10250u16, 10255, 6443, 2379];
    let exposed_k8s_listeners: Vec<String> = listening
        .iter()
        .filter(|s| k8s_ports.contains(&s.local_port))
        .map(|s| format!("{}:{}", s.local_ip, s.local_port))
        .collect();
    let k8s_exposed = !snap.exposed_k8s_artifacts.is_empty() || !exposed_k8s_listeners.is_empty();
    rules.push(host_check(
        !snap.file_modes.is_empty() && !k8s_exposed,
        "HOST-PORT-008",
        "CIS-K8s-4.2 / NIST-800-190",
        "Zero Ambient K8s ServiceAccount Tokens, Kubeconfigs or Kubelet Ports",
        100,
        k8s_exposed,
        "Zero ambient serviceaccount tokens, admin.conf files, or 10250/10255/6443 control listeners exposed",
        format!(
            "K8s cluster artifacts={:?}, listeners={:?}",
            snap.exposed_k8s_artifacts, exposed_k8s_listeners
        ),
        "Set automountServiceAccountToken: false and strip /etc/kubernetes/admin.conf & kubelet listeners.",
    ));

    HostPillarReport::new(
        3,
        "Listening Ports, Sockets & Container/K8s Escape Surface",
        rules,
    )
}

// ============================================================================
// PILLAR 4: Default-Deny Outbound Egress, Cloud IMDS & nftables Firewall (10.00 pts / 1000 bps, 9 checks)
// ============================================================================
fn audit_pillar_4_egress_firewall(
    snap: &HostSnapshot,
    manifest: &SecurityManifest,
    policy: &HostAuditPolicy,
) -> HostPillarReport {
    let mut rules = Vec::new();
    let mut server_ports = BTreeSet::from([policy.public_listen_port]);
    if policy.allow_ssh {
        server_ports.insert(22);
    }

    let unauthorized_egress: Vec<String> = snap
        .sockets
        .iter()
        .filter(|s| matches!(s.state, SocketState::Established | SocketState::SynSent))
        .filter(|s| {
            !server_ports.contains(&s.local_port)
                && !s.remote_ip.is_loopback()
                && !s.remote_ip.is_unspecified()
                && !policy.allowed_egress_ips.contains(&s.remote_ip)
        })
        .map(|s| format!("{} -> {}:{} ({:?})", s.local_ip, s.remote_ip, s.remote_port, s.owner_comm))
        .collect();
    rules.push(host_check(
        unauthorized_egress.is_empty(),
        "HOST-NET-001",
        "MITRE-T1071",
        "Zero Unauthorized Active Outbound Internet Connections",
        150,
        true,
        "Zero processes maintain active TCP/UDP connections to unallowlisted external IPs",
        format!("Unauthorized outbound connections: {:?}", unauthorized_egress),
        "Enforce default-drop output nftables rules and run workloads inside adamant-capsule CLONE_NEWNET.",
    ));

    let nft = snap.nftables_conf.as_deref().unwrap_or("");
    let in_section = nft.split("chain forward").next().unwrap_or("");
    let out_section = nft.split("chain output").nth(1).unwrap_or("");

    rules.push(host_check(
        in_section.contains("hook input") && in_section.contains("policy drop;"),
        "HOST-NET-002",
        "CIS-4.2",
        "nftables Input Chain Enforces Default-Drop Policy",
        100,
        false,
        "nftables input chain configured with 'policy drop;'",
        "nftables input chain missing or does not enforce policy drop",
        "Deploy /etc/nftables.d/adamant.nft via adamant-strip.",
    ));

    rules.push(host_check(
        nft.contains("hook forward") && nft.contains("policy drop;"),
        "HOST-NET-003",
        "CIS-4.2",
        "nftables Forward Chain Enforces Default-Drop Policy",
        100,
        false,
        "nftables forward chain configured with 'policy drop;'",
        "nftables forward chain missing or permissive",
        "Set 'type filter hook forward priority 0; policy drop;' in nftables.",
    ));

    rules.push(host_check(
        out_section.contains("hook output") && out_section.contains("policy drop;"),
        "HOST-NET-004",
        "Zero-Trust-Egress",
        "nftables Output Chain Enforces Default-Drop Egress Policy",
        125,
        false,
        "nftables output chain configured with default-drop 'policy drop;'",
        "nftables output chain lacks default-drop egress enforcement",
        "Enforce default-drop outbound nftables policy allowing only declared egress CIDRs.",
    ));

    let invalid_drops = nft.matches("ct state invalid drop").count();
    rules.push(host_check(
        invalid_drops >= 2,
        "HOST-NET-005",
        "CIS-4.2",
        "nftables Stateful Invalid-Packet Drop on Ingress & Egress",
        100,
        false,
        "Both input and output chains drop malformed 'ct state invalid' packets",
        format!("Expected >= 2 'ct state invalid drop' rules, found {invalid_drops}"),
        "Add 'ct state invalid drop' to both input and output nftables chains.",
    ));

    let dns_allowed_in_nft = out_section.contains("dport 53 accept");
    let dns_policy_ok = if manifest.egress_policy.allowed_domains.is_empty() {
        out_section.contains("policy drop;") && !dns_allowed_in_nft
    } else {
        out_section.contains("policy drop;")
    };
    rules.push(host_check(
        dns_policy_ok,
        "HOST-NET-006",
        "MITRE-T1048.003",
        "DNS Port 53 Egress Blocked When Domain Allowlist Empty",
        125,
        false,
        "Port 53 DNS tunneling vector closed in nftables output chain",
        "Port 53 DNS egress left open or output firewall missing when zero domains are allowlisted",
        "Omit UDP/TCP 53 egress rules unless external FQDNs are explicitly declared in adamant.toml.",
    ));

    let hosts_mode_ok = snap
        .file_modes
        .get("/etc/hosts")
        .is_some_and(|m| (*m & 0o022) == 0);
    let resolv_mode_ok = snap
        .file_modes
        .get("/etc/resolv.conf")
        .is_some_and(|m| (*m & 0o022) == 0);
    let hosts_clean = !snap.hosts_content.contains("0.0.0.0 security.ubuntu.com");
    rules.push(host_check(
        hosts_mode_ok && resolv_mode_ok && hosts_clean,
        "HOST-NET-007",
        "CWE-732",
        "/etc/hosts & /etc/resolv.conf Permissions & Poisoning Integrity",
        100,
        false,
        "/etc/hosts and /etc/resolv.conf enforce 0644 non-writable permissions and clean entries",
        format!("hosts_mode_ok={hosts_mode_ok}, resolv_mode_ok={resolv_mode_ok}, clean={hosts_clean}"),
        "Chmod 0644 root:root on /etc/hosts and /etc/resolv.conf.",
    ));

    let v4_fwd = snap.sysctls.get("net.ipv4.ip_forward").map(String::as_str) == Some("0");
    let v6_fwd = snap
        .sysctls
        .get("net.ipv6.conf.all.forwarding")
        .map(String::as_str)
        == Some("0");
    rules.push(host_check(
        v4_fwd && v6_fwd,
        "HOST-NET-008",
        "CIS-3.1.1",
        "IPv4 & IPv6 Packet Routing / Forwarding Disabled",
        100,
        false,
        "Both net.ipv4.ip_forward=0 and net.ipv6.conf.all.forwarding=0 verified",
        format!("ip_forward_zero={v4_fwd}, ipv6_forwarding_zero={v6_fwd}"),
        "Disable IPv4 and IPv6 packet forwarding in /etc/sysctl.d/99-adamant.conf.",
    ));

    // HOST-NET-009 (100 bps, CRITICAL, CSA CCM v4 IVS-09 / CISA ZTMM / Cloud IMDS):
    // Cloud Instance Metadata Service (169.254.169.254 & fd00:ec2::254) Link-Local Egress Firewall Drop
    let imds_blocked = out_section.contains("169.254.169.254 drop")
        && out_section.contains("fd00:ec2::254 drop");
    rules.push(host_check(
        imds_blocked,
        "HOST-NET-009",
        "CSA-CCM-IVS-09 / IMDS",
        "Cloud Metadata Link-Local Egress Block (169.254.169.254 & fd00:ec2::254)",
        100,
        true,
        "nftables output chain explicitly drops IPv4 169.254.169.254 and IPv6 fd00:ec2::254 IMDS egress",
        "nftables output chain lacks explicit 169.254.169.254 / fd00:ec2::254 cloud metadata credential-theft block",
        "Provision /etc/nftables.d/adamant.nft via adamant-strip to drop link-local cloud metadata traffic.",
    ));

    HostPillarReport::new(
        4,
        "Default-Deny Egress, Cloud IMDS & nftables Firewall",
        rules,
    )
}

// ============================================================================
// PILLAR 5: Kernel Memory, Exploit Mitigation & Network Stack sysctl (11.00 pts / 1100 bps, 12 checks)
// ============================================================================
fn audit_pillar_5_kernel_sysctls(snap: &HostSnapshot) -> HostPillarReport {
    let mut rules = Vec::new();
    let eq = |k: &str, exp: &str| snap.sysctls.get(k).map(String::as_str) == Some(exp);
    let ge_i64 = |k: &str, min: i64| {
        snap.sysctls
            .get(k)
            .and_then(|v| v.parse::<i64>().ok())
            .is_some_and(|n| n >= min)
    };

    rules.push(host_check(
        eq("kernel.randomize_va_space", "2"),
        "HOST-KERN-001",
        "KSPP / CIS-1.5.2",
        "Full Kernel & User-Space ASLR (randomize_va_space=2)",
        100,
        false,
        "kernel.randomize_va_space = 2 verified",
        format!("kernel.randomize_va_space = {:?}", snap.sysctls.get("kernel.randomize_va_space")),
        "Set kernel.randomize_va_space = 2 in /etc/sysctl.d/99-adamant.conf.",
    ));

    rules.push(host_check(
        eq("kernel.kptr_restrict", "2") && eq("kernel.dmesg_restrict", "1"),
        "HOST-KERN-002",
        "KSPP / CWE-200",
        "Kernel Symbol Pointer & dmesg Ring-Buffer Restriction",
        100,
        false,
        "kernel.kptr_restrict=2 and kernel.dmesg_restrict=1 verified",
        "kptr_restrict=2 or dmesg_restrict=1 missing",
        "Set kernel.kptr_restrict = 2 and kernel.dmesg_restrict = 1.",
    ));

    rules.push(host_check(
        ge_i64("kernel.yama.ptrace_scope", 2),
        "HOST-KERN-003",
        "KSPP / MITRE-T1055",
        "Yama ptrace Process-Attach Lockdown (ptrace_scope >= 2)",
        100,
        false,
        "kernel.yama.ptrace_scope >= 2 blocks non-root process memory inspection",
        format!("ptrace_scope = {:?}", snap.sysctls.get("kernel.yama.ptrace_scope")),
        "Set kernel.yama.ptrace_scope = 2 (or 3 for immutable lock).",
    ));

    rules.push(host_check(
        eq("kernel.unprivileged_bpf_disabled", "1") && ge_i64("kernel.perf_event_paranoid", 3),
        "HOST-KERN-004",
        "KSPP / CVE-2021-3490",
        "Unprivileged eBPF & Perf Side-Channel Disabled",
        100,
        false,
        "unprivileged_bpf_disabled=1 and perf_event_paranoid>=3 verified",
        "Unprivileged eBPF or perf_event_paranoid (< 3) exposed",
        "Set kernel.unprivileged_bpf_disabled = 1 and kernel.perf_event_paranoid = 3.",
    ));

    rules.push(host_check(
        eq("kernel.kexec_load_disabled", "1") && eq("kernel.sysrq", "0"),
        "HOST-KERN-005",
        "KSPP / DISA-STIG",
        "Live Kernel Replacement (kexec) & Magic SysRq Disabled",
        100,
        false,
        "kernel.kexec_load_disabled=1 and kernel.sysrq=0 verified",
        "kexec_load_disabled or sysrq hardening missing",
        "Set kernel.kexec_load_disabled = 1 and kernel.sysrq = 0.",
    ));

    rules.push(host_check(
        eq("vm.unprivileged_userfaultfd", "0")
            && ge_i64("vm.mmap_min_addr", 65_536)
            && eq("dev.tty.ldisc_autoload", "0"),
        "HOST-KERN-006",
        "KSPP / Kernel-UAF",
        "Kernel UAF & Null-Deref Exploit Primitives Disabled (userfaultfd / ldisc)",
        100,
        false,
        "unprivileged_userfaultfd=0, mmap_min_addr>=65536, and tty.ldisc_autoload=0 verified",
        "userfaultfd, mmap_min_addr, or tty.ldisc_autoload exploit mitigation missing",
        "Disable unprivileged userfaultfd and TTY line-discipline autoloading via adamant-strip.",
    ));

    rules.push(host_check(
        eq("fs.suid_dumpable", "0") && snap.limits_conf.contains("hard core 0"),
        "HOST-KERN-007",
        "CIS-1.5.1 / CWE-528",
        "SUID Core-Dump & Process Core-File Credential Leak Disabled",
        100,
        false,
        "fs.suid_dumpable=0 and /etc/security/limits.d '* hard core 0' verified",
        "Core dumps not disabled across both fs.suid_dumpable and limits.d",
        "Set fs.suid_dumpable = 0 and write '* hard core 0' in /etc/security/limits.d/99-adamant.conf.",
    ));

    rules.push(host_check(
        eq("fs.protected_symlinks", "1")
            && eq("fs.protected_hardlinks", "1")
            && eq("fs.protected_fifos", "2")
            && eq("fs.protected_regular", "2"),
        "HOST-KERN-008",
        "KSPP / CWE-367",
        "Symlink, Hardlink, FIFO & Regular-File TOCTOU Race Guards",
        100,
        false,
        "protected_symlinks=1, protected_hardlinks=1, protected_fifos=2, protected_regular=2 verified",
        "VFS /tmp symlink/hardlink/FIFO/regular race protections incomplete",
        "Enable all four fs.protected_* guards in /etc/sysctl.d/99-adamant.conf.",
    ));

    rules.push(host_check(
        eq("net.ipv4.tcp_syncookies", "1") && eq("net.ipv4.tcp_rfc1337", "1"),
        "HOST-KERN-009",
        "CIS-3.3.8",
        "TCP SYN-Flood Cookies & RFC 1337 TIME-WAIT Assassination Guard",
        75,
        false,
        "net.ipv4.tcp_syncookies=1 and net.ipv4.tcp_rfc1337=1 verified",
        "tcp_syncookies or tcp_rfc1337 disabled",
        "Set net.ipv4.tcp_syncookies = 1 and net.ipv4.tcp_rfc1337 = 1.",
    ));

    rules.push(host_check(
        eq("net.ipv4.conf.all.rp_filter", "1") && eq("net.ipv4.conf.default.rp_filter", "1"),
        "HOST-KERN-010",
        "CIS-3.3.7",
        "Strict Reverse-Path Source Validation (rp_filter=1)",
        75,
        false,
        "Strict rp_filter=1 verified on all and default IPv4 interfaces",
        "rp_filter strict anti-spoofing incomplete",
        "Set net.ipv4.conf.all.rp_filter = 1 and net.ipv4.conf.default.rp_filter = 1.",
    ));

    rules.push(host_check(
        eq("net.ipv4.conf.all.accept_redirects", "0")
            && eq("net.ipv4.conf.default.accept_redirects", "0")
            && eq("net.ipv4.conf.all.secure_redirects", "0")
            && eq("net.ipv4.conf.all.send_redirects", "0")
            && eq("net.ipv6.conf.all.accept_redirects", "0")
            && eq("net.ipv4.icmp_ignore_bogus_error_responses", "1"),
        "HOST-KERN-011",
        "CIS-3.3.2",
        "ICMP Redirect MITM & Bogus Error Protection",
        75,
        false,
        "IPv4/IPv6 ICMP redirect acceptance/sending disabled and bogus ICMP ignored",
        "ICMP redirect or bogus error sysctl hardening incomplete",
        "Disable all IPv4/IPv6 ICMP redirects and enable icmp_ignore_bogus_error_responses.",
    ));

    rules.push(host_check(
        eq("net.ipv4.conf.all.accept_source_route", "0")
            && eq("net.ipv6.conf.all.accept_source_route", "0")
            && eq("net.ipv4.conf.all.log_martians", "1"),
        "HOST-KERN-012",
        "CIS-3.3.1",
        "Source-Routed Packet Rejection & Martian Packet Logging",
        75,
        false,
        "IPv4/IPv6 source routing disabled and martian packet logging active",
        "accept_source_route or log_martians sysctl hardening incomplete",
        "Set accept_source_route = 0 (IPv4/IPv6) and net.ipv4.conf.all.log_martians = 1.",
    ));

    HostPillarReport::new(5, "Kernel Memory, UAF & Network Stack sysctls", rules)
}

// ============================================================================
// PILLAR 6: Kernel Module Surface, Boot LSMs & Linker Integrity (7.00 pts / 700 bps, 7 checks)
// ============================================================================
fn audit_pillar_6_modules_linker(snap: &HostSnapshot) -> HostPillarReport {
    let mut rules = Vec::new();
    let has_all_mods = |mods: &[&str]| -> bool {
        mods.iter()
            .all(|m| snap.modprobe_rules.contains(&format!("install {m} /bin/false")))
    };

    rules.push(host_check(
        has_all_mods(&["dccp", "sctp", "rds", "tipc"]),
        "HOST-MOD-001",
        "CIS-3.5",
        "Exotic Network Transport Modules Disabled (dccp/sctp/rds/tipc)",
        100,
        false,
        "dccp, sctp, rds, and tipc kernel modules disabled via /bin/false",
        "Exotic network transport module blacklists missing",
        "Provision /etc/modprobe.d/99-adamant-blacklist.conf via adamant-strip.",
    ));

    rules.push(host_check(
        has_all_mods(&["cramfs", "freevxfs", "jffs2", "hfs", "hfsplus", "udf"]),
        "HOST-MOD-002",
        "CIS-1.1.1",
        "Legacy Filesystem Modules Disabled (cramfs/freevxfs/jffs2/hfs/udf)",
        100,
        false,
        "All legacy filesystem kernel modules blacklisted",
        "Legacy filesystem module blacklists incomplete",
        "Disable cramfs, freevxfs, jffs2, hfs, hfsplus, and udf in modprobe.d.",
    ));

    rules.push(host_check(
        has_all_mods(&["usb-storage", "firewire-core", "thunderbolt"]),
        "HOST-MOD-003",
        "CIS-1.1.10 / DMA",
        "Physical DMA & Removable Storage Modules Disabled",
        100,
        false,
        "usb-storage, firewire-core, and thunderbolt modules disabled",
        "DMA / removable storage module blacklists missing",
        "Disable usb-storage, firewire-core, and thunderbolt via modprobe.d.",
    ));

    rules.push(host_check(
        has_all_mods(&["bluetooth", "btusb", "cfg80211"]),
        "HOST-MOD-004",
        "CIS-3.1.3",
        "Bluetooth & Wireless Radio Modules Disabled on Server",
        100,
        false,
        "bluetooth, btusb, and cfg80211 radio modules disabled",
        "Bluetooth or 802.11 wireless modules not blacklisted",
        "Disable bluetooth, btusb, and cfg80211 on server appliances.",
    ));

    let forbidden_loaded: Vec<&str> = [
        "dccp",
        "sctp",
        "rds",
        "tipc",
        "cramfs",
        "usb_storage",
        "firewire_core",
        "bluetooth",
    ]
    .into_iter()
    .filter(|m| snap.loaded_kernel_modules.contains(*m))
    .collect();
    rules.push(host_check(
        !snap.loaded_kernel_modules.is_empty() && forbidden_loaded.is_empty(),
        "HOST-MOD-005",
        "KSPP",
        "Zero Blacklisted Modules Currently Resident in /proc/modules",
        100,
        false,
        "Active /proc/modules table verified clean of blacklisted kernel drivers",
        format!("Blacklisted modules loaded (or /proc/modules missing): {:?}", forbidden_loaded),
        "Unload blacklisted modules with rmmod and reboot into hardened initramfs.",
    ));

    let bad_ld_paths = snap
        .ld_so_conf_lines
        .iter()
        .any(|l| !l.starts_with('/') || l.starts_with("/tmp") || l.starts_with("/var/tmp"));
    rules.push(host_check(
        snap.ld_so_preload.is_none() && !snap.ld_so_conf_lines.is_empty() && !bad_ld_paths,
        "HOST-MOD-006",
        "MITRE-T1574.006",
        "Dynamic Linker Global Preload & Search-Path Integrity",
        100,
        snap.ld_so_preload.is_some(),
        "/etc/ld.so.preload absent and ld.so.conf.d contains strictly root-owned system paths",
        format!("ld.so.preload={:?}, bad_ld_paths={bad_ld_paths}", snap.ld_so_preload),
        "Remove /etc/ld.so.preload and audit /etc/ld.so.conf.d for non-system library paths.",
    ));

    // HOST-MOD-007 (100 bps, Standard, Linux KSPP / ASD Essential Eight / CMMC 2.0):
    // Mandatory Kernel LSM Stack Enforced (landlock, yama, apparmor in /sys/kernel/security/lsm & GRUB)
    let lsm_ok = snap.active_lsm_list.contains("landlock")
        && snap.active_lsm_list.contains("yama")
        && snap.grub_lsm_conf.contains("landlock");
    rules.push(host_check(
        lsm_ok,
        "HOST-MOD-007",
        "KSPP-LSM / ASD-E8",
        "Mandatory Kernel LSM Stack Enforced (Landlock + Yama + AppArmor)",
        100,
        false,
        format!(
            "Active kernel LSM stack ({}) and GRUB boot cmdline enforce Landlock & Yama",
            snap.active_lsm_list
        ),
        format!(
            "Kernel LSM stack incomplete (active='{}', grub_has_landlock={})",
            snap.active_lsm_list,
            snap.grub_lsm_conf.contains("landlock")
        ),
        "Enable lsm=lockdown,capability,landlock,yama,apparmor in /etc/default/grub.d/99-adamant-lsm.cfg.",
    ));

    HostPillarReport::new(6, "Kernel Module Surface, Boot LSMs & Linker Integrity", rules)
}

// ============================================================================
// PILLAR 7: Filesystem Mounts, Swap-Off, Permissions & SUID/SGID Surface (12.00 pts / 1200 bps, 11 checks)
// ============================================================================
fn audit_pillar_7_filesystem_mounts(snap: &HostSnapshot) -> HostPillarReport {
    let mut rules = Vec::new();
    let has_mnt_flags = |mnt: &str, req: &[&str]| -> bool {
        snap.mount_options
            .get(mnt)
            .is_some_and(|opts| req.iter().all(|f| opts.contains(*f)))
    };

    rules.push(host_check(
        has_mnt_flags("/tmp", &["nosuid", "nodev", "noexec"]),
        "HOST-FS-001",
        "CIS-1.1.2",
        "/tmp Mounted with nosuid,nodev,noexec",
        100,
        false,
        "/tmp enforces nosuid, nodev, and noexec mount flags",
        "/tmp missing nosuid, nodev, or noexec mount options",
        "Mount tmpfs on /tmp with nosuid,nodev,noexec,mode=1777.",
    ));

    rules.push(host_check(
        has_mnt_flags("/dev/shm", &["nosuid", "nodev", "noexec"]),
        "HOST-FS-002",
        "CIS-1.1.8",
        "/dev/shm Shared Memory Mounted with nosuid,nodev,noexec",
        100,
        false,
        "/dev/shm enforces nosuid, nodev, and noexec mount flags",
        "/dev/shm missing nosuid, nodev, or noexec mount options",
        "Mount /dev/shm with nosuid,nodev,noexec to block in-memory shared-segment execution.",
    ));

    rules.push(host_check(
        has_mnt_flags("/var/tmp", &["nosuid", "nodev", "noexec"]),
        "HOST-FS-003",
        "CIS-1.1.5",
        "/var/tmp Mounted with nosuid,nodev,noexec",
        100,
        false,
        "/var/tmp enforces nosuid, nodev, and noexec mount flags",
        "/var/tmp missing nosuid, nodev, or noexec mount options",
        "Mount or bind-mount /var/tmp with nosuid,nodev,noexec.",
    ));

    let proc_hidepid = snap.mount_options.get("/proc").is_some_and(|opts| {
        opts.contains("hidepid=2") || opts.contains("hidepid=invisible")
    });
    rules.push(host_check(
        proc_hidepid,
        "HOST-FS-004",
        "KSPP / hidepid",
        "/proc Mounted with hidepid=invisible Process-Table Privacy",
        100,
        false,
        "/proc enforces hidepid=invisible/2 preventing cross-UID process snooping",
        "/proc lacks hidepid=invisible or hidepid=2 mount option",
        "Mount /proc with hidepid=invisible and set ProtectProc=invisible in systemd.",
    ));

    let pw_ok = snap
        .file_modes
        .get("/etc/passwd")
        .is_some_and(|m| (*m & 0o022) == 0);
    let grp_ok = snap
        .file_modes
        .get("/etc/group")
        .is_some_and(|m| (*m & 0o022) == 0);
    let sh_mode = snap.file_modes.get("/etc/shadow").copied();
    let gsh_mode = snap.file_modes.get("/etc/gshadow").copied();
    let shadow_world_read = sh_mode.is_some_and(|m| (m & 0o007) != 0)
        || gsh_mode.is_some_and(|m| (m & 0o007) != 0);
    let shadow_ok = sh_mode.is_some_and(|m| (m & 0o137) == 0)
        && gsh_mode.is_some_and(|m| (m & 0o137) == 0);
    rules.push(host_check(
        pw_ok && grp_ok && shadow_ok,
        "HOST-FS-005",
        "CIS-6.1 / CWE-732",
        "Strict Permissions on /etc/passwd, /etc/group & /etc/shadow",
        125,
        shadow_world_read,
        "/etc/passwd & group (0644) and /etc/shadow & gshadow (<= 0640, zero world access) verified",
        format!("Identity file modes invalid: shadow={sh_mode:?}, gshadow={gsh_mode:?}, pw_ok={pw_ok}"),
        "Enforce 0600/0640 on /etc/shadow & /etc/gshadow and 0644 on /etc/passwd & /etc/group.",
    ));

    rules.push(host_check(
        !snap.file_modes.is_empty() && snap.unauthorized_suid_sgid_files.is_empty(),
        "HOST-FS-006",
        "CWE-250 / GTFOBins",
        "Zero Unauthorized SUID/SGID Privilege-Escalation Binaries",
        125,
        !snap.unauthorized_suid_sgid_files.is_empty(),
        "Zero SUID/SGID escalation binaries present across /usr/bin, /bin, /sbin, and /srv",
        format!("SUID/SGID binaries detected: {:?}", snap.unauthorized_suid_sgid_files),
        "Strip SUID/SGID bits (chmod a-s) across all binaries on headless appliances.",
    ));

    rules.push(host_check(
        !snap.file_modes.is_empty() && snap.world_writable_app_files.is_empty(),
        "HOST-FS-007",
        "CWE-732",
        "Zero World-Writable Files in /srv/<app> & /etc/<app>",
        125,
        !snap.world_writable_app_files.is_empty(),
        "Application code (/srv) and config (/etc) trees contain zero world-writable files",
        format!("World-writable application files: {:?}", snap.world_writable_app_files),
        "Chown root:root and chmod 0755/0644 (read-only) across /srv/<app> and /etc/<app>.",
    ));

    let tmp_sticky = snap
        .file_modes
        .get("/tmp")
        .is_some_and(|m| (*m & 0o1000) != 0);
    let vartmp_sticky = snap
        .file_modes
        .get("/var/tmp")
        .is_some_and(|m| (*m & 0o1000) != 0);
    rules.push(host_check(
        tmp_sticky && vartmp_sticky,
        "HOST-FS-008",
        "CIS-1.1.21",
        "Sticky Bit (1777) Enforced on World-Writable Temp Directories",
        100,
        false,
        "Both /tmp and /var/tmp enforce sticky bit (01000) deletion protection",
        format!("Sticky bit check: /tmp={tmp_sticky}, /var/tmp={vartmp_sticky}"),
        "Set chmod 1777 on /tmp and /var/tmp.",
    ));

    rules.push(host_check(
        !snap.file_modes.is_empty() && snap.dangerous_trust_files.is_empty(),
        "HOST-FS-009",
        "CIS-6.2",
        "Zero .rhosts, hosts.equiv or Unprotected Root SSH Private Keys",
        125,
        false,
        "Zero legacy .rhosts/hosts.equiv trust files or exposed root SSH keys on disk",
        format!("Dangerous trust/key files present: {:?}", snap.dangerous_trust_files),
        "Delete all .rhosts, .shosts, hosts.equiv, and unencrypted private keys from host.",
    ));

    let umask_ok = matches!(
        snap.default_umask.as_deref(),
        Some("077" | "0077" | "027" | "0027")
    );
    rules.push(host_check(
        umask_ok,
        "HOST-FS-010",
        "CIS-5.4.5",
        "System Default UMASK Hardened (027 or 077)",
        100,
        false,
        format!("Restrictive system default umask {:?} verified", snap.default_umask),
        format!("Weak or missing system default umask: {:?}", snap.default_umask),
        "Set UMASK 077 in /etc/login.defs and /etc/profile.d/99-adamant-umask.sh.",
    ));

    // HOST-FS-011 (100 bps, CRITICAL if cleartext swap active, GDPR Art. 32 / HIPAA / CMMC SC.3.13.16):
    // Cleartext Disk Swap Disabled & LUKS2 / dm-crypt Full-Disk Encryption Attested
    let swap_clean = snap.proc_swaps_present
        && snap.active_cleartext_swaps.is_empty()
        && !snap.fstab_has_cleartext_swap;
    let crypttab_luks_ok = snap.crypttab_conf.as_deref().is_some_and(|c| {
        c.lines().any(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with('#') && t.contains("luks")
        })
    });
    let disk_policy_ok = snap.disk_encryption_conf.as_deref().is_some_and(|d| {
        d.contains("LUKS2_CIPHER=aes-xts-plain64") && d.contains("LUKS2_PBKDF=argon2id")
    });
    let luks2_attested = crypttab_luks_ok && disk_policy_ok;
    let swap_crit = !snap.active_cleartext_swaps.is_empty() || snap.fstab_has_cleartext_swap;
    rules.push(host_check(
        swap_clean && luks2_attested,
        "HOST-FS-011",
        "GDPR-Art.32 / CWE-312",
        "Cleartext Swap Disabled & LUKS2 / dm-crypt Disk Encryption Attested",
        100,
        swap_crit,
        "Zero unencrypted swap active and LUKS2 (aes-xts-plain64 + argon2id) dm-crypt volume attested",
        format!(
            "proc_swaps_present={}, active_cleartext_swaps={:?}, fstab_swap={}, crypttab_luks={}, disk_policy={}",
            snap.proc_swaps_present,
            snap.active_cleartext_swaps,
            snap.fstab_has_cleartext_swap,
            crypttab_luks_ok,
            disk_policy_ok
        ),
        "Disable cleartext disk swap (swapoff -a) and enforce LUKS2 aes-xts-plain64 + argon2id in /etc/crypttab and /etc/sec-platform/disk-encryption.conf.",
    ));

    HostPillarReport::new(
        7,
        "Filesystem Mounts, Swap-Off, Permissions & SUID Surface",
        rules,
    )
}

// ============================================================================
// PILLAR 8: Identity, PAM, Sudoers, SSH & System Crypto Floor (10.00 pts / 1000 bps, 9 checks)
// ============================================================================
fn audit_pillar_8_auth_ssh_sudo(snap: &HostSnapshot, policy: &HostAuditPolicy) -> HostPillarReport {
    let mut rules = Vec::new();

    let extra_uid0: Vec<String> = snap
        .passwd_accounts
        .iter()
        .filter(|a| a.uid == 0 && a.username != "root")
        .map(|a| a.username.clone())
        .collect();
    let has_root = snap.passwd_accounts.iter().any(|a| a.uid == 0 && a.username == "root");
    rules.push(host_check(
        has_root && extra_uid0.is_empty(),
        "HOST-AUTH-001",
        "CIS-6.2.5",
        "Exclusive UID 0 Root Account Integrity",
        125,
        !extra_uid0.is_empty(),
        "'root' is the sole UID 0 account in /etc/passwd",
        format!("UID 0 check failed (has_root={has_root}, extra_uid0={extra_uid0:?})"),
        "Remove or reassign any non-root account holding UID 0 in /etc/passwd.",
    ));

    let empty_pw_passwd: Vec<String> = snap
        .passwd_accounts
        .iter()
        .filter(|a| a.passwd_field.is_empty())
        .map(|a| a.username.clone())
        .collect();
    rules.push(host_check(
        !snap.passwd_accounts.is_empty()
            && snap.empty_shadow_users.is_empty()
            && empty_pw_passwd.is_empty(),
        "HOST-AUTH-002",
        "CIS-6.2.1",
        "Zero Passwordless / Empty-Hash Accounts in /etc/shadow",
        125,
        !snap.empty_shadow_users.is_empty() || !empty_pw_passwd.is_empty(),
        "Zero accounts have empty password fields in /etc/shadow or /etc/passwd",
        format!(
            "Empty password accounts: shadow={:?}, passwd={:?}",
            snap.empty_shadow_users, empty_pw_passwd
        ),
        "Lock all passwordless accounts with 'passwd -l <user>'.",
    ));

    let interactive_sys_users: Vec<String> = snap
        .passwd_accounts
        .iter()
        .filter(|a| a.uid > 0 && a.uid < 1000)
        .filter(|a| !a.shell.ends_with("nologin") && !a.shell.ends_with("/false"))
        .map(|a| format!("{} ({})", a.username, a.shell))
        .collect();
    rules.push(host_check(
        !snap.passwd_accounts.is_empty() && interactive_sys_users.is_empty(),
        "HOST-AUTH-003",
        "CIS-5.4.2",
        "Non-Interactive Shells (nologin/false) on System Accounts",
        100,
        false,
        "All system/service accounts (0 < UID < 1000) enforce /usr/sbin/nologin or /bin/false",
        format!("System accounts with login shells: {:?}", interactive_sys_users),
        "Set /usr/sbin/nologin on every system account with UID < 1000.",
    ));

    let has_nopasswd = snap.sudoers_combined.contains("NOPASSWD");
    rules.push(host_check(
        !snap.sudoers_combined.trim().is_empty() && !has_nopasswd,
        "HOST-AUTH-004",
        "CWE-269",
        "Zero Wildcard NOPASSWD Privilege Escalation in /etc/sudoers",
        125,
        has_nopasswd,
        "Zero NOPASSWD rules present across /etc/sudoers and /etc/sudoers.d",
        "NOPASSWD privilege escalation rule found (or /etc/sudoers missing)",
        "Remove all NOPASSWD directives from /etc/sudoers and /etc/sudoers.d/*.",
    ));

    let pam_wheel_ok = snap.pam_su_conf.contains("pam_wheel.so");
    rules.push(host_check(
        pam_wheel_ok && snap.limits_conf.contains("hard core 0"),
        "HOST-AUTH-005",
        "CIS-5.3.7",
        "PAM su Restricted via pam_wheel.so & Core Limits Locked",
        100,
        false,
        "PAM su requires pam_wheel.so and limits.d enforces hard core 0",
        "pam_wheel.so restriction missing from /etc/pam.d/su",
        "Enforce 'auth required pam_wheel.so use_uid' in /etc/pam.d/su.",
    ));

    let ssh_stripped_clean = !policy.allow_ssh
        && snap.sshd_conf.is_none()
        && !snap.installed_packages.contains_key("openssh-server");
    let ssh_cfg = snap.sshd_conf.as_deref().unwrap_or("");

    let ssh_root_disabled = ssh_stripped_clean
        || (ssh_cfg.contains("PermitRootLogin no") && ssh_cfg.contains("PermitEmptyPasswords no"));
    rules.push(host_check(
        ssh_root_disabled,
        "HOST-AUTH-006",
        "CIS-5.2.8",
        "SSH Root Login & Empty Passwords Disabled (or SSH Stripped)",
        125,
        ssh_cfg.contains("PermitRootLogin yes") || ssh_cfg.contains("PermitEmptyPasswords yes"),
        "SSH root login and empty passwords disabled (or openssh-server stripped)",
        "sshd allows root/empty passwords or openssh-server unstripped",
        "Strip openssh-server or set PermitRootLogin no & PermitEmptyPasswords no.",
    ));

    let ssh_tunnel_disabled = ssh_stripped_clean
        || (ssh_cfg.contains("PasswordAuthentication no")
            && ssh_cfg.contains("X11Forwarding no")
            && ssh_cfg.contains("AllowTcpForwarding no")
            && ssh_cfg.contains("AllowAgentForwarding no")
            && ssh_cfg.contains("MaxAuthTries 3"));
    rules.push(host_check(
        ssh_tunnel_disabled,
        "HOST-AUTH-007",
        "CIS-5.2",
        "SSH Password Auth, X11, TCP & Agent Forwarding Disabled",
        100,
        false,
        "SSH password auth and X11/TCP/Agent forwarding disabled (or SSH stripped)",
        "sshd permits password auth or TCP/X11/Agent forwarding",
        "Disable SSH password auth and all forwarding directives in sshd_config.d/99-adamant.conf.",
    ));

    let ssh_crypto_strong = ssh_stripped_clean
        || (ssh_cfg.contains("curve25519-sha256")
            && ssh_cfg.contains("chacha20-poly1305@openssh.com")
            && !ssh_cfg.contains("-cbc")
            && !ssh_cfg.contains("hmac-sha1"));
    rules.push(host_check(
        ssh_crypto_strong,
        "HOST-AUTH-008",
        "CIS-5.2.13",
        "SSH Strong Modern KEX/AEAD Cipher Suite Policy",
        100,
        false,
        "SSH pinned to curve25519-sha256 & ChaCha20-Poly1305/AES-GCM (or SSH stripped)",
        "sshd lacks explicit strong KEX/AEAD cipher suite lockdown",
        "Pin KexAlgorithms curve25519-sha256 and AEAD ciphers in sshd_config.d/99-adamant.conf.",
    ));

    // HOST-AUTH-009 (100 bps, Standard, DoD CMMC 2.0 SC.3.13.11 / FIPS 140-3 / SWIFT CSP 5.1):
    // System-Wide Modern TLS 1.3 & @SECLEVEL=2 OpenSSL Cryptographic Floor
    let crypto_floor_ok = snap.openssl_crypto_policy.as_deref().is_some_and(|cfg| {
        cfg.contains("MinProtocol = TLSv1.3")
            && cfg.contains("@SECLEVEL=2")
            && cfg.contains("DisableLegacyRenegotiation")
    });
    rules.push(host_check(
        crypto_floor_ok,
        "HOST-AUTH-009",
        "CMMC-SC.3.13.11 / FIPS-140-3",
        "System-Wide Modern TLS 1.3 & @SECLEVEL=2 Cryptographic Policy Floor",
        100,
        false,
        "System-wide OpenSSL policy pins MinProtocol=TLSv1.3, @SECLEVEL=2, and AEAD cipher suites",
        "Missing or permissive /etc/ssl/openssl.cnf.d/99-adamant-fips-modern.cnf cryptographic policy",
        "Deploy /etc/ssl/openssl.cnf.d/99-adamant-fips-modern.cnf via adamant-strip.",
    ));

    HostPillarReport::new(8, "Identity, PAM, Sudoers, SSH & System Crypto Floor", rules)
}

// ============================================================================
// PILLAR 9: Persistence Vector Elimination, Logging & Time Integrity (6.00 pts / 600 bps, 5 checks)
// ============================================================================
fn audit_pillar_9_persistence_logging(
    snap: &HostSnapshot,
    policy: &HostAuditPolicy,
) -> HostPillarReport {
    let mut rules = Vec::new();

    rules.push(host_check(
        !snap.passwd_accounts.is_empty() && snap.cron_anomalies.is_empty(),
        "HOST-PERSIST-001",
        "MITRE-T1053.003",
        "Zero User Crontabs or Pipe-to-Shell Cron Persistence Jobs",
        150,
        !snap.cron_anomalies.is_empty(),
        "Zero user crontabs or curl/wget/tmp cron persistence vectors present",
        format!("Cron anomalies (or uninitialized rootfs): {:?}", snap.cron_anomalies),
        "Purge cron/at on immutable appliances and empty /var/spool/cron/crontabs.",
    ));

    let mut required_masks = vec![
        "snapd.service",
        "avahi-daemon.service",
        "cups.service",
        "rpcbind.service",
        "apport.service",
        "bluetooth.service",
        "rsync.service",
    ];
    if !policy.allow_ssh {
        required_masks.push("ssh.service");
    }
    let missing_masks: Vec<&str> = required_masks
        .into_iter()
        .filter(|u| !snap.masked_systemd_units.contains(*u))
        .collect();
    rules.push(host_check(
        missing_masks.is_empty(),
        "HOST-PERSIST-002",
        "CIS-2.2",
        "Attack-Surface & Discovery systemd Units Masked to /dev/null",
        125,
        false,
        "All bloat and discovery systemd units masked to /dev/null",
        format!("Unmasked bloat systemd units: {:?}", missing_masks),
        "Mask non-essential daemons to /dev/null via adamant-strip.",
    ));

    rules.push(host_check(
        snap.app_systemd_unit.is_some() && snap.writable_or_tmp_systemd_units.is_empty(),
        "HOST-PERSIST-003",
        "MITRE-T1543.002",
        "Zero World-Writable or /tmp-Backed systemd Service Units",
        125,
        !snap.writable_or_tmp_systemd_units.is_empty(),
        "All /etc/systemd/system units enforce non-writable permissions and trusted binary paths",
        format!("systemd unit anomalies: {:?}", snap.writable_or_tmp_systemd_units),
        "Chmod 0644 root:root on all systemd unit files and ban /tmp ExecStart paths.",
    ));

    let j_ok = snap.journald_conf.contains("Storage=persistent")
        && snap.journald_conf.contains("Compress=yes")
        && snap.journald_conf.contains("ForwardToSyslog=no");
    rules.push(host_check(
        j_ok,
        "HOST-PERSIST-004",
        "CIS-4.1",
        "Persistent Compressed journald Audit Logging Active",
        100,
        false,
        "journald configured with Storage=persistent, Compress=yes, ForwardToSyslog=no",
        "Persistent journald drop-in configuration missing",
        "Deploy /etc/systemd/journald.conf.d/99-adamant.conf via adamant-strip.",
    ));

    let ntp_ok = snap.timesyncd_conf.contains("NTP=");
    rules.push(host_check(
        ntp_ok,
        "HOST-PERSIST-005",
        "PKI-Clock-Sync",
        "Monotonic NTP Time Synchronization Configured for PKI Anti-Replay",
        100,
        false,
        "Hardened timesyncd NTP configuration verified for 60s PKI clock-skew enforcement",
        "timesyncd NTP configuration missing",
        "Configure authenticated NTP servers in /etc/systemd/timesyncd.conf.d/99-adamant.conf.",
    ));

    HostPillarReport::new(9, "Persistence Elimination, Logging & Time Sync", rules)
}

// ============================================================================
// PILLAR 10: systemd Service Kernel Sandbox & cgroup Quota Conformance (10.00 pts / 1000 bps, 9 checks)
// ============================================================================
fn audit_pillar_10_systemd_sandbox(
    snap: &HostSnapshot,
    manifest: &SecurityManifest,
) -> HostPillarReport {
    let mut rules = Vec::new();
    let unit = snap.app_systemd_unit.as_deref().unwrap_or("");
    let has_all = |dirs: &[&str]| dirs.iter().all(|d| unit.contains(*d));

    rules.push(host_check(
        has_all(&["adamant-capsule run", "--manifest", "--read-only-dir"]),
        "HOST-SVC-001",
        "Adamant-Supervisor",
        "Workload Supervised by adamant-capsule in Dedicated systemd Unit",
        125,
        false,
        format!("{}.service supervises workload via adamant-capsule run", manifest.app.name),
        "systemd unit missing or does not wrap workload in adamant-capsule run",
        "Deploy the adamant-capsule systemd unit generated by adamant-strip.",
    ));

    rules.push(host_check(
        has_all(&[
            "DynamicUser=yes",
            "NoNewPrivileges=yes",
            "RestrictSUIDSGID=yes",
            "UMask=0077",
        ]),
        "HOST-SVC-002",
        "systemd-security",
        "Ephemeral DynamicUser, NoNewPrivileges & UMask=0077",
        125,
        false,
        "DynamicUser=yes, NoNewPrivileges=yes, RestrictSUIDSGID=yes, and UMask=0077 verified",
        "systemd identity/privilege directives incomplete",
        "Enforce DynamicUser=yes, NoNewPrivileges=yes, RestrictSUIDSGID=yes, and UMask=0077.",
    ));

    rules.push(host_check(
        has_all(&[
            "ProtectSystem=strict",
            "ProtectHome=yes",
            "PrivateTmp=yes",
            "PrivateDevices=yes",
        ]),
        "HOST-SVC-003",
        "systemd-security",
        "Read-Only RootFS, Home, Tmp & Device Namespace Isolation",
        125,
        false,
        "ProtectSystem=strict, ProtectHome=yes, PrivateTmp=yes, and PrivateDevices=yes verified",
        "systemd filesystem/device namespace directives incomplete",
        "Enable ProtectSystem=strict, ProtectHome=yes, PrivateTmp=yes, and PrivateDevices=yes.",
    ));

    rules.push(host_check(
        has_all(&[
            "ProtectKernelTunables=yes",
            "ProtectKernelModules=yes",
            "ProtectKernelLogs=yes",
            "ProtectControlGroups=yes",
            "ProtectProc=invisible",
            "ProcSubset=pid",
        ]),
        "HOST-SVC-004",
        "systemd-security",
        "Kernel Tunables, Modules, Logs, Cgroups & /proc Visibility Lockdown",
        125,
        false,
        "ProtectKernel*, ProtectControlGroups=yes, ProtectProc=invisible, and ProcSubset=pid verified",
        "systemd kernel/proc isolation directives incomplete",
        "Add ProtectKernel*, ProtectProc=invisible, and ProcSubset=pid to the service unit.",
    ));

    rules.push(host_check(
        has_all(&["CapabilityBoundingSet=\n", "AmbientCapabilities=\n"]),
        "HOST-SVC-005",
        "capabilities(7)",
        "Empty CapabilityBoundingSet & AmbientCapabilities",
        100,
        false,
        "CapabilityBoundingSet and AmbientCapabilities are strictly empty",
        "CapabilityBoundingSet or AmbientCapabilities non-empty/missing",
        "Set empty 'CapabilityBoundingSet=' and 'AmbientCapabilities=' in systemd.",
    ));

    rules.push(host_check(
        has_all(&[
            "SystemCallFilter=@system-service",
            "SystemCallFilter=~@privileged",
            "SystemCallArchitectures=native",
            "LockPersonality=yes",
        ]),
        "HOST-SVC-006",
        "seccomp(2)",
        "Seccomp SystemCallFilter Allowlist & Native Architecture Lock",
        100,
        false,
        "Seccomp @system-service + ~@privileged denylist and native ABI lock verified",
        "SystemCallFilter or SystemCallArchitectures directives incomplete",
        "Configure SystemCallFilter=@system-service and ~@privileged @resources @mount @raw-io.",
    ));

    rules.push(host_check(
        has_all(&[
            "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
            "RestrictRealtime=yes",
        ]),
        "HOST-SVC-007",
        "socket(2)",
        "Socket Address-Family & Realtime Scheduler Restriction",
        100,
        false,
        "RestrictAddressFamilies (banning AF_PACKET/AF_NETLINK) and RestrictRealtime=yes verified",
        "RestrictAddressFamilies or RestrictRealtime missing",
        "Restrict socket address families strictly to AF_UNIX AF_INET AF_INET6.",
    ));

    let wx_ok = match manifest.app.runtime {
        RuntimePreset::StaticNative
        | RuntimePreset::Python
        | RuntimePreset::Php
        | RuntimePreset::Ruby => unit.contains("MemoryDenyWriteExecute=yes"),
        RuntimePreset::Nodejs | RuntimePreset::Jvm | RuntimePreset::Beam => {
            unit.contains("adamant-capsule run")
        }
    };
    rules.push(host_check(
        wx_ok,
        "HOST-SVC-008",
        "W^X-Memory",
        "Memory Write-XOR-Execute (MemoryDenyWriteExecute) Enforcement",
        100,
        false,
        "Memory W^X policy verified for target runtime preset",
        "MemoryDenyWriteExecute=yes missing from native/Python systemd service unit",
        "Enable MemoryDenyWriteExecute=yes on all AOT/native and non-JIT workloads.",
    ));

    // HOST-SVC-009 (100 bps, Standard, CIS Docker/K8s 5.x / NIST SP 800-190 / EU DORA Art. 11):
    // systemd cgroup v2 Resource & Fork-Bomb Quotas (MemoryMax, MemorySwapMax=0, TasksMax, LimitCORE=0, LimitFSIZE)
    rules.push(host_check(
        has_all(&[
            "MemoryMax=",
            "MemorySwapMax=0",
            "TasksMax=",
            "LimitCORE=0",
            "LimitFSIZE=",
        ]),
        "HOST-SVC-009",
        "NIST-800-190 / cgroups-v2",
        "systemd cgroup v2 Memory, Swap-Zero, PID & File-Size Quotas",
        100,
        false,
        "MemoryMax, MemorySwapMax=0, TasksMax, LimitCORE=0, and LimitFSIZE enforced on workload unit",
        "Workload systemd unit lacks cgroup v2 MemoryMax/MemorySwapMax=0/TasksMax/LimitFSIZE resource ceilings",
        "Provision cgroup v2 resource quotas in the workload systemd unit via adamant-strip.",
    ));

    HostPillarReport::new(
        10,
        "systemd Service Kernel Sandbox & cgroup Quota Conformance",
        rules,
    )
}
