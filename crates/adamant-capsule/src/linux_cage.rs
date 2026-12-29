use crate::encrypted_vault::{EncryptedVaultMountSpec, child_unseal_and_pass_tmpfs_fd};
use adamant_protocol::RuntimePreset;
use anyhow::Context;
use landlock::{
    ABI, Access, AccessFs, PathBeneath, PathFd, Ruleset, RulesetAttr, RulesetCreatedAttr,
    RulesetStatus,
};
use nix::fcntl::{Flock, FlockArg};
use nix::mount::{MsFlags, mount};
use nix::sched::{CloneFlags, unshare};
use nix::sys::prctl::{set_dumpable, set_no_new_privs, set_pdeathsig, task_perf_events_disable};
use nix::sys::resource::{Resource, getrlimit, setrlimit};
use nix::sys::signal::Signal;
use nix::sys::stat::{Mode, umask};
use nix::unistd::{getgid, getuid};
use regex::Regex;
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CagePolicy {
    pub runtime: RuntimePreset,
    /// Specific executable binary allowed to run (e.g. "/usr/bin/python3" or "./my-app");
    /// `/bin/sh`, `/bin/bash`, `curl`, `wget` are NEVER added.
    pub allowed_executable: PathBuf,
    /// Read-only application code/bundle/certs paths.
    pub read_only_paths: Vec<PathBuf>,
    /// Explicit read-write state/socket directories.
    pub read_write_paths: Vec<PathBuf>,
    /// Isolate network stack via unprivileged `CLONE_NEWUSER | CLONE_NEWNET` (zero external routes).
    pub isolate_network_namespace: bool,
}

impl CagePolicy {
    /// Returns the minimal read-only shared-library & runtime directories required by each language preset,
    /// deliberately excluding `/bin/sh`, `/bin/bash`, `/etc/passwd`, `/etc/hostname`, `/home`, and `/root`.
    pub fn effective_read_only_paths(&self) -> Vec<PathBuf> {
        let mut paths = self.read_only_paths.clone();
        paths.push(self.allowed_executable.clone());

        // Common dynamic linker & TLS root CA / OpenSSL config paths (never full /usr/bin or /etc!)
        let shared_lib_candidates = [
            "/lib",
            "/lib64",
            "/usr/lib",
            "/usr/lib64",
            "/etc/ld.so.cache",
            "/etc/ssl/certs",
            "/etc/ssl/openssl.cnf",
            "/etc/ssl/openssl.cnf.d",
            "/usr/share/ca-certificates",
        ];

        match self.runtime {
            RuntimePreset::StaticNative => {
                for tls_path in [
                    "/etc/ssl/certs",
                    "/etc/ssl/openssl.cnf",
                    "/etc/ssl/openssl.cnf.d",
                    "/usr/share/ca-certificates",
                ] {
                    if Path::new(tls_path).exists() {
                        paths.push(PathBuf::from(tls_path));
                    }
                }
            }
            RuntimePreset::Python
            | RuntimePreset::Nodejs
            | RuntimePreset::Jvm
            | RuntimePreset::Php
            | RuntimePreset::Ruby
            | RuntimePreset::Beam => {
                for p in shared_lib_candidates {
                    let pb = PathBuf::from(p);
                    if pb.exists() {
                        paths.push(pb);
                    }
                }
                if matches!(
                    self.runtime,
                    RuntimePreset::Python
                        | RuntimePreset::Php
                        | RuntimePreset::Ruby
                        | RuntimePreset::Beam
                ) {
                    let tz = PathBuf::from("/usr/share/zoneinfo");
                    if tz.exists() {
                        paths.push(tz);
                    }
                }
                if self.runtime == RuntimePreset::Python {
                    let inc = PathBuf::from("/usr/include");
                    if inc.exists() {
                        paths.push(inc);
                    }
                }
                if matches!(self.runtime, RuntimePreset::Jvm | RuntimePreset::Beam) {
                    for vm_dir in ["/proc/self", "/sys/fs/cgroup"] {
                        let pb = PathBuf::from(vm_dir);
                        if pb.exists() {
                            paths.push(pb);
                        }
                    }
                }
            }
        }

        paths
    }
}

/// Applies unprivileged Linux user+network namespace isolation (`CLONE_NEWUSER | CLONE_NEWNET`),
/// supervisor-bound `PR_SET_PDEATHSIG(SIGKILL)`, process memory non-dumpability (`PR_SET_DUMPABLE = 0`),
/// restrictive `umask(0077)`, per-process kernel `setrlimit` caps (`RLIMIT_CORE=0`, `RLIMIT_FSIZE=64MiB`,
/// `RLIMIT_NOFILE<=512`), Landlock LSM filesystem confinement, AND an in-process `Seccomp-BPF`
/// syscall filter blocking fork-bombs and high-CVE Ring-0 kernel syscalls prior to `exec`.
pub fn apply_current_process_kernel_cage(policy: &CagePolicy) -> anyhow::Result<RulesetStatus> {
    apply_current_process_kernel_cage_with_vault(policy, None)
}

/// Enters unprivileged user/network/mount namespaces (`CLONE_NEWUSER`, optional `CLONE_NEWNET`,
/// optional `CLONE_NEWNS` + private RAM `tmpfs` backed by an on-disk `ChaCha20-Poly1305` state vault),
/// hardens memory (`PR_SET_DUMPABLE = 0`, `umask(0077)`), unseals & passes the private `tmpfs` directory
/// FD back to the supervisor while zeroizing the key before `execve`, and enforces `rlimit` + `Landlock` + `Seccomp-BPF`.
pub fn apply_current_process_kernel_cage_with_vault(
    policy: &CagePolicy,
    vault: Option<&EncryptedVaultMountSpec>,
) -> anyhow::Result<RulesetStatus> {
    // Ensure jailed child dies immediately with SIGKILL if supervisor ever exits
    set_pdeathsig(Some(Signal::SIGKILL)).context("prctl(PR_SET_PDEATHSIG, SIGKILL) failed")?;

    if policy.isolate_network_namespace || vault.is_some() {
        enter_isolated_namespaces_and_mount_vault(policy.isolate_network_namespace, vault)?;
    }
    harden_process_memory_and_umask()?;
    if let Some(spec) = vault {
        child_unseal_and_pass_tmpfs_fd(spec)?;
    }
    set_no_new_privs().context("prctl(PR_SET_NO_NEW_PRIVS) failed")?;
    let _ = task_perf_events_disable();
    apply_process_rlimits()?;
    let status = apply_landlock_filesystem_cage(policy)?;
    apply_seccomp_bpf_filter()?;
    Ok(status)
}

fn apply_process_rlimits() -> anyhow::Result<()> {
    // 1. Zero core-dump bytes on disk even on fatal signal
    setrlimit(Resource::RLIMIT_CORE, 0, 0).context("setrlimit(RLIMIT_CORE, 0) failed")?;

    // 2. Cap single-file write size inside sandbox to 64 MiB to defeat disk-fill DoS bombs
    const MAX_SANDBOX_FILE_BYTES: u64 = 64 * 1024 * 1024;
    if let Ok((_, hard_fsize)) = getrlimit(Resource::RLIMIT_FSIZE) {
        let cap = MAX_SANDBOX_FILE_BYTES.min(hard_fsize);
        setrlimit(Resource::RLIMIT_FSIZE, cap, cap).context("setrlimit(RLIMIT_FSIZE) failed")?;
    }

    // 3. Cap open file descriptors per jailed process to <= 512 to prevent FD-table starvation
    if let Ok((_, hard_nofile)) = getrlimit(Resource::RLIMIT_NOFILE) {
        let target = 512u64.min(hard_nofile);
        let _ = setrlimit(Resource::RLIMIT_NOFILE, target, target);
    }

    Ok(())
}

fn apply_seccomp_bpf_filter() -> anyhow::Result<()> {
    let arch = std::env::consts::ARCH
        .try_into()
        .map_err(|e| anyhow::anyhow!("unsupported seccomp target arch: {e:?}"))?;

    // Filter 1: Return ENOSYS on `clone3` so glibc/musl `pthread_create` falls back
    // to `SYS_clone(flags, ...)`, allowing Filter 2 to inspect `CLONE_THREAD` in `arg0`.
    let mut clone3_map = BTreeMap::new();
    clone3_map.insert(libc::SYS_clone3, vec![]);
    let clone3_prog: BpfProgram = SeccompFilter::new(
        clone3_map,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::ENOSYS as u32),
        arch,
    )
    .context("compile clone3 ENOSYS seccomp filter")?
    .try_into()
    .context("lower clone3 seccomp BPF")?;
    seccompiler::apply_filter(&clone3_prog).context("install clone3 ENOSYS seccomp filter")?;

    // Filter 2: Block fork-bombs (non-thread `clone`, `fork`, `vfork`), nested namespace escapes
    // (`unshare`, `setns`), process-memory inspection (`ptrace`, `process_vm_*`), and high-CVE
    // kernel attack surface (`io_uring_*`, `bpf`, `userfaultfd`, `perf_event_open`, `keyctl`, `mount`, `kexec_*`).
    let mut deny_map: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();

    // Block `clone()` whenever `CLONE_THREAD` is unset (denies `fork()` / child processes while permitting threads).
    let non_thread_clone = SeccompRule::new(vec![
        SeccompCondition::new(
            0,
            SeccompCmpArgLen::Qword,
            SeccompCmpOp::MaskedEq(libc::CLONE_THREAD as u64),
            0,
        )
        .context("build CLONE_THREAD seccomp condition")?,
    ])
    .context("build CLONE_THREAD seccomp rule")?;
    deny_map.insert(libc::SYS_clone, vec![non_thread_clone]);

    #[cfg(target_arch = "x86_64")]
    {
        deny_map.insert(libc::SYS_fork, vec![]);
        deny_map.insert(libc::SYS_vfork, vec![]);
    }

    for &sys_nr in &[
        libc::SYS_unshare,
        libc::SYS_setns,
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_bpf,
        libc::SYS_userfaultfd,
        libc::SYS_perf_event_open,
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_request_key,
        libc::SYS_kexec_load,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_pivot_root,
        libc::SYS_swapon,
        libc::SYS_swapoff,
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_delete_module,
        libc::SYS_reboot,
        libc::SYS_chroot,
        libc::SYS_acct,
        libc::SYS_quotactl,
    ] {
        deny_map.insert(sys_nr, vec![]);
    }

    let deny_prog: BpfProgram = SeccompFilter::new(
        deny_map,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM as u32),
        arch,
    )
    .context("compile capsule EPERM seccomp filter")?
    .try_into()
    .context("lower capsule seccomp BPF")?;
    seccompiler::apply_filter(&deny_prog).context("install capsule EPERM seccomp filter")?;

    Ok(())
}

/// Marks the calling process non-dumpable (`PR_SET_DUMPABLE = 0`) so `/proc/<pid>/{mem,maps,environ,fd}`
/// become root-owned (`0400`) and off-limits even to same-UID rogue processes on the host, disables core dumps,
/// and enforces `umask(0077)` so all created sockets/DBs/locks default to owner-only (`0600`/`0700`).
pub fn harden_process_memory_and_umask() -> anyhow::Result<()> {
    umask(Mode::from_bits_truncate(0o077));
    set_dumpable(false).context("prctl(PR_SET_DUMPABLE, 0) failed")?;
    Ok(())
}

/// Locks a capsule state/IPC directory to mode `0700` and acquires an exclusive non-blocking
/// kernel `flock(LOCK_EX | LOCK_NB)` on `<dir>/capsule.lock` so rogue host processes cannot hijack or lock it.
pub fn acquire_exclusive_capsule_dir_lock(dir: &Path) -> anyhow::Result<Flock<std::fs::File>> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    let lock_path = dir.join("capsule.lock");
    let file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .with_context(|| format!("failed opening lockfile {}", lock_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&lock_path, std::fs::Permissions::from_mode(0o600))?;
    }
    Flock::lock(file, FlockArg::LockExclusiveNonblock)
        .map_err(|(_, errno)| anyhow::anyhow!("capsule lockfile already held or contended: {errno}"))
}

fn enter_isolated_namespaces_and_mount_vault(
    isolate_network: bool,
    vault: Option<&EncryptedVaultMountSpec>,
) -> anyhow::Result<()> {
    let outer_uid = getuid();
    let outer_gid = getgid();

    let mut flags = CloneFlags::CLONE_NEWUSER;
    if isolate_network {
        flags |= CloneFlags::CLONE_NEWNET;
    }
    if vault.is_some() {
        flags |= CloneFlags::CLONE_NEWNS;
    }

    unshare(flags).context("unshare(CLONE_NEWUSER | CLONE_NEWNET/CLONE_NEWNS) failed")?;

    // Deliberately map `outer_uid -> outer_uid` (leaving namespace UID 0 UNMAPPED whenever outer_uid != 0).
    // In Linux `fs/proc/base.c: task_dump_owner()`, when `PR_SET_DUMPABLE = 0` is set, the kernel assigns
    // `/proc/<pid>/{mem,environ,maps,fd}` to `make_kuid(user_ns, 0)`, falling back to `GLOBAL_ROOT_UID` (0:0)
    // when UID 0 is unmapped-blocking even same-UID rogue host processes from opening `/proc/<pid>/mem` or `environ`.
    let _ = std::fs::write("/proc/self/setgroups", "deny\n");
    std::fs::write("/proc/self/uid_map", format!("{outer_uid} {outer_uid} 1\n"))
        .context("failed writing /proc/self/uid_map")?;
    std::fs::write("/proc/self/gid_map", format!("{outer_gid} {outer_gid} 1\n"))
        .context("failed writing /proc/self/gid_map")?;

    if let Some(spec) = vault {
        std::fs::create_dir_all(&spec.mount_dir).with_context(|| {
            format!(
                "failed ensuring mount_dir {} exists for private tmpfs vault",
                spec.mount_dir.display()
            )
        })?;
        // Isolate mount propagation so the tmpfs mount NEVER appears in the host's mount table.
        mount(
            Some("none"),
            "/",
            None::<&str>,
            MsFlags::MS_REC | MsFlags::MS_PRIVATE,
            None::<&str>,
        )
        .context("mount(MS_REC | MS_PRIVATE, /) failed inside CLONE_NEWNS")?;

        let opts = format!("size={}m,mode=0700", spec.tmpfs_size_mb.max(4));
        mount(
            Some("tmpfs"),
            &spec.mount_dir,
            Some("tmpfs"),
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
            Some(opts.as_str()),
        )
        .with_context(|| {
            format!(
                "mount(tmpfs -> {}) failed inside CLONE_NEWNS",
                spec.mount_dir.display()
            )
        })?;
    }

    Ok(())
}

fn apply_landlock_filesystem_cage(policy: &CagePolicy) -> anyhow::Result<RulesetStatus> {
    let abi = ABI::V4;
    let all_fs = AccessFs::from_all(abi);
    let ro_access = AccessFs::ReadFile | AccessFs::ReadDir | AccessFs::Execute;
    let rw_access = all_fs;

    let mut created = Ruleset::default()
        .handle_access(all_fs)
        .context("Landlock handle_access")?
        .create()
        .context("Landlock create ruleset")?;

    for ro_path in policy.effective_read_only_paths() {
        if let Ok(canonical) = std::fs::canonicalize(&ro_path)
            && let Ok(fd) = PathFd::new(&canonical)
        {
            let allowed = if canonical.is_file() {
                AccessFs::ReadFile | AccessFs::Execute
            } else {
                ro_access
            };
            created = created
                .add_rule(PathBeneath::new(fd, allowed))
                .context("Landlock add read-only rule")?;
        }
    }

    for rw_path in &policy.read_write_paths {
        if let Ok(canonical) = std::fs::canonicalize(rw_path)
            && let Ok(fd) = PathFd::new(&canonical)
        {
            let allowed = if canonical.is_file() {
                AccessFs::ReadFile | AccessFs::WriteFile | AccessFs::Truncate
            } else {
                rw_access
            };
            created = created
                .add_rule(PathBeneath::new(fd, allowed))
                .context("Landlock add read-write rule")?;
        }
    }

    // `restrict_self()` automatically sets PR_SET_NO_NEW_PRIVS and enforces the Landlock domain
    let status = created
        .restrict_self()
        .context("Landlock restrict_self failed")?;

    Ok(status.ruleset)
}

/// Builds a sanitized, minimal environment variable map for the wrapped process
/// (after `Command::env_clear()` wipes inherited host environment secrets).
pub fn build_hardened_env(
    runtime: RuntimePreset,
    egress_proxy_addr: Option<&str>,
    pg_firewall_port: Option<u16>,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    env.insert("LANG".into(), "C.UTF-8".into());
    env.insert("TZ".into(), "UTC".into());
    env.insert("SSL_CERT_DIR".into(), "/etc/ssl/certs".into());

    match runtime {
        RuntimePreset::StaticNative => {}
        RuntimePreset::Python => {
            env.insert("PYTHONDONTWRITEBYTECODE".into(), "1".into());
            env.insert("PYTHONNOUSERSITE".into(), "1".into());
            env.insert("PYTHONUNBUFFERED".into(), "1".into());
        }
        RuntimePreset::Nodejs => {
            env.insert("NODE_OPTIONS".into(), "--disable-proto=delete".into());
            env.insert("NODE_ENV".into(), "production".into());
        }
        RuntimePreset::Jvm => {
            env.insert(
                "JAVA_TOOL_OPTIONS".into(),
                "-XX:+PerfDisableSharedMem -Dcom.sun.jndi.ldap.object.trustURLCodebase=false".into(),
            );
        }
        RuntimePreset::Php => {
            env.insert("PHP_INI_SCAN_DIR".into(), String::new());
        }
        RuntimePreset::Ruby => {
            env.insert("RUBYOPT".into(), "-W0".into());
        }
        RuntimePreset::Beam => {
            env.insert("ERL_CRASH_DUMP".into(), "/dev/null".into());
            env.insert("ERL_CRASH_DUMP_BYTES".into(), "0".into());
        }
    }

    if let Some(proxy) = egress_proxy_addr {
        env.insert("HTTPS_PROXY".into(), format!("http://{proxy}"));
        env.insert("HTTP_PROXY".into(), format!("http://{proxy}"));
    }

    if let Some(pg_port) = pg_firewall_port {
        env.insert("PGHOST".into(), "127.0.0.1".into());
        env.insert("PGPORT".into(), pg_port.to_string());
    }

    env
}

/// Writes a combined PEM CA bundle (system root CAs + `adamant-capsule`'s ephemeral per-boot L7 egress CA
/// public certificate) and injects `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, and
/// `ADAMANT_EGRESS_CA_CERT` into `env` so both SNI-passthrough and L7-inspected HTTPS calls verify cleanly.
pub fn write_combined_egress_ca_bundle(
    bundle_path: &Path,
    ephemeral_ca_pem: &str,
    env: &mut BTreeMap<String, String>,
) -> anyhow::Result<()> {
    let mut combined = String::new();
    for sys_ca in [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/cert.pem",
    ] {
        if let Ok(existing) = std::fs::read_to_string(sys_ca) {
            combined.push_str(&existing);
            if !combined.ends_with('\n') {
                combined.push('\n');
            }
            break;
        }
    }
    combined.push_str(ephemeral_ca_pem);
    std::fs::write(bundle_path, combined)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(bundle_path, std::fs::Permissions::from_mode(0o644))?;
    }
    let path_str = bundle_path.to_string_lossy().to_string();
    env.insert("SSL_CERT_FILE".into(), path_str.clone());
    env.insert("REQUESTS_CA_BUNDLE".into(), path_str.clone());
    env.insert("CURL_CA_BUNDLE".into(), path_str.clone());
    env.insert("NODE_EXTRA_CA_CERTS".into(), path_str.clone());
    env.insert("ADAMANT_EGRESS_CA_CERT".into(), path_str);
    Ok(())
}

/// Scrubs stdout/stderr log lines emitted by the wrapped application so secrets/canaries never hit disk logs.
pub fn scrub_log_line(line: &str) -> String {
    let patterns = [
        r"CANARY_SECRET_[A-Z0-9_]+",
        r"sk_live_[0-9a-zA-Z]{10,}",
        r"AKIA[0-9A-Z]{16}",
        r"postgres(?:ql)?://[^\s\x22]+",
        r"(\$2[aby]\$\d+\$[./A-Za-z0-9]{20,})",
    ];

    let mut out = line.to_string();
    for pat in patterns {
        if let Ok(re) = Regex::new(pat) {
            out = re
                .replace_all(&out, "[REDACTED_BY_ADAMANT]")
                .to_string();
        }
    }
    out
}
