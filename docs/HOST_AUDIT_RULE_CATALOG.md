# ADAMANT: Standalone Linux Host Security Audit Rule Catalog (`adamant-host-audit`)

**Independent Score: `0–100` (`10,000` Basis Points = `100.00` Points) · `88` Deterministic Linux OS Checks · `10` Host Secure-by-Design Pillars**

> [!IMPORTANT]
> **Strict Separation of Scores:** `adamant-host-audit` is a separate standalone application that evaluates **exclusively Linux machine / OS-level posture** (`/var/lib/dpkg/status`, `/proc`, `/etc`, mounts, kernel `sysctl`s, `modprobe`, `nftables`, `PAM`/`SSH`/`sudoers`, `cron`, and `systemd` kernel sandboxing) and produces its own standalone **`0–100` Linux Host Security Score**. API-level checks are scored separately in [API_AUDIT_RULE_CATALOG.md](API_AUDIT_RULE_CATALOG.md).
>
> **Zero-Compromise Rounding & Critical Host Ceiling:** Failing even a single check prevents `100/100 PLATINUM` (`<= 99`). Triggering any **`CRITICAL`** host exposure gate caps the final Host Score at **`<= 49 / 100 [FAIL]`**.

---

## Linux Host Pillar Summary (`100.00` Points Across `88` Checks)

| Pillar | Linux Host Secure-by-Design Category | Rule Range | Checks | Max Points |
| :-: | :--- | :--- | :-: | :-: |
| **1** | Minimal Package Surface, Binary Provenance & Host SBOM | `HOST-PKG-001` .. `HOST-PKG-010` | `10` | **`13.00`** |
| **2** | Process Hygiene, Memory Integrity & Privilege Drop | `HOST-PROC-001` .. `HOST-PROC-008` | `8` | **`11.00`** |
| **3** | Listening Ports, Sockets & Container/K8s Escape Surface | `HOST-PORT-001` .. `HOST-PORT-008` | `8` | **`10.00`** |
| **4** | Default-Deny Outbound Egress, Cloud IMDS & `nftables` Firewall | `HOST-NET-001` .. `HOST-NET-009` | `9` | **`10.00`** |
| **5** | Kernel Memory, `UAF` Exploit Mitigation & Network `sysctl`s | `HOST-KERN-001` .. `HOST-KERN-012` | `12` | **`11.00`** |
| **6** | Kernel Module Surface, Boot LSMs & Dynamic Linker Integrity | `HOST-MOD-001` .. `HOST-MOD-007` | `7` | **`7.00`** |
| **7** | Filesystem Mounts, Swap-Off, Permissions & `SUID`/`SGID` Surface | `HOST-FS-001` .. `HOST-FS-011` | `11` | **`12.00`** |
| **8** | Identity Accounts, `PAM`, `sudoers`, `SSH` & System Crypto Floor | `HOST-AUTH-001` .. `HOST-AUTH-009` | `9` | **`10.00`** |
| **9** | Persistence Elimination, `journald` Logging & `NTP` Integrity | `HOST-PERSIST-001` .. `HOST-PERSIST-005` | `5` | **`6.00`** |
| **10** | `systemd` Service Kernel Sandbox & cgroup Quota Conformance | `HOST-SVC-001` .. `HOST-SVC-009` | `9` | **`10.00`** |
| **Total** | **Standalone Linux Host Security Score (`adamant-host-audit`)** | **10 Pillars** | **`88`** | **`100.00`** |

---

## Pillar 1: Minimal Package Surface, Binary Provenance & Host SBOM (`13.00 pts` · 10 Checks)

| Rule ID | Standard / Ref | Check Name | Pts | Gate | OS Telemetry Inspection & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`HOST-PKG-001`** | `CIS-2.2 / CWE-78` | Zero Compilers & Native Build Toolchains | `1.50` | **`CRITICAL`** | `/var/lib/dpkg/status` contains zero `gcc`, `g++`, `clang`, `make`, `cmake`, `binutils`, `libc6-dev`. |
| **`HOST-PKG-002`** | `CWE-494 / MITRE-T1105` | Zero Network Downloaders & File Transfer Clients | `1.50` | **`CRITICAL`** | Zero `curl`, `wget`, `ftp`, `tftp`, `aria2`, or `rsync` packages installed. |
| **`HOST-PKG-003`** | `MITRE-T1046` | Zero Network Scanners, Packet Sniffers & Netcat Relays | `1.50` | **`CRITICAL`** | Zero `nmap`, `ncat`, `netcat-*`, `socat`, `tcpdump`, `tshark`, or `wireshark` installed. |
| **`HOST-PKG-004`** | `MITRE-T1055` | Zero Process Debuggers, Memory Dumpers & Tracers | `1.25` | **`CRITICAL`** | Zero `gdb`, `lldb`, `strace`, `ltrace`, `valgrind`, or `crash` packages installed. |
| **`HOST-PKG-005`** | `CIS-2.1` | Zero Legacy Cleartext Remote Services | `1.25` | Standard | Zero `telnet`, `telnetd`, `rsh-client`, `rsh-server`, `nis`, `talk`, or `xinetd` installed. |
| **`HOST-PKG-006`** | `CWE-829` | Zero Interactive Package Managers & Secondary Stores | `1.25` | Standard | Zero `snapd`, `flatpak`, `npm`, `yarn`, `python3-pip`, `python3-venv`, `rubygems`, or `composer`. |
| **`HOST-PKG-007`** | `CWE-1104` | Zero Extraneous Language Runtimes Outside Manifest Preset | `1.25` | Standard | Purges `nodejs`, `python3`, `openjdk-*`, `php`, `ruby`, `perl`, `lua5.4` unless required by `app.runtime`. |
| **`HOST-PKG-008`** | `Minimal-OS-Closure` | Exact Transitive `dpkg` Dependency-Closure Footprint | `1.50` | Standard | Every installed package belongs strictly to minimal boot + `app.runtime` BFS `Depends`/`Pre-Depends` closure. |
| **`HOST-PKG-009`** | `SLSA-L3 / ASD-E8-AppCtrl` | Cryptographic `SHA-256` Binary Allowlist Ledger (`/etc/sec-platform/binary-hashes.sha256`) | `1.00` | Standard | Verifies 64-hex `SHA-256` digests pinned for `/usr/local/bin/adamant-capsule` and `/srv/<app>/<app>`. |
| **`HOST-PKG-010`** | `EU-CRA-Part-II / SPDX-2.3` | SPDX-2.3 Deployed Host Software Bill of Materials (`/etc/sec-platform/host-sbom.spdx.json`) | `1.00` | Standard | Verifies valid `SPDX-2.3` JSON host SBOM sealed with the 64-hex `SHA-256` transitive `dpkg` closure digest. |

---

## Pillar 2: Process Hygiene, Memory Integrity & Privilege Drop (`11.00 pts` · 8 Checks)

| Rule ID | Standard / Ref | Check Name | Pts | Gate | OS Telemetry Inspection & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`HOST-PROC-001`** | `CWE-284` | Strict User-Space Process Allowlist | `1.50` | **`CRITICAL`** | Every user-space `/proc/<pid>/comm` matches minimal systemd + `adamant-capsule` + workload allowlist. |
| **`HOST-PROC-002`** | `CWE-250` | Non-Root Ephemeral UID (`>= 1000`) for Supervisor & Workload | `1.50` | **`CRITICAL`** | `/proc/<pid>/status` verifies `adamant-capsule` and workload run under non-root `UID >= 1000`. |
| **`HOST-PROC-003`** | `MITRE-T1620` | Zero Unlinked / `(deleted)` Binaries Executing in RAM | `1.50` | **`CRITICAL`** | `/proc/<pid>/exe` has zero ` (deleted)` fileless/unlinked executables running in memory. |
| **`HOST-PROC-004`** | `MITRE-T1059` | Zero Processes Executing from Writable Temp Directories | `1.50` | **`CRITICAL`** | Zero `/proc/<pid>/exe` targets reside inside `/tmp`, `/var/tmp`, `/dev/shm`, or `/run/shm`. |
| **`HOST-PROC-005`** | `PR_SET_NO_NEW_PRIVS` | Workload `NoNewPrivs=1` Kernel Bit Active | `1.25` | Standard | `/proc/<pid>/status` confirms `NoNewPrivs: 1` on supervisor and workload processes. |
| **`HOST-PROC-006`** | `capabilities(7)` | Zero Effective & Permitted Linux Capabilities on Workload | `1.25` | Standard | `/proc/<pid>/status` confirms `CapEff: 0000000000000000` and `CapPrm: 0000000000000000`. |
| **`HOST-PROC-007`** | `seccomp(2)` | Workload Seccomp-BPF Filter Mode (`Seccomp: 2`) Active | `1.25` | Standard | `/proc/<pid>/status` confirms `Seccomp: 2` syscall filtering on supervisor and workload. |
| **`HOST-PROC-008`** | `CWE-426 / CWE-526` | Zero `LD_PRELOAD` Hijacks or Cleartext Secrets in `/proc/environ` | `1.25` | **`CRITICAL`** *(if leaked)* | `/proc/<pid>/environ` free of `LD_PRELOAD`, `LD_LIBRARY_PATH`, `AWS_SECRET_ACCESS_KEY`, `DB_PASSWORD`, `sk_live_*`. |

---

## Pillar 3: Listening Ports, Sockets & Container/K8s Escape Surface (`10.00 pts` · 8 Checks)

| Rule ID | Standard / Ref | Check Name | Pts | Gate | OS Telemetry Inspection & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`HOST-PORT-001`** | `CIS-3.4` | Zero Unauthorized TCP Listening Ports | `1.50` | **`CRITICAL`** | `/proc/net/tcp` & `tcp6` `LISTEN` sockets match manifest port allowlist strictly. |
| **`HOST-PORT-002`** | `CIS-3.4` | Zero Unauthorized UDP Listeners (mDNS / RPC / SNMP / SSDP) | `1.25` | **`CRITICAL`** *(if open)* | `/proc/net/udp` & `udp6` have zero unapproved UDP listeners (`5353`, `111`, `161`, `1900`). |
| **`HOST-PORT-003`** | `CWE-668` | Loopback-Only Binding for Wrapped Internal App Ports | `1.50` | **`CRITICAL`** | Internal upstream app ports bind strictly to `127.0.0.1`/`::1` (never `0.0.0.0`/`::`). |
| **`HOST-PORT-004`** | `CWE-668` | Zero Database, Redis or Etcd Ports Exposed on Network | `1.25` | **`CRITICAL`** *(if exposed)* | Ports `5432`, `3306`, `6379`, `27017`, `9200`, `11211`, `2379` never bound on non-loopback interfaces. |
| **`HOST-PORT-005`** | `MITRE-T1040` | Zero Raw IP or `AF_PACKET` Sniffing Sockets Open | `1.00` | Standard | `/proc/net/raw`, `raw6`, and `packet` contain zero active raw/packet-capture sockets. |
| **`HOST-PORT-006`** | `CWE-250` | Zero Exposed Container Runtime Sockets (`docker.sock`) | `1.50` | **`CRITICAL`** *(if present)* | Verifies `/var/run/docker.sock`, `/run/docker.sock`, `containerd.sock`, `podman.sock`, and `crio.sock` are absent. |
| **`HOST-PORT-007`** | `Zero-SSH-Appliance` | SSH Listener & Daemon Stripped When Headless Policy Active | `1.00` | Standard | When `allow_ssh = false`, port `22` is closed and `/etc/ssh/sshd_config*` is stripped. |
| **`HOST-PORT-008`** | `CIS-K8s-4.2 / NIST-800-190` | Zero Ambient K8s ServiceAccount Tokens, Kubeconfigs or Kubelet Ports | `1.00` | **`CRITICAL`** *(if exposed)* | Verifies absence of `serviceaccount/token`, `/etc/kubernetes/admin.conf`, and `10250`/`10255`/`6443` control ports. |

---

## Pillar 4: Default-Deny Outbound Egress, Cloud IMDS & `nftables` Firewall (`10.00 pts` · 9 Checks)

| Rule ID | Standard / Ref | Check Name | Pts | Gate | OS Telemetry Inspection & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`HOST-NET-001`** | `MITRE-T1071` | Zero Unauthorized Active Outbound Internet Connections | `1.50` | **`CRITICAL`** | `/proc/net/tcp*` & `udp*` `ESTABLISHED`/`SYN_SENT` sockets have zero unallowlisted public remote IPs. |
| **`HOST-NET-002`** | `CIS-4.2` | `nftables` Input Chain Enforces Default-Drop Policy | `1.00` | Standard | `/etc/nftables.d/adamant.nft` `input` chain sets `policy drop;`. |
| **`HOST-NET-003`** | `CIS-4.2` | `nftables` Forward Chain Enforces Default-Drop Policy | `1.00` | Standard | `nftables` `forward` chain sets `policy drop;`. |
| **`HOST-NET-004`** | `Zero-Trust-Egress` | `nftables` Output Chain Enforces Default-Drop Egress Policy | `1.25` | Standard | `nftables` `output` chain sets `policy drop;`. |
| **`HOST-NET-005`** | `CIS-4.2` | `nftables` Stateful Invalid-Packet Drop on Ingress & Egress | `1.00` | Standard | Both `input` and `output` chains enforce `ct state invalid drop`. |
| **`HOST-NET-006`** | `MITRE-T1048.003` | DNS Port `53` Egress Blocked When Domain Allowlist Empty | `1.25` | Standard | Port `53` UDP/TCP closed in `output` chain when `allowed_domains` is empty (blocks DNS tunneling). |
| **`HOST-NET-007`** | `CWE-732` | `/etc/hosts` & `/etc/resolv.conf` Permissions & Poisoning Integrity | `1.00` | Standard | Both files enforce non-writable `0644` permissions with zero sinkholed security update domains. |
| **`HOST-NET-008`** | `CIS-3.1.1` | IPv4 & IPv6 Packet Routing / Forwarding Disabled | `1.00` | Standard | `net.ipv4.ip_forward = 0` and `net.ipv6.conf.all.forwarding = 0`. |
| **`HOST-NET-009`** | `CSA-CCM-IVS-09 / IMDS` | Cloud Metadata Link-Local Egress Block (`169.254.169.254` & `fd00:ec2::254`) | `1.00` | **`CRITICAL`** | Verifies `nftables` `output` chain explicitly drops `169.254.169.254` and `fd00:ec2::254` cloud IMDS traffic. |

---

## Pillar 5: Kernel Memory, `UAF` Exploit Mitigation & Network `sysctl`s (`11.00 pts` · 12 Checks)

| Rule ID | Standard / Ref | Check Name | Pts | Gate | OS Telemetry Inspection & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`HOST-KERN-001`** | `KSPP / CIS-1.5.2` | Full Kernel & User-Space ASLR (`randomize_va_space=2`) | `1.00` | Standard | `kernel.randomize_va_space = 2`. |
| **`HOST-KERN-002`** | `KSPP / CWE-200` | Kernel Symbol Pointer & `dmesg` Ring-Buffer Restriction | `1.00` | Standard | `kernel.kptr_restrict = 2` and `kernel.dmesg_restrict = 1`. |
| **`HOST-KERN-003`** | `KSPP / MITRE-T1055` | Yama `ptrace` Process-Attach Lockdown (`ptrace_scope >= 2`) | `1.00` | Standard | `kernel.yama.ptrace_scope >= 2`. |
| **`HOST-KERN-004`** | `KSPP / CVE-2021-3490` | Unprivileged `eBPF` & `perf` Side-Channel Disabled | `1.00` | Standard | `kernel.unprivileged_bpf_disabled = 1` and `kernel.perf_event_paranoid >= 3`. |
| **`HOST-KERN-005`** | `KSPP / DISA-STIG` | Live Kernel Replacement (`kexec`) & Magic `SysRq` Disabled | `1.00` | Standard | `kernel.kexec_load_disabled = 1` and `kernel.sysrq = 0`. |
| **`HOST-KERN-006`** | `KSPP / Kernel-UAF` | Kernel `UAF` & Null-Deref Primitives Disabled (`userfaultfd` / `ldisc`) | `1.00` | Standard | `vm.unprivileged_userfaultfd = 0`, `vm.mmap_min_addr >= 65536`, `dev.tty.ldisc_autoload = 0`. |
| **`HOST-KERN-007`** | `CIS-1.5.1 / CWE-528` | SUID Core-Dump & Process Core-File Credential Leak Disabled | `1.00` | Standard | `fs.suid_dumpable = 0` and `/etc/security/limits.d` sets `* hard core 0`. |
| **`HOST-KERN-008`** | `KSPP / CWE-367` | Symlink, Hardlink, FIFO & Regular-File `TOCTOU` Race Guards | `1.00` | Standard | `fs.protected_symlinks = 1`, `protected_hardlinks = 1`, `protected_fifos = 2`, `protected_regular = 2`. |
| **`HOST-KERN-009`** | `CIS-3.3.8` | TCP SYN-Flood Cookies & RFC 1337 `TIME-WAIT` Guard | `0.75` | Standard | `net.ipv4.tcp_syncookies = 1` and `net.ipv4.tcp_rfc1337 = 1`. |
| **`HOST-KERN-010`** | `CIS-3.3.7` | Strict Reverse-Path Source Validation (`rp_filter=1`) | `0.75` | Standard | `net.ipv4.conf.all.rp_filter = 1` and `net.ipv4.conf.default.rp_filter = 1`. |
| **`HOST-KERN-011`** | `CIS-3.3.2` | ICMP Redirect MITM & Bogus Error Protection | `0.75` | Standard | IPv4/IPv6 `accept_redirects = 0`, `secure_redirects = 0`, `send_redirects = 0`, `icmp_ignore_bogus_error_responses = 1`. |
| **`HOST-KERN-012`** | `CIS-3.3.1` | Source-Routed Packet Rejection & Martian Packet Logging | `0.75` | Standard | IPv4/IPv6 `accept_source_route = 0` and `net.ipv4.conf.all.log_martians = 1`. |

---

## Pillar 6: Kernel Module Surface, Boot LSMs & Dynamic Linker Integrity (`7.00 pts` · 7 Checks)

| Rule ID | Standard / Ref | Check Name | Pts | Gate | OS Telemetry Inspection & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`HOST-MOD-001`** | `CIS-3.5` | Exotic Network Transport Modules Disabled (`dccp`/`sctp`/`rds`/`tipc`) | `1.00` | Standard | `/etc/modprobe.d` disables `dccp`, `sctp`, `rds`, `tipc` via `install <mod> /bin/false`. |
| **`HOST-MOD-002`** | `CIS-1.1.1` | Legacy Filesystem Modules Disabled (`cramfs`/`freevxfs`/`jffs2`/`hfs`/`udf`) | `1.00` | Standard | `/etc/modprobe.d` disables `cramfs`, `freevxfs`, `jffs2`, `hfs`, `hfsplus`, `udf`. |
| **`HOST-MOD-003`** | `CIS-1.1.10 / DMA` | Physical DMA & Removable Storage Modules Disabled | `1.00` | Standard | `/etc/modprobe.d` disables `usb-storage`, `firewire-core`, `thunderbolt`. |
| **`HOST-MOD-004`** | `CIS-3.1.3` | Bluetooth & Wireless Radio Modules Disabled on Server | `1.00` | Standard | `/etc/modprobe.d` disables `bluetooth`, `btusb`, `cfg80211`. |
| **`HOST-MOD-005`** | `KSPP` | Zero Blacklisted Modules Currently Resident in `/proc/modules` | `1.00` | Standard | Live `/proc/modules` table contains zero blacklisted drivers loaded in kernel memory. |
| **`HOST-MOD-006`** | `MITRE-T1574.006` | Dynamic Linker Global Preload & Search-Path Integrity | `1.00` | **`CRITICAL`** *(if preload set)* | `/etc/ld.so.preload` absent/empty and `/etc/ld.so.conf.d/*` contains zero relative or `/tmp` paths. |
| **`HOST-MOD-007`** | `KSPP-LSM / ASD-E8` | Mandatory Kernel LSM Stack Enforced (`Landlock` + `Yama` + `AppArmor`) | `1.00` | Standard | Verifies `/sys/kernel/security/lsm` and `/etc/default/grub.d/99-adamant-lsm.cfg` enforce `landlock` and `yama`. |

---

## Pillar 7: Filesystem Mounts, Swap-Off, Permissions & `SUID`/`SGID` Surface (`12.00 pts` · 11 Checks)

| Rule ID | Standard / Ref | Check Name | Pts | Gate | OS Telemetry Inspection & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`HOST-FS-001`** | `CIS-1.1.2` | `/tmp` Mounted with `nosuid,nodev,noexec` | `1.00` | Standard | `/proc/mounts` (or `/etc/fstab`) enforces `nosuid`, `nodev`, `noexec` on `/tmp`. |
| **`HOST-FS-002`** | `CIS-1.1.8` | `/dev/shm` Shared Memory Mounted with `nosuid,nodev,noexec` | `1.00` | Standard | `/dev/shm` enforces `nosuid`, `nodev`, `noexec`. |
| **`HOST-FS-003`** | `CIS-1.1.5` | `/var/tmp` Mounted with `nosuid,nodev,noexec` | `1.00` | Standard | `/var/tmp` enforces `nosuid`, `nodev`, `noexec`. |
| **`HOST-FS-004`** | `KSPP / hidepid` | `/proc` Mounted with `hidepid=invisible` Process-Table Privacy | `1.00` | Standard | `/proc` enforces `hidepid=invisible` or `hidepid=2`. |
| **`HOST-FS-005`** | `CIS-6.1 / CWE-732` | Strict Permissions on `/etc/passwd`, `/etc/group` & `/etc/shadow` | `1.25` | **`CRITICAL`** *(if shadow world-read)* | `passwd`/`group` non-writable (`<= 0644`); `shadow`/`gshadow` `<= 0640` with zero world permissions. |
| **`HOST-FS-006`** | `CWE-250 / GTFOBins` | Zero Unauthorized `SUID`/`SGID` Privilege-Escalation Binaries | `1.25` | **`CRITICAL`** | Zero binaries with `04000`/`02000` bits across `/usr/bin`, `/bin`, `/usr/sbin`, `/sbin`, `/srv`. |
| **`HOST-FS-007`** | `CWE-732` | Zero World-Writable Files in `/srv/<app>` & `/etc/<app>` | `1.25` | **`CRITICAL`** | Application binary and configuration directories contain zero `o+w` (`0002`) files. |
| **`HOST-FS-008`** | `CIS-1.1.21` | Sticky Bit (`1777`) Enforced on World-Writable Temp Directories | `1.00` | Standard | Both `/tmp` and `/var/tmp` enforce sticky bit (`01000`). |
| **`HOST-FS-009`** | `CIS-6.2` | Zero `.rhosts`, `hosts.equiv` or Unprotected Root SSH Private Keys | `1.25` | Standard | Zero `/etc/hosts.equiv`, `.rhosts`, `.shosts`, or unencrypted `/root/.ssh/id_rsa` files. |
| **`HOST-FS-010`** | `CIS-5.4.5` | System Default `UMASK` Hardened (`027` or `077`) | `1.00` | Standard | `/etc/profile.d` or `/etc/login.defs` enforces restrictive `UMASK` `077` or `027`. |
| **`HOST-FS-011`** | `GDPR-Art.32 / CWE-312` | Cleartext Disk Swap Disabled (`/proc/swaps` & `/etc/fstab`) | `1.00` | **`CRITICAL`** *(if swap active)* | Verifies `/proc/swaps` and `/etc/fstab` have zero active cleartext swap partitions/files so AEAD keys never page to disk. |

---

## Pillar 8: Identity Accounts, `PAM`, `sudoers`, `SSH` & System Crypto Floor (`10.00 pts` · 9 Checks)

| Rule ID | Standard / Ref | Check Name | Pts | Gate | OS Telemetry Inspection & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`HOST-AUTH-001`** | `CIS-6.2.5` | Exclusive UID `0` Root Account Integrity | `1.25` | **`CRITICAL`** | `root` is the sole account with `UID == 0` in `/etc/passwd`. |
| **`HOST-AUTH-002`** | `CIS-6.2.1` | Zero Passwordless / Empty-Hash Accounts in `/etc/shadow` | `1.25` | **`CRITICAL`** | Zero accounts have empty password fields in `/etc/shadow` or `/etc/passwd`. |
| **`HOST-AUTH-003`** | `CIS-5.4.2` | Non-Interactive Shells (`nologin`/`false`) on System Accounts | `1.00` | Standard | Every system account (`0 < UID < 1000`) uses `/usr/sbin/nologin` or `/bin/false`. |
| **`HOST-AUTH-004`** | `CWE-269` | Zero Wildcard `NOPASSWD` Privilege Escalation in `/etc/sudoers` | `1.25` | **`CRITICAL`** | `/etc/sudoers` and `/etc/sudoers.d/*` contain zero `NOPASSWD` rules. |
| **`HOST-AUTH-005`** | `CIS-5.3.7` | `PAM` `su` Restricted via `pam_wheel.so` & Core Limits Locked | `1.00` | Standard | `/etc/pam.d/su` requires `pam_wheel.so` and `limits.d` sets `hard core 0`. |
| **`HOST-AUTH-006`** | `CIS-5.2.8` | `SSH` Root Login & Empty Passwords Disabled (or `SSH` Stripped) | `1.25` | **`CRITICAL`** *(if root login yes)* | `openssh-server` stripped, or `PermitRootLogin no` + `PermitEmptyPasswords no`. |
| **`HOST-AUTH-007`** | `CIS-5.2` | `SSH` Password Auth, X11, TCP & Agent Forwarding Disabled | `1.00` | Standard | `openssh-server` stripped, or `PasswordAuthentication no`, forwarding disabled, `MaxAuthTries 3`. |
| **`HOST-AUTH-008`** | `CIS-5.2.13` | `SSH` Strong Modern `KEX`/`AEAD` Cipher Suite Policy | `1.00` | Standard | `openssh-server` stripped, or pinned to `curve25519-sha256` & `chacha20-poly1305` without CBC/SHA1. |
| **`HOST-AUTH-009`** | `CMMC-SC.3.13.11 / FIPS-140-3` | System-Wide Modern TLS 1.3 & `@SECLEVEL=2` Cryptographic Policy Floor | `1.00` | Standard | Verifies `/etc/ssl/openssl.cnf.d/99-adamant-fips-modern.cnf` enforces `MinProtocol = TLSv1.3`, `@SECLEVEL=2`, and `DisableLegacyRenegotiation`. |

---

## Pillar 9: Persistence Elimination, `journald` Logging & `NTP` Integrity (`6.00 pts` · 5 Checks)

| Rule ID | Standard / Ref | Check Name | Pts | Gate | OS Telemetry Inspection & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`HOST-PERSIST-001`** | `MITRE-T1053.003` | Zero User Crontabs or Pipe-to-Shell Cron Persistence Jobs | `1.50` | **`CRITICAL`** | `/var/spool/cron/crontabs` empty and `/etc/cron.*` free of `curl`/`wget`/`/tmp`/pipe-to-shell jobs. |
| **`HOST-PERSIST-002`** | `CIS-2.2` | Attack-Surface & Discovery `systemd` Units Masked to `/dev/null` | `1.25` | Standard | `snapd`, `avahi-daemon`, `cups`, `rpcbind`, `apport`, `bluetooth`, `rsync` symlinked to `/dev/null`. |
| **`HOST-PERSIST-003`** | `MITRE-T1543.002` | Zero World-Writable or `/tmp`-Backed `systemd` Service Units | `1.25` | **`CRITICAL`** | `/etc/systemd/system/*.service` has zero world-writable files or `ExecStart=/tmp/*` paths. |
| **`HOST-PERSIST-004`** | `CIS-4.1` | Persistent Compressed `journald` Audit Logging Active | `1.00` | Standard | `/etc/systemd/journald.conf.d` enforces `Storage=persistent`, `Compress=yes`, `ForwardToSyslog=no`. |
| **`HOST-PERSIST-005`** | `PKI-Clock-Sync` | Monotonic `NTP` Time Synchronization Configured | `1.00` | Standard | `/etc/systemd/timesyncd.conf.d` configures authenticated `NTP=` peers for `60s` PKI anti-replay accuracy. |

---

## Pillar 10: `systemd` Service Kernel Sandbox & cgroup Quota Conformance (`10.00 pts` · 9 Checks)

| Rule ID | Standard / Ref | Check Name | Pts | Gate | OS Telemetry Inspection & Pass Criterion |
| :--- | :--- | :--- | :-: | :-: | :--- |
| **`HOST-SVC-001`** | `Adamant-Supervisor` | Workload Supervised by `adamant-capsule` in Dedicated `systemd` Unit | `1.25` | Standard | `<app>.service` wraps workload via `adamant-capsule run --manifest ... --read-only-dir ...`. |
| **`HOST-SVC-002`** | `systemd-security` | Ephemeral `DynamicUser`, `NoNewPrivileges` & `UMask=0077` | `1.25` | Standard | Enforces `DynamicUser=yes`, `NoNewPrivileges=yes`, `RestrictSUIDSGID=yes`, and `UMask=0077`. |
| **`HOST-SVC-003`** | `systemd-security` | Read-Only RootFS, Home, Tmp & Device Namespace Isolation | `1.25` | Standard | Enforces `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`. |
| **`HOST-SVC-004`** | `systemd-security` | Kernel Tunables, Modules, Logs, Cgroups & `/proc` Visibility Lockdown | `1.25` | Standard | Enforces `ProtectKernel*`, `ProtectControlGroups=yes`, `ProtectProc=invisible`, `ProcSubset=pid`. |
| **`HOST-SVC-005`** | `capabilities(7)` | Empty `CapabilityBoundingSet` & `AmbientCapabilities` | `1.00` | Standard | Both `CapabilityBoundingSet=` and `AmbientCapabilities=` are strictly empty. |
| **`HOST-SVC-006`** | `seccomp(2)` | Seccomp `SystemCallFilter` Allowlist & Native Architecture Lock | `1.00` | Standard | Enforces `SystemCallFilter=@system-service`, `~@privileged`, `SystemCallArchitectures=native`, `LockPersonality=yes`. |
| **`HOST-SVC-007`** | `socket(2)` | Socket Address-Family & Realtime Scheduler Restriction | `1.00` | Standard | Enforces `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6` and `RestrictRealtime=yes`. |
| **`HOST-SVC-008`** | `W^X-Memory` | Memory Write-XOR-Execute (`MemoryDenyWriteExecute`) Enforcement | `1.00` | Standard | Enforces `MemoryDenyWriteExecute=yes` on native/Python workloads (or capsule JIT isolation). |
| **`HOST-SVC-009`** | `NIST-800-190 / cgroups-v2` | `systemd` cgroup v2 Memory, Swap-Zero, PID & File-Size Quotas | `1.00` | Standard | Verifies workload `systemd` unit enforces `MemoryMax=`, `MemorySwapMax=0`, `TasksMax=`, `LimitCORE=0`, and `LimitFSIZE=`. |
