use adamant_protocol::RuntimePreset;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DpkgPackage {
    pub name: String,
    pub version: String,
    pub essential: bool,
    pub protected: bool,
    pub installed: bool,
    pub depends: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PurgePlan {
    pub seed_keep_packages: BTreeSet<String>,
    pub transitive_keep_closure: BTreeSet<String>,
    pub purge_packages: BTreeSet<String>,
}

/// Parses Debian/Ubuntu `/var/lib/dpkg/status` paragraphs in pure Rust.
pub fn parse_dpkg_status(raw: &str) -> BTreeMap<String, DpkgPackage> {
    let mut map = BTreeMap::new();

    for stanza in raw.split("\n\n") {
        if stanza.trim().is_empty() {
            continue;
        }
        let mut name = String::new();
        let mut version = String::new();
        let mut essential = false;
        let mut protected = false;
        let mut installed = false;
        let mut dep_fields = Vec::new();

        for line in stanza.lines() {
            if line.starts_with(' ') || line.starts_with('\t') {
                continue;
            }
            let Some((k, v)) = line.split_once(':') else {
                continue;
            };
            let val = v.trim();
            match k.trim() {
                "Package" => name = val.to_string(),
                "Version" => version = val.to_string(),
                "Essential" => essential = val.eq_ignore_ascii_case("yes"),
                "Protected" => protected = val.eq_ignore_ascii_case("yes"),
                "Status" => installed = val.split_whitespace().last() == Some("installed"),
                "Depends" | "Pre-Depends" => dep_fields.push(val.to_string()),
                _ => {}
            }
        }

        if name.is_empty() || !installed {
            continue;
        }

        let mut depends = Vec::new();
        for field in dep_fields {
            for group in field.split(',') {
                // For OR-alternatives `pkgA | pkgB`, record all present alternatives or primary
                for alt in group.split('|') {
                    let pkg_token = alt
                        .trim()
                        .split(|c: char| c.is_whitespace() || c == '(' || c == ':')
                        .next()
                        .unwrap_or("")
                        .trim();
                    if !pkg_token.is_empty() {
                        depends.push(pkg_token.to_string());
                    }
                }
            }
        }

        map.insert(
            name.clone(),
            DpkgPackage {
                name,
                version,
                essential,
                protected,
                installed,
                depends,
            },
        );
    }

    map
}

/// Returns the untouchable minimal Ubuntu boot/network/firewall seed packages PLUS
/// ONLY the runtime packages required by `RuntimePreset`.
pub fn required_seed_packages(
    installed: &BTreeMap<String, DpkgPackage>,
    runtime: RuntimePreset,
    allow_ssh: bool,
    extra_packages: &[String],
) -> BTreeSet<String> {
    let mut seeds = BTreeSet::new();

    // 1. Always preserve Debian/Ubuntu Essential & Protected boot packages + running kernel images
    for pkg in installed.values() {
        if pkg.essential
            || pkg.protected
            || pkg.name.starts_with("linux-image-")
            || pkg.name.starts_with("linux-modules-")
            || pkg.name.starts_with("systemd")
        {
            seeds.insert(pkg.name.clone());
        }
    }

    // 2. Core minimal boot, networking, TLS root certs & nftables firewall
    for base in [
        "base-files",
        "libc6",
        "libgcc-s1",
        "systemd",
        "systemd-sysv",
        "udev",
        "netplan.io",
        "nftables",
        "ca-certificates",
        "dbus",
        "iproute2",
    ] {
        if installed.contains_key(base) {
            seeds.insert(base.into());
        }
    }

    // 3. Conditional SSH remote management (omitted for headless immutable appliances)
    if allow_ssh && installed.contains_key("openssh-server") {
        seeds.insert("openssh-server".into());
    }

    // 4. App-specific runtime packages (deliberately excluding npm, pip, gcc, jdk, curl, wget!)
    match runtime {
        RuntimePreset::StaticNative => {
            // Static Rust musl or GraalVM Native binary requires ZERO extra runtime packages.
        }
        RuntimePreset::Nodejs => {
            for p in ["nodejs", "libstdc++6"] {
                if installed.contains_key(p) {
                    seeds.insert(p.into());
                }
            }
        }
        RuntimePreset::Python => {
            for p in ["python3", "python3-minimal", "libpython3-stdlib"] {
                if installed.contains_key(p) {
                    seeds.insert(p.into());
                }
            }
        }
        RuntimePreset::Jvm => {
            // Prescriptive deployment ships a CI-built `jlink` runtime directory (zero apt JDK/JRE bloat);
            // keep zlib1g / libc6 only.
            if installed.contains_key("zlib1g") {
                seeds.insert("zlib1g".into());
            }
        }
        RuntimePreset::Php => {
            for p in ["php-cli", "php-sqlite3", "php-pgsql"] {
                if installed.contains_key(p) {
                    seeds.insert(p.into());
                }
            }
        }
        RuntimePreset::Ruby => {
            for p in ["ruby", "libruby"] {
                if installed.contains_key(p) {
                    seeds.insert(p.into());
                }
            }
        }
        RuntimePreset::Beam => {
            for p in ["erlang-base", "erlang-crypto", "elixir"] {
                if installed.contains_key(p) {
                    seeds.insert(p.into());
                }
            }
        }
    }

    for extra in extra_packages {
        if installed.contains_key(extra.as_str()) {
            seeds.insert(extra.clone());
        }
    }

    seeds
}

/// Computes the transitive `Depends` / `Pre-Depends` BFS closure from the minimal seed set,
/// placing every non-essential installed package outside that closure into `purge_packages`.
pub fn compute_ubuntu_purge_plan(
    installed: &BTreeMap<String, DpkgPackage>,
    runtime: RuntimePreset,
    allow_ssh: bool,
    extra_packages: &[String],
) -> PurgePlan {
    let seeds = required_seed_packages(installed, runtime, allow_ssh, extra_packages);
    let mut keep_closure = seeds.clone();
    let mut queue: VecDeque<String> = seeds.iter().cloned().collect();

    while let Some(pkg_name) = queue.pop_front() {
        if let Some(pkg) = installed.get(&pkg_name) {
            for dep in &pkg.depends {
                if installed.contains_key(dep) && keep_closure.insert(dep.clone()) {
                    queue.push_back(dep.clone());
                }
            }
        }
    }

    let purge_packages: BTreeSet<String> = installed
        .keys()
        .filter(|name| !keep_closure.contains(*name))
        .cloned()
        .collect();

    PurgePlan {
        seed_keep_packages: seeds,
        transitive_keep_closure: keep_closure,
        purge_packages,
    }
}
