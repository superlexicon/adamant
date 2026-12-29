#![forbid(unsafe_code)]

pub mod fixtures;
pub mod flawed_api;
pub mod gold_api;
pub mod terrible_sqlite_api;
pub mod traditional_sqlite_api;

use anyhow::Context;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Resolves a workspace binary (`adamant-capsule`, `adamant-rogue-sim`, etc.) across both traditional
/// Cargo (`target/<profile>/deps/<test>`) and Cargo 1.101+ build-dir (`target/<profile>/build/<pkg>/<hash>/out/<test>`)
/// layouts, building it from the workspace root `Cargo.toml` if not yet compiled.
pub fn locate_workspace_binary(bin_name: &str) -> anyhow::Result<PathBuf> {
    let exe = std::env::current_exe().context("resolve current_exe")?;
    for anc in exe.ancestors().skip(1) {
        let candidate = anc.join(bin_name);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }

    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .context("resolve workspace root from CARGO_MANIFEST_DIR")?;
    let debug_candidate = workspace_root.join("target").join("debug").join(bin_name);
    if debug_candidate.is_file() {
        return Ok(debug_candidate);
    }

    let workspace_manifest = workspace_root.join("Cargo.toml");
    let status = Command::new("cargo")
        .arg("build")
        .arg("--manifest-path")
        .arg(&workspace_manifest)
        .arg("--bin")
        .arg(bin_name)
        .status()
        .with_context(|| format!("failed invoking cargo build --bin {bin_name}"))?;
    anyhow::ensure!(status.success(), "cargo build --bin {bin_name} failed with {status}");

    for anc in exe.ancestors().skip(1) {
        let candidate = anc.join(bin_name);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    if debug_candidate.is_file() {
        return Ok(debug_candidate);
    }
    anyhow::bail!("could not locate built workspace binary '{bin_name}'")
}
