#![forbid(unsafe_code)]

pub mod dpkg;
pub mod provisioner;

pub use dpkg::{DpkgPackage, PurgePlan, compute_ubuntu_purge_plan, parse_dpkg_status};
pub use provisioner::{HardeningOptions, HardeningPlan, apply_hardening_to_rootfs, build_hardening_plan};
