#![forbid(unsafe_code)]

pub mod templates;
pub mod verifier;

pub use templates::{
    BrokerBackend, NoSqlBackend, ResolvedScaffoldConfig, ScaffoldFeature, ScaffoldLanguage,
    ScaffoldMetadata, ScaffoldOptions, ScaffoldOutput, ScaffoldPreset, SqlBackend,
    generate_project, generate_project_with_options,
};
pub use verifier::{SourceViolation, verify_project_source};
