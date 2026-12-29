use adamant_scaffold::{
    BrokerBackend, NoSqlBackend, ScaffoldFeature, ScaffoldLanguage, ScaffoldOptions,
    ScaffoldPreset, SqlBackend, generate_project_with_options, verify_project_source,
};
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Debug, Parser)]
#[command(
    name = "adamant-scaffold",
    about = "Prescriptive Secure-by-Design Greenfield API Boilerplate Generator & Conformance Verifier (8 Modern Languages)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Generate a prescriptive zero-compromise greenfield API project across 8 modern languages with configurable feature modules
    New {
        #[arg(short, long, value_enum)]
        lang: ScaffoldLanguage,
        #[arg(short, long)]
        name: String,
        #[arg(short, long)]
        out: PathBuf,
        /// Architecture preset (minimal, reactive-api, enterprise-full)
        #[arg(long, value_enum, default_value_t = ScaffoldPreset::Minimal)]
        preset: ScaffoldPreset,
        /// Comma-separated additional feature modules to enable on top of `--preset`
        #[arg(long, value_enum, value_delimiter = ',')]
        features: Vec<ScaffoldFeature>,
        /// Normalized ACID SQL backend (sqlite, postgres, or mariadb via ParameterizedSql)
        #[arg(long, value_enum, default_value_t = SqlBackend::Sqlite)]
        sql: SqlBackend,
        /// Reactive event broker backend (none, in-memory, nats-jetstream, redis-streams, rabbitmq, kafka, rethinkdb-changefeeds)
        #[arg(long, value_enum, default_value_t = BrokerBackend::None)]
        broker: BrokerBackend,
        /// Typed tenant-partitioned NoSQL KV/document projection backend (none, redis-kv, dynamodb-doc, rethinkdb)
        #[arg(long, value_enum, default_value_t = NoSqlBackend::None)]
        nosql: NoSqlBackend,
        #[arg(long)]
        workspace_root: Option<PathBuf>,
    },

    /// Verify a project strictly adheres to all prescriptive secure-by-design source & contract rules
    VerifySource {
        #[arg(short, long)]
        dir: PathBuf,
    },
}

fn main() -> anyhow::Result<ExitCode> {
    let cli = Cli::parse();

    match cli.command {
        Commands::New {
            lang,
            name,
            out,
            preset,
            features,
            sql,
            broker,
            nosql,
            workspace_root,
        } => {
            let opts = ScaffoldOptions {
                preset,
                features,
                sql,
                broker,
                nosql,
            };
            let resolved = opts.resolve();
            let created = generate_project_with_options(
                lang,
                &name,
                &out,
                workspace_root.as_deref(),
                &opts,
            )?;
            println!(
                "Generated prescriptive {} project '{}' at {}",
                lang.label(),
                name,
                created.project_dir.display()
            );
            println!("  - Preset   : {}", resolved.preset.label());
            println!(
                "  - Backends : sql={}, broker={}, nosql={}",
                resolved.sql.label(),
                resolved.broker.label(),
                resolved.nosql.label()
            );
            let feat_labels: Vec<&str> = resolved.features.iter().map(|f| f.label()).collect();
            println!(
                "  - Features : {}",
                if feat_labels.is_empty() {
                    "core (PKI + AEAD + Closed-REST + Parameterized-SQL)".to_string()
                } else {
                    format!("core + {}", feat_labels.join(", "))
                }
            );
            println!(
                "  - Contract : {}/adamant.toml + openapi.json",
                created.project_dir.display()
            );
            println!("  - Server ID: {}", created.manifest.crypto.server_key_id);
            Ok(ExitCode::SUCCESS)
        }

        Commands::VerifySource { dir } => {
            let violations = verify_project_source(&dir)?;
            if violations.is_empty() {
                println!(
                    "[VERIFY-OK] {} conforms to all prescriptive secure-by-design rules.",
                    dir.display()
                );
                Ok(ExitCode::SUCCESS)
            } else {
                eprintln!(
                    "[VERIFY-FAIL] {} violation(s) detected in {}:",
                    violations.len(),
                    dir.display()
                );
                for v in violations {
                    eprintln!("  - [{}] {}:{}: {}", v.rule_id, v.file, v.line, v.message);
                }
                Ok(ExitCode::from(1))
            }
        }
    }
}
