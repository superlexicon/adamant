use crate::templates::{ScaffoldLanguage, ScaffoldMetadata};
use adamant_protocol::{OpenApiSpec, SecurityManifest};
use anyhow::Context;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceViolation {
    pub rule_id: String,
    pub file: String,
    pub line: usize,
    pub message: String,
}

/// Audits a generated application's manifest, OpenAPI contract, and source files across all 8
/// modern greenfield languages to guarantee developers have not deviated from the single
/// prescriptive secure-by-design architecture.
pub fn verify_project_source(project_dir: &Path) -> anyhow::Result<Vec<SourceViolation>> {
    let mut violations = Vec::new();

    let meta_path = project_dir.join(".adamant-scaffold.toml");
    let meta: ScaffoldMetadata = toml::from_str(
        &std::fs::read_to_string(&meta_path)
            .with_context(|| format!("missing {}", meta_path.display()))?,
    )?;

    // 1. Verify manifest cryptographic posture has not been downgraded
    let manifest_path = project_dir.join("adamant.toml");
    let manifest = SecurityManifest::from_file(&manifest_path)?;
    if !manifest.crypto.require_pki_request_signing
        || !manifest.crypto.require_nonce_anti_replay
        || !manifest.crypto.require_server_response_signing
        || !manifest.crypto.require_payload_encryption
    {
        violations.push(SourceViolation {
            rule_id: "PRE-CRYPTO-DOWNGRADE".into(),
            file: "adamant.toml".into(),
            line: 1,
            message: "Disabling PKI request/response signing, nonce anti-replay, or payload encryption is prohibited".into(),
        });
    }

    // 1b. Enforce closed REST + AEAD-encrypted reactive streams over ad-hoc runtime GraphQL
    if manifest
        .rbac
        .routes
        .iter()
        .any(|r| r.path.to_ascii_lowercase().contains("graphql"))
    {
        violations.push(SourceViolation {
            rule_id: "PRE-NO-GRAPHQL".into(),
            file: "adamant.toml".into(),
            line: 1,
            message: "Ad-hoc runtime GraphQL endpoints are prohibited; use closed-OpenAPI REST + AEAD-encrypted /v1/events/stream".into(),
        });
    }

    // 2. Verify OpenAPI spec remains strictly closed and bounded (and zero GraphQL paths)
    let openapi_path = project_dir.join(&manifest.app.openapi_path);
    let openapi = OpenApiSpec::from_file(&openapi_path)?;
    if openapi
        .raw
        .get("paths")
        .and_then(|p| p.as_object())
        .is_some_and(|m| m.keys().any(|k| k.to_ascii_lowercase().contains("graphql")))
    {
        violations.push(SourceViolation {
            rule_id: "PRE-NO-GRAPHQL".into(),
            file: manifest.app.openapi_path.clone(),
            line: 1,
            message: "Ad-hoc runtime GraphQL paths are prohibited in openapi.json".into(),
        });
    }
    for f in openapi.audit_static_contract() {
        violations.push(SourceViolation {
            rule_id: f.code,
            file: manifest.app.openapi_path.clone(),
            line: 1,
            message: format!("{}: {}", f.path, f.message),
        });
    }

    // 2b. Verify cryptographic OpenAPI SHA-256 provenance pin in adamant.toml (SLSA / NIST SSDF / EU CRA)
    let actual_oas_sha = openapi.canonical_sha256();
    match manifest.app.openapi_sha256.as_deref() {
        Some(pinned) if pinned.eq_ignore_ascii_case(&actual_oas_sha) => {}
        _ => {
            violations.push(SourceViolation {
                rule_id: "PRE-OPENAPI-PROVENANCE-HASH".into(),
                file: "adamant.toml".into(),
                line: 1,
                message: "adamant.toml [app.openapi_sha256] must match canonical SHA-256 of openapi.json".into(),
            });
        }
    }

    // 2c. Verify SPDX-2.3 SBOM presence & zero floating wildcard dependencies (EU CRA Part II / PCI-SSF)
    let sbom_path = project_dir.join("sbom.spdx.json");
    let sbom_valid = std::fs::read_to_string(&sbom_path)
        .ok()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        .is_some_and(|v| v.get("spdxVersion").and_then(|x| x.as_str()) == Some("SPDX-2.3"));
    if !sbom_valid {
        violations.push(SourceViolation {
            rule_id: "PRE-SBOM-REQUIRED".into(),
            file: "sbom.spdx.json".into(),
            line: 1,
            message: "Project must include a valid SPDX-2.3 sbom.spdx.json Software Bill of Materials".into(),
        });
    }

    for dep_file in [
        "Cargo.toml",
        "package.json",
        "requirements.txt",
        "pom.xml",
        "build.gradle.kts",
        "mix.exs",
    ] {
        let p = project_dir.join(dep_file);
        if p.exists()
            && let Ok(txt) = std::fs::read_to_string(&p)
        {
            scan_banned_patterns(
                project_dir,
                &p,
                &txt,
                &[(
                    "PRE-NO-FLOATING-DEPS",
                    r#"version\s*=\s*"\*"|":\s*"(\*|latest)"|<version>\s*(LATEST|RELEASE|\*)\s*</version>"#,
                    "Floating wildcard ('*' / 'latest') dependencies violate SLSA / NIST SSDF supply-chain pinning",
                )],
                &mut violations,
            );
        }
    }

    // 3. Verify .gitignore protects server-secrets.toml
    let gitignore = std::fs::read_to_string(project_dir.join(".gitignore")).unwrap_or_default();
    if !gitignore.contains("server-secrets.toml") {
        violations.push(SourceViolation {
            rule_id: "PRE-SECRET-GITIGNORE".into(),
            file: ".gitignore".into(),
            line: 1,
            message: ".gitignore must exclude server-secrets.toml".into(),
        });
    }

    // 4. Cross-language NoSQL / Redis / AMQP wire-safety scan
    let mut all_src_files = Vec::new();
    for ext in ["rs", "ts", "py", "java", "go", "cs", "kt", "ex", "exs"] {
        collect_files_with_ext(&project_dir.join("src"), ext, &mut all_src_files)?;
        collect_files_with_ext(&project_dir.join("lib"), ext, &mut all_src_files)?;
    }
    let cross_lang_banned = [
        (
            "REQL-NO-JS-HTTP",
            r"\br\.(js|http)\s*\(",
            "RethinkDB r.js() (server-side V8 RCE) and r.http() (database-side SSRF) are strictly prohibited",
        ),
        (
            "REDIS-NO-EVAL-REPLICA",
            r"(?i)\b(evalsha|replicaof|slaveof|flushall)\b",
            "Redis Lua scripting (EVALSHA), rogue replication (REPLICAOF/SLAVEOF), and FLUSHALL are strictly prohibited",
        ),
        (
            "AMQP-NO-TOPOLOGY-DELETE",
            r"\b(queue_delete|exchange_delete|queueDelete|exchangeDelete)\b",
            "Destructive RabbitMQ queue/exchange deletion calls are strictly prohibited in application code",
        ),
    ];
    for f in &all_src_files {
        if let Ok(content) = std::fs::read_to_string(f) {
            scan_banned_patterns(project_dir, f, &content, &cross_lang_banned, &mut violations);
        }
    }

    // 5. Language-specific prescriptive source & AST rules across all 8 modern greenfield languages
    match meta.language {
        ScaffoldLanguage::Rust => verify_rust_sources(project_dir, &mut violations)?,
        ScaffoldLanguage::Typescript => verify_ts_sources(project_dir, &mut violations)?,
        ScaffoldLanguage::Python => verify_python_sources(project_dir, &mut violations)?,
        ScaffoldLanguage::JavaQuarkus => verify_quarkus_sources(project_dir, &mut violations)?,
        ScaffoldLanguage::Go => verify_go_sources(project_dir, &mut violations)?,
        ScaffoldLanguage::CsharpDotnet => verify_csharp_sources(project_dir, &mut violations)?,
        ScaffoldLanguage::Kotlin => verify_kotlin_sources(project_dir, &mut violations)?,
        ScaffoldLanguage::Elixir => verify_elixir_sources(project_dir, &mut violations)?,
    }

    Ok(violations)
}

fn collect_files_with_ext(dir: &Path, ext: &str, out: &mut Vec<PathBuf>) -> anyhow::Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let p = entry.path();
        if p.is_dir() {
            collect_files_with_ext(&p, ext, out)?;
        } else if p.extension().and_then(|e| e.to_str()) == Some(ext) {
            out.push(p);
        }
    }
    Ok(())
}

fn rel_path_str(project_dir: &Path, file: &Path) -> String {
    file.strip_prefix(project_dir)
        .unwrap_or(file)
        .to_string_lossy()
        .to_string()
}

fn scan_banned_patterns(
    project_dir: &Path,
    file: &Path,
    content: &str,
    rules: &[(&str, &str, &str)],
    violations: &mut Vec<SourceViolation>,
) {
    let rel = rel_path_str(project_dir, file);

    for (idx, line) in content.lines().enumerate() {
        for (rule_id, pat, msg) in rules {
            if let Ok(re) = Regex::new(pat)
                && re.is_match(line)
            {
                violations.push(SourceViolation {
                    rule_id: (*rule_id).into(),
                    file: rel.clone(),
                    line: idx + 1,
                    message: (*msg).into(),
                });
            }
        }
    }
}

fn verify_rust_sources(
    project_dir: &Path,
    violations: &mut Vec<SourceViolation>,
) -> anyhow::Result<()> {
    let mut files = Vec::new();
    collect_files_with_ext(&project_dir.join("src"), "rs", &mut files)?;

    let main_rs = project_dir.join("src/main.rs");
    let main_content = std::fs::read_to_string(&main_rs).unwrap_or_default();
    if !main_content.contains("#![forbid(unsafe_code)]") {
        violations.push(SourceViolation {
            rule_id: "RS-FORBID-UNSAFE".into(),
            file: "src/main.rs".into(),
            line: 1,
            message: "Crate root must declare #![forbid(unsafe_code)]".into(),
        });
    }
    if !main_content.contains("SecureRouter::new(") {
        violations.push(SourceViolation {
            rule_id: "RS-SECURE-ROUTER".into(),
            file: "src/main.rs".into(),
            line: 1,
            message: "Routes must be registered exclusively via adamant_web_core::SecureRouter"
                .into(),
        });
    }

    let banned = [
        ("RS-NO-UNSAFE", r"\bunsafe\s*\{", "unsafe blocks are forbidden"),
        ("RS-NO-UNWRAP", r"\.unwrap\s*\(", ".unwrap() is forbidden in application source"),
        ("RS-NO-RAW-AXUM", r"axum::Router::new\s*\(", "Direct axum::Router bypasses SecureRouter PKI/RBAC enforcement"),
        ("RS-NO-PERMISSIVE-CORS", r"CorsLayer::permissive", "Permissive CORS is forbidden"),
        ("RS-NO-FORMAT-SQL", r#"format!\s*\(\s*"(?i)\s*(SELECT|INSERT|UPDATE|DELETE)"#, "String-formatted SQL is forbidden; use ParameterizedSql::prepare"),
    ];

    for f in files {
        let content = std::fs::read_to_string(&f)?;
        scan_banned_patterns(project_dir, &f, &content, &banned, violations);
    }
    Ok(())
}

fn verify_ts_sources(
    project_dir: &Path,
    violations: &mut Vec<SourceViolation>,
) -> anyhow::Result<()> {
    let mut files = Vec::new();
    collect_files_with_ext(&project_dir.join("src"), "ts", &mut files)?;

    let common_banned = [
        ("TS-NO-EVAL", r"\beval\s*\(|new\s+Function\s*\(", "Dynamic code evaluation is forbidden"),
        ("TS-NO-CHILD-PROC", r#"node:child_process|["']child_process["']"#, "Subprocess spawning is forbidden"),
        ("TS-NO-TEMPLATE-SQL", r"`\s*(?i)(SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{", "Template-literal SQL interpolation is forbidden"),
        ("TS-NO-WILDCARD-CORS", r#"access-control-allow-origin["']?\s*,\s*["']\*"#, "Wildcard CORS is forbidden"),
    ];

    let app_only_banned = [(
        "TS-NO-ANY",
        r":\s*any\b|\bas\s+any\b",
        "Explicit 'any' type weakens closed DTO guarantees",
    )];

    for f in files {
        let content = std::fs::read_to_string(&f)?;
        scan_banned_patterns(project_dir, &f, &content, &common_banned, violations);
        if f.file_name().and_then(|n| n.to_str()) != Some("sec_framework.ts") {
            scan_banned_patterns(project_dir, &f, &content, &app_only_banned, violations);
        }
    }
    Ok(())
}

fn verify_python_sources(
    project_dir: &Path,
    violations: &mut Vec<SourceViolation>,
) -> anyhow::Result<()> {
    let mut files = Vec::new();
    collect_files_with_ext(&project_dir.join("src"), "py", &mut files)?;

    let banned = [
        ("PY-NO-SUBPROCESS", r"\b(import\s+subprocess|from\s+subprocess|os\.system\s*\()", "OS shell/subprocess calls are forbidden"),
        ("PY-NO-PICKLE", r"\b(import\s+pickle|from\s+pickle)", "Unsafe pickle deserialization is forbidden"),
        ("PY-NO-EVAL", r"\b(eval|exec)\s*\(", "Dynamic eval/exec is forbidden"),
        ("PY-NO-FSTRING-SQL", r#"f["']\s*(?i)(SELECT|INSERT|UPDATE|DELETE)\b"#, "f-string SQL interpolation is forbidden"),
    ];

    for f in files {
        let content = std::fs::read_to_string(&f)?;
        scan_banned_patterns(project_dir, &f, &content, &banned, violations);
    }

    let ast_script = project_dir.join("audit_codebase_ast.py");
    if ast_script.exists()
        && let Ok(out) = Command::new("python3").arg(&ast_script).output()
        && !out.status.success()
    {
        let stderr = String::from_utf8_lossy(&out.stderr);
        for line in stderr.lines() {
            violations.push(SourceViolation {
                rule_id: "PY-AST-GATE".into(),
                file: "src/server.py".into(),
                line: 1,
                message: line.to_string(),
            });
        }
    }

    Ok(())
}

fn verify_quarkus_sources(
    project_dir: &Path,
    violations: &mut Vec<SourceViolation>,
) -> anyhow::Result<()> {
    let mut files = Vec::new();
    collect_files_with_ext(&project_dir.join("src/main/java"), "java", &mut files)?;

    let arch_test =
        project_dir.join("src/test/java/com/adamant/app/ZeroCompromiseArchitectureTest.java");
    if !arch_test.exists() {
        violations.push(SourceViolation {
            rule_id: "JV-ARCHUNIT-REQUIRED".into(),
            file: "src/test/java".into(),
            line: 1,
            message: "ZeroCompromiseArchitectureTest.java ArchUnit gate cannot be deleted".into(),
        });
    }

    let banned = [
        ("JV-NO-PERMIT-ALL", r"@PermitAll\b", "@PermitAll is forbidden; every endpoint requires @RequirePkiScope"),
        ("JV-NO-RAW-STATEMENT", r"\bjava\.sql\.Statement\b|\.createStatement\s*\(", "Raw JDBC Statement is forbidden; use parameterized queries"),
        ("JV-NO-RUNTIME-EXEC", r"Runtime\.getRuntime\(\)\.exec|new\s+ProcessBuilder", "OS subprocess execution is forbidden"),
    ];

    for f in files {
        let content = std::fs::read_to_string(&f)?;
        scan_banned_patterns(project_dir, &f, &content, &banned, violations);
    }

    Ok(())
}

fn verify_go_sources(
    project_dir: &Path,
    violations: &mut Vec<SourceViolation>,
) -> anyhow::Result<()> {
    let mut files = Vec::new();
    collect_files_with_ext(project_dir, "go", &mut files)?;

    let main_go = project_dir.join("cmd/server/main.go");
    let main_content = std::fs::read_to_string(&main_go).unwrap_or_default();
    if !main_content.contains("app.SecureRoute(") {
        violations.push(SourceViolation {
            rule_id: "GO-SECURE-ROUTER".into(),
            file: "cmd/server/main.go".into(),
            line: 1,
            message: "Go routes must be registered exclusively via SecureGoApp.SecureRoute".into(),
        });
    }

    let banned = [
        ("GO-NO-UNSAFE", r#""unsafe""#, "Go unsafe pointer package is forbidden"),
        ("GO-NO-OS-EXEC", r#""os/exec"|syscall\.Exec\s*\("#, "OS subprocess execution is forbidden"),
        ("GO-NO-SPRINTF-SQL", r#"fmt\.Sprintf\s*\(\s*"(?i)\s*(SELECT|INSERT|UPDATE|DELETE)"#, "fmt.Sprintf SQL interpolation is forbidden; use PrepareSql"),
        ("GO-NO-RAW-HTTP-MUX", r"http\.HandleFunc\s*\(|http\.DefaultServeMux", "Raw http.HandleFunc / DefaultServeMux bypasses SecureGoApp RBAC"),
    ];

    for f in files {
        let content = std::fs::read_to_string(&f)?;
        scan_banned_patterns(project_dir, &f, &content, &banned, violations);
    }
    Ok(())
}

fn verify_csharp_sources(
    project_dir: &Path,
    violations: &mut Vec<SourceViolation>,
) -> anyhow::Result<()> {
    let mut csproj_files = Vec::new();
    collect_files_with_ext(project_dir, "csproj", &mut csproj_files)?;
    let csproj_ok = csproj_files.iter().any(|p| {
        let txt = std::fs::read_to_string(p).unwrap_or_default();
        txt.contains("<AllowUnsafeBlocks>false</AllowUnsafeBlocks>")
            && txt.contains("<PublishAot>true</PublishAot>")
    });
    if !csproj_ok {
        violations.push(SourceViolation {
            rule_id: "CS-AOT-SAFE-CSPROJ".into(),
            file: "*.csproj".into(),
            line: 1,
            message: ".csproj must enforce <AllowUnsafeBlocks>false</AllowUnsafeBlocks> and <PublishAot>true</PublishAot>".into(),
        });
    }

    let mut files = Vec::new();
    collect_files_with_ext(&project_dir.join("src"), "cs", &mut files)?;

    let banned = [
        ("CS-NO-UNSAFE", r"\bunsafe\s+(class|struct|void|static|\{)", "C# unsafe blocks are forbidden"),
        ("CS-NO-PROCESS-START", r"\bProcess\.Start\s*\(", "OS subprocess execution is forbidden"),
        ("CS-NO-ALLOW-ANONYMOUS", r"\[AllowAnonymous\]|\.AllowAnonymous\s*\(", "AllowAnonymous bypasses PKI RBAC scope enforcement"),
        ("CS-NO-INTERPOLATED-SQL", r#"\$"(?i)\s*(SELECT|INSERT|UPDATE|DELETE)\b"#, "C# interpolated SQL strings are forbidden; use ParameterizedSql.Prepare"),
    ];

    for f in files {
        let content = std::fs::read_to_string(&f)?;
        scan_banned_patterns(project_dir, &f, &content, &banned, violations);
    }
    Ok(())
}

fn verify_kotlin_sources(
    project_dir: &Path,
    violations: &mut Vec<SourceViolation>,
) -> anyhow::Result<()> {
    let arch_test =
        project_dir.join("src/test/kotlin/com/adamant/app/ZeroCompromiseArchitectureTest.kt");
    if !arch_test.exists() {
        violations.push(SourceViolation {
            rule_id: "KT-ARCHUNIT-REQUIRED".into(),
            file: "src/test/kotlin".into(),
            line: 1,
            message: "ZeroCompromiseArchitectureTest.kt ArchUnit gate cannot be deleted".into(),
        });
    }

    let fw =
        std::fs::read_to_string(project_dir.join("src/main/kotlin/com/adamant/app/SecFramework.kt"))
            .unwrap_or_default();
    if !fw.contains("ignoreUnknownKeys = false") {
        violations.push(SourceViolation {
            rule_id: "KT-CLOSED-JSON".into(),
            file: "src/main/kotlin/com/adamant/app/SecFramework.kt".into(),
            line: 1,
            message: "Kotlinx Json serializer must enforce ignoreUnknownKeys = false".into(),
        });
    }

    let mut files = Vec::new();
    collect_files_with_ext(&project_dir.join("src/main/kotlin"), "kt", &mut files)?;

    let banned = [
        ("KT-NO-RAW-STATEMENT", r"\bjava\.sql\.Statement\b|\.createStatement\s*\(", "Raw JDBC Statement is forbidden"),
        ("KT-NO-PROCESS-EXEC", r"Runtime\.getRuntime\(\)\.exec|ProcessBuilder\s*\(", "OS subprocess execution is forbidden"),
        ("KT-NO-TEMPLATE-SQL", r#""(?i)\s*(SELECT|INSERT|UPDATE|DELETE)\b[^"]*\$[A-Za-z_\{]"#, "Kotlin string-template SQL interpolation is forbidden"),
    ];

    for f in files {
        let content = std::fs::read_to_string(&f)?;
        scan_banned_patterns(project_dir, &f, &content, &banned, violations);
    }
    Ok(())
}

fn verify_elixir_sources(
    project_dir: &Path,
    violations: &mut Vec<SourceViolation>,
) -> anyhow::Result<()> {
    let server_ex = project_dir.join("lib/adamant_app/server.ex");
    let server_content = std::fs::read_to_string(&server_ex).unwrap_or_default();
    if !server_content.contains("use AdamantApp.SecureRouter") {
        violations.push(SourceViolation {
            rule_id: "EX-SECURE-ROUTER".into(),
            file: "lib/adamant_app/server.ex".into(),
            line: 1,
            message: "Elixir server must compile routes exclusively via 'use AdamantApp.SecureRouter'".into(),
        });
    }

    let mut files = Vec::new();
    collect_files_with_ext(&project_dir.join("lib"), "ex", &mut files)?;

    let banned = [
        ("EX-NO-OS-CMD", r"(:os\.cmd|System\.cmd|Port\.open)\s*\(", "BEAM OS shell/subprocess spawning is forbidden"),
        ("EX-NO-CODE-EVAL", r"Code\.eval_(string|quoted)\s*\(", "Dynamic Elixir Code.eval_* is forbidden"),
        ("EX-NO-UNSAFE-ETF", r":erlang\.binary_to_term\s*\([^,\)]+\)", "Untrusted binary_to_term without [:safe] atom guard is forbidden"),
        ("EX-NO-INTERPOLATED-SQL", r#""(?i)\s*(SELECT|INSERT|UPDATE|DELETE)\b[^"]*#\{"#, "Elixir binary-interpolated SQL is forbidden"),
    ];

    for f in files {
        let content = std::fs::read_to_string(&f)?;
        scan_banned_patterns(project_dir, &f, &content, &banned, violations);
    }
    Ok(())
}
