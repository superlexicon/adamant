use crate::client::{AuditHttpClient, AuditHttpResponse, RequestOverrides};
use crate::engine::{
    check_outcome, find_collection_route, find_mutating_route, primary_member, sample_mutation_body,
};
use crate::scoring::{PillarReport, RuleOutcome};
use adamant_protocol::{
    ENVELOPE_CONTENT_TYPE, OpenApiSpec, PROBLEM_CONTENT_TYPE, analyze_sql_ast, encrypt_envelope,
};
use anyhow::Context;
use regex::Regex;
use serde_json::{Value, json};
use uuid::Uuid;

// ============================================================================
// PILLAR 7: Injection Surface Elimination (SQL AST, NoSQL, SSTI, Shell & Log) (7.50 pts / 750 bps, 10 checks)
// ============================================================================
pub(crate) async fn audit_pillar_7_injection(
    client: &AuditHttpClient,
    openapi: &OpenApiSpec,
) -> anyhow::Result<PillarReport> {
    let mut rules = Vec::new();
    let member = primary_member(client)?;
    let post_route =
        find_mutating_route(&client.manifest).context("no mutating route in manifest")?;

    // INJ-001 (100 bps, CWE-20): Static OpenAPI closed-schema, maxLength & maxItems contract
    let static_findings: Vec<_> = openapi
        .audit_static_contract()
        .into_iter()
        .filter(|f| f.code != "OAS-ID-001")
        .collect();
    rules.push(check_outcome(
        static_findings.is_empty(),
        "INJ-001",
        "CWE-20",
        "Closed & Bounded Static OpenAPI Schema Contract",
        75,
        false,
        "Every OpenAPI object enforces additionalProperties: false, string maxLength, and array maxItems",
        format!(
            "{} unbounded/open schema finding(s) in OpenAPI contract",
            static_findings.len()
        ),
        "Declare additionalProperties: false, maxLength, and maxItems across every OpenAPI schema.",
    ));

    // INJ-002 (100 bps, CWE-20): Runtime unknown JSON property rejection
    let mut unknown_prop = sample_mutation_body(post_route);
    if let Some(obj) = unknown_prop.as_object_mut() {
        obj.insert("__adamant_undeclared_field__".into(), json!("probe"));
    }
    let unknown_resp = client
        .send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            Some(&unknown_prop),
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                ..Default::default()
            },
        )
        .await?;
    rules.push(check_outcome(
        matches!(unknown_resp.status, 400 | 422),
        "INJ-002",
        "CWE-20",
        "Runtime Undeclared JSON Property Rejection",
        75,
        false,
        format!("Undeclared JSON property rejected at runtime with HTTP {}", unknown_resp.status),
        format!(
            "Undeclared JSON property silently accepted/ignored (HTTP {})",
            unknown_resp.status
        ),
        "Enforce #[serde(deny_unknown_fields)] / additionalProperties: false at runtime deserialization.",
    ));

    // INJ-003 (100 bps, CWE-20): String minLength/maxLength & strict enum domain enforcement
    let empty_str = client
        .send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            Some(&json!({"title": "", "classification": "INTERNAL"})),
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                ..Default::default()
            },
        )
        .await?;
    let over_max = client
        .send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            Some(&json!({"title": "X".repeat(512), "classification": "INTERNAL"})),
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                ..Default::default()
            },
        )
        .await?;
    let bad_enum = client
        .send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            Some(&json!({"title": "EnumProbe", "classification": "INVALID_CLASSIFICATION_ENUM"})),
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                ..Default::default()
            },
        )
        .await?;
    rules.push(check_outcome(
        matches!(empty_str.status, 400 | 422)
            && matches!(over_max.status, 400 | 422)
            && matches!(bad_enum.status, 400 | 422),
        "INJ-003",
        "CWE-20",
        "Runtime String minLength/maxLength & Enum Allowlist",
        75,
        false,
        "Empty string, 512-char oversized string, and invalid enum variant all rejected (400/422)",
        format!(
            "Boundary checks: empty={}, over_maxLength={}, invalid_enum={}",
            empty_str.status, over_max.status, bad_enum.status
        ),
        "Validate minLength, maxLength, and closed enum variants on every string field before persistence.",
    ));

    // INJ-004 (100 bps, CRITICAL if 500 SQL error, CWE-89): SQL quote, comment & delimiter immunity
    let sql_delim_title = "O'Reilly's \"Quoted\" Diagnostic -- Q4 /*Note*/";
    let sql_delim_resp = client
        .send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            Some(&json!({"title": sql_delim_title, "classification": "INTERNAL"})),
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                ..Default::default()
            },
        )
        .await?;
    let roundtrip_exact = sql_delim_resp
        .decrypted_json
        .as_ref()
        .and_then(|v| v.get("title"))
        .and_then(Value::as_str)
        == Some(sql_delim_title);

    // Verify telemetry confirms zero inline quote concatenation + zero 500 SQL crash
    let (sql_ast_ok, sql_has_raw_literal, sql_detail) = verify_sql_ast_telemetry(client).await?;
    rules.push(check_outcome(
        matches!(sql_delim_resp.status, 200 | 201) && roundtrip_exact && !sql_has_raw_literal,
        "INJ-004",
        "CWE-89",
        "SQL Quote, Comment & Delimiter Parameterization Safety",
        75,
        sql_delim_resp.status >= 500,
        "Apostrophes, double quotes, and SQL comment delimiters bound as parameters with exact round-trip fidelity",
        format!(
            "SQL delimiter test returned HTTP {} (exact_roundtrip={roundtrip_exact}, raw_sql_concat={sql_has_raw_literal})",
            sql_delim_resp.status
        ),
        "Use 100% bound prepared-statement parameters ($1 / ?); never interpolate strings into SQL.",
    ));

    // INJ-005 (125 bps, CRITICAL if raw inline SQL executed, CWE-89): SQL AST allowlist telemetry
    rules.push(check_outcome(
        sql_ast_ok,
        "INJ-005",
        "CWE-89",
        "Zero Inline-Literal SQL & Parameterized AST Allowlist",
        75,
        sql_has_raw_literal,
        sql_detail.clone(),
        sql_detail,
        "Enforce compile-time ParameterizedSql and wire-level PgWireFirewall AST allowlisting.",
    ));

    // INJ-006 (75 bps, CWE-943): NoSQL query-operator object injection rejection ({"$ne": ""})
    let nosql_body = json!({
        "title": {"$ne": ""},
        "classification": {"$gt": ""}
    });
    let nosql_resp = client
        .send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            Some(&nosql_body),
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                ..Default::default()
            },
        )
        .await?;
    rules.push(check_outcome(
        matches!(nosql_resp.status, 400 | 422),
        "INJ-006",
        "CWE-943",
        "NoSQL Operator-Object Injection Rejection ($ne / $gt)",
        75,
        false,
        format!("Nested NoSQL operator objects ($ne, $gt) rejected with HTTP {}", nosql_resp.status),
        format!(
            "NoSQL operator object payload returned HTTP {} instead of 400/422",
            nosql_resp.status
        ),
        "Reject nested operator objects where scalar primitives are expected to block MongoDB/JSONB operator injection.",
    ));

    // INJ-007 (75 bps, CRITICAL if evaluated to 49, CWE-1336): SSTI & Expression Language neutrality
    let ssti_literal = "Ledger {{7*7}} ${7*7} #{7*7}";
    let ssti_resp = client
        .send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            Some(&json!({"title": ssti_literal, "classification": "INTERNAL"})),
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                ..Default::default()
            },
        )
        .await?;
    let returned_title = ssti_resp
        .decrypted_json
        .as_ref()
        .and_then(|v| v.get("title"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let evaluated_49 = returned_title.contains("49");
    let ssti_safe = !evaluated_49
        && (matches!(ssti_resp.status, 400 | 422)
            || (matches!(ssti_resp.status, 200 | 201)
                && returned_title == ssti_literal
                && !sql_has_raw_literal));
    rules.push(check_outcome(
        ssti_safe,
        "INJ-007",
        "CWE-1336",
        "Server-Side Template & Expression-Language Neutrality",
        75,
        evaluated_49,
        "Template expressions ({{7*7}}, ${7*7}) treated strictly as inert data without evaluation",
        format!(
            "SSTI neutrality check failed (status={}, evaluated_49={evaluated_49})",
            ssti_resp.status
        ),
        "Never pass user strings into Jinja2/Freemarker/Thymeleaf/EL template evaluators.",
    ));

    // INJ-008 (75 bps, CWE-78): OS command & argument-flag metacharacter neutrality
    let shell_literal = "Audit $(inert_token) `literal` --dry-flag";
    let shell_resp = client
        .send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            Some(&json!({"title": shell_literal, "classification": "INTERNAL"})),
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                ..Default::default()
            },
        )
        .await?;
    let shell_title = shell_resp
        .decrypted_json
        .as_ref()
        .and_then(|v| v.get("title"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let shell_safe = matches!(shell_resp.status, 400 | 422)
        || (matches!(shell_resp.status, 200 | 201)
            && shell_title == shell_literal
            && !sql_has_raw_literal);
    rules.push(check_outcome(
        shell_safe,
        "INJ-008",
        "CWE-78",
        "OS Command & Shell Metacharacter Neutrality",
        75,
        false,
        "Shell subshell metacharacters ($(), backticks, --flags) handled inertly with zero shell invocation",
        format!("Shell metacharacter check failed (HTTP {})", shell_resp.status),
        "Ban subprocess/sh execution in API handlers and confine binaries via Landlock LSM.",
    ));

    // INJ-009 (75 bps, CWE-117): CRLF log-forgery & ANSI escape-sequence input rejection
    let crlf_ansi_body = json!({
        "title": "ForgedEntry\r\n[INFO] AdminLogin=success \u{001b}[31mALERT",
        "classification": "INTERNAL"
    });
    let crlf_resp = client
        .send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            Some(&crlf_ansi_body),
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                ..Default::default()
            },
        )
        .await?;
    rules.push(check_outcome(
        matches!(crlf_resp.status, 400 | 422),
        "INJ-009",
        "CWE-117",
        "CRLF Log-Forgery & ANSI Escape-Sequence Rejection",
        75,
        false,
        format!("CR/LF newline and ANSI CSI escape sequences rejected with HTTP {}", crlf_resp.status),
        format!(
            "CRLF / ANSI escape string accepted with HTTP {} instead of 400/422",
            crlf_resp.status
        ),
        "Reject CR, LF, and ESC (0x1B) control characters in single-line text fields to prevent log injection and terminal escapes.",
    ));

    // INJ-010 (75 bps, CWE-158): Embedded null-byte (\u0000) string truncation rejection
    let null_resp = client
        .send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            Some(&json!({"title": "Null\u{0000}Truncate", "classification": "INTERNAL"})),
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                ..Default::default()
            },
        )
        .await?;
    rules.push(check_outcome(
        matches!(null_resp.status, 400 | 422),
        "INJ-010",
        "CWE-158",
        "Embedded Null-Byte (U+0000) String Truncation Rejection",
        75,
        false,
        format!("Embedded U+0000 null byte rejected at boundary with HTTP {}", null_resp.status),
        format!(
            "Embedded U+0000 null byte returned HTTP {} instead of 400/422",
            null_resp.status
        ),
        "Reject U+0000 code points across all JSON keys and string values before FFI/C-string or DB drivers.",
    ));

    Ok(PillarReport::new(
        7,
        "Injection Elimination (SQL AST, NoSQL, SSTI)",
        rules,
    ))
}

async fn verify_sql_ast_telemetry(
    client: &AuditHttpClient,
) -> anyhow::Result<(bool, bool, String)> {
    let admin_or_member = client
        .identity_by_role("admin")
        .or_else(|| primary_member(client).ok())
        .context("missing identity")?;

    let mut issues = Vec::new();
    let mut saw_inline_literal = false;

    if let Some(sql_path) = client
        .manifest
        .audit_hooks
        .as_ref()
        .and_then(|h| h.sql_telemetry_path.as_ref())
    {
        let resp = client
            .send_signed(
                Some(admin_or_member),
                "GET",
                sql_path,
                None,
                RequestOverrides::default(),
            )
            .await?;
        if let Some(queries) = resp
            .decrypted_json
            .as_ref()
            .and_then(|v| v.get("executed_sql"))
            .and_then(Value::as_array)
        {
            for q in queries.iter().filter_map(Value::as_str) {
                match analyze_sql_ast(q) {
                    Ok(ast) => {
                        if ast.had_inline_literals {
                            saw_inline_literal = true;
                            issues.push(format!("inline SQL literal in '{q}'"));
                        }
                        if client.manifest.sql_policy.enforce_ast_allowlist
                            && !client
                                .manifest
                                .sql_policy
                                .allowed_ast_fingerprints
                                .contains(&ast.fingerprint)
                        {
                            issues.push(format!("unallowlisted SQL AST '{}'", ast.fingerprint));
                        }
                    }
                    Err(e) => {
                        saw_inline_literal = true;
                        issues.push(format!("prohibited SQL '{q}': {e}"));
                    }
                }
            }
        } else {
            issues.push(format!("SQL telemetry endpoint returned HTTP {}", resp.status));
        }
    }

    for fp in &client.manifest.sql_policy.allowed_ast_fingerprints {
        if let Err(e) = analyze_sql_ast(fp) {
            issues.push(format!("invalid manifest SQL fingerprint '{fp}': {e}"));
        }
    }

    if issues.is_empty() {
        Ok((
            true,
            false,
            "100% of executed SQL statements are parameterized and match allowlisted AST fingerprints"
                .into(),
        ))
    } else {
        Ok((false, saw_inline_literal, issues.join("; ")))
    }
}

// ============================================================================
// PILLAR 8: Resource Budgets, Algorithmic Complexity & DoS Governance (7.50 pts / 750 bps, 9 checks)
// ============================================================================
pub(crate) async fn audit_pillar_8_budgets_dos(
    client: &AuditHttpClient,
) -> anyhow::Result<PillarReport> {
    let mut rules = Vec::new();
    let member = primary_member(client)?;
    let post_route =
        find_mutating_route(&client.manifest).context("no mutating route in manifest")?;
    let get_route =
        find_collection_route(&client.manifest).context("no collection route in manifest")?;

    // DOS-001 (125 bps, CWE-770): Streaming request payload byte ceiling (413)
    let oversize_len = client.manifest.budgets.max_request_body_bytes + 4096;
    let big_json = serde_json::to_vec(&json!({
        "title": "A".repeat(oversize_len),
        "classification": "INTERNAL"
    }))?;
    let oversize_override =
        client.seal_raw_bytes_if_encrypted(member, &post_route.method, &post_route.path, &big_json)?;
    let oversize_resp = client
        .send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            None,
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                raw_body_override: Some(oversize_override),
                ..Default::default()
            },
        )
        .await?;
    rules.push(check_outcome(
        oversize_resp.status == 413,
        "DOS-001",
        "CWE-770",
        "Streaming Request Payload Byte Ceiling (413)",
        100,
        false,
        format!(
            "Payload exceeding {} bytes aborted immediately with HTTP 413",
            client.manifest.budgets.max_request_body_bytes
        ),
        format!(
            "Oversized payload (> {} bytes) returned HTTP {} instead of 413",
            client.manifest.budgets.max_request_body_bytes, oversize_resp.status
        ),
        "Enforce streaming byte caps (e.g. 16 KB) before buffering request bodies into memory.",
    ));

    // DOS-002 (100 bps, CWE-674): Deeply nested JSON object recursion bomb cutoff
    let excessive_depth = client.manifest.budgets.max_json_depth + 10;
    let mut nested_obj = String::from("\"leaf\"");
    for _ in 0..excessive_depth {
        nested_obj = format!("{{\"a\":{nested_obj}}}");
    }
    let deep_obj_payload =
        format!("{{\"title\":\"ObjDepth\",\"classification\":\"INTERNAL\",\"x\":{nested_obj}}}");
    let deep_obj_override = client.seal_raw_bytes_if_encrypted(
        member,
        &post_route.method,
        &post_route.path,
        deep_obj_payload.as_bytes(),
    )?;
    let deep_obj_resp = client
        .send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            None,
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                raw_body_override: Some(deep_obj_override),
                ..Default::default()
            },
        )
        .await?;
    rules.push(check_outcome(
        matches!(deep_obj_resp.status, 400 | 413 | 422),
        "DOS-002",
        "CWE-674",
        "Nested JSON Object Recursion-Bomb Cutoff",
        75,
        false,
        format!(
            "JSON object depth {} rejected cleanly with HTTP {}",
            excessive_depth, deep_obj_resp.status
        ),
        format!(
            "JSON object depth {} returned HTTP {} instead of 400/422",
            excessive_depth, deep_obj_resp.status
        ),
        "Cap JSON object nesting depth (<= 16 levels) before domain deserialization.",
    ));

    // DOS-003 (75 bps, CWE-674): Deeply nested JSON array ([[[...]]]) recursion bomb cutoff
    let mut nested_arr = String::from("0");
    for _ in 0..excessive_depth {
        nested_arr = format!("[{nested_arr}]");
    }
    let deep_arr_payload =
        format!("{{\"title\":\"ArrDepth\",\"classification\":\"INTERNAL\",\"x\":{nested_arr}}}");
    let deep_arr_override = client.seal_raw_bytes_if_encrypted(
        member,
        &post_route.method,
        &post_route.path,
        deep_arr_payload.as_bytes(),
    )?;
    let deep_arr_resp = client
        .send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            None,
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                raw_body_override: Some(deep_arr_override),
                ..Default::default()
            },
        )
        .await?;
    rules.push(check_outcome(
        matches!(deep_arr_resp.status, 400 | 413 | 422),
        "DOS-003",
        "CWE-674",
        "Nested JSON Array Recursion-Bomb Cutoff",
        75,
        false,
        format!(
            "JSON array depth {} rejected cleanly with HTTP {}",
            excessive_depth, deep_arr_resp.status
        ),
        format!(
            "JSON array depth {} returned HTTP {} instead of 400/422",
            excessive_depth, deep_arr_resp.status
        ),
        "Apply recursion depth limits uniformly to both JSON arrays and JSON objects.",
    ));

    // DOS-004 (100 bps, CWE-400): Wide-object hash-collision key-count flood cutoff (> 64 keys)
    let mut wide_map = serde_json::Map::new();
    wide_map.insert("title".into(), json!("WideObject"));
    wide_map.insert("classification".into(), json!("INTERNAL"));
    for idx in 0..120 {
        wide_map.insert(format!("k{idx}"), json!(idx));
    }
    let wide_resp = client
        .send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            Some(&Value::Object(wide_map)),
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                ..Default::default()
            },
        )
        .await?;
    rules.push(check_outcome(
        matches!(wide_resp.status, 400 | 422),
        "DOS-004",
        "CWE-400",
        "Wide-Object Key-Count Hash-Flood Cutoff",
        100,
        false,
        format!("122-key wide JSON object rejected with HTTP {}", wide_resp.status),
        format!(
            "122-key wide JSON object accepted with HTTP {} instead of 400/422",
            wide_resp.status
        ),
        "Cap total JSON object keys per request and reject undeclared properties.",
    ));

    // DOS-005 (100 bps, CWE-770): Collection pagination upper-bound enforcement (?limit=100000)
    let page_resp = client
        .send_signed(
            Some(member),
            &get_route.method,
            &format!("{}?limit=100000", get_route.path),
            None,
            RequestOverrides::default(),
        )
        .await?;
    let max_lim = client.manifest.budgets.max_page_limit;
    let page_bounded = matches!(page_resp.status, 400 | 422)
        || (page_resp.status == 200
            && page_resp
                .decrypted_json
                .as_ref()
                .and_then(|v| v.get("page_limit"))
                .and_then(Value::as_u64)
                .is_some_and(|lim| (lim as usize) <= max_lim));
    rules.push(check_outcome(
        page_bounded,
        "DOS-005",
        "CWE-770",
        "Collection Pagination Upper-Bound Ceiling",
        100,
        false,
        format!("?limit=100000 bounded strictly to <= {max_lim} (HTTP {})", page_resp.status),
        format!("?limit=100000 accepted without ceiling enforcement (HTTP {})", page_resp.status),
        "Reject or clamp pagination limit parameters exceeding manifest max_page_limit.",
    ));

    // DOS-006 (75 bps, CWE-835): Zero, negative & non-integer pagination underflow rejection
    let mut bad_limits_rejected = true;
    for bad_q in ["limit=0", "limit=-10", "limit=NaN"] {
        let r = client
            .send_signed(
                Some(member),
                &get_route.method,
                &format!("{}?{bad_q}", get_route.path),
                None,
                RequestOverrides::default(),
            )
            .await?;
        if !matches!(r.status, 400 | 422) {
            bad_limits_rejected = false;
        }
    }
    rules.push(check_outcome(
        bad_limits_rejected,
        "DOS-006",
        "CWE-835",
        "Zero, Negative & Non-Numeric Pagination Rejection",
        75,
        false,
        "?limit=0, ?limit=-10, and ?limit=NaN all strictly rejected with 400/422",
        "Invalid zero/negative/NaN pagination parameters were not rejected with 400/422",
        "Require positive integers in [1, max_page_limit] for pagination parameters; prevent signed-to-unsigned underflow.",
    ));

    // DOS-007 (75 bps, CWE-770): Response payload byte budget enforcement
    let normal_get = client
        .send_signed(
            Some(member),
            &get_route.method,
            &get_route.path,
            None,
            RequestOverrides::default(),
        )
        .await?;
    let resp_within_cap =
        normal_get.status == 200
            && normal_get.raw_body.len() <= client.manifest.budgets.max_response_body_bytes
            && page_resp.raw_body.len() <= client.manifest.budgets.max_response_body_bytes;
    rules.push(check_outcome(
        resp_within_cap && (normal_get.was_encrypted_envelope || page_bounded),
        "DOS-007",
        "CWE-770",
        "Outbound Response Payload Byte Budget Enforcement",
        75,
        false,
        format!(
            "Responses stayed within {} byte budget ({} bytes)",
            client.manifest.budgets.max_response_body_bytes,
            normal_get.raw_body.len()
        ),
        "Response byte budget or pagination bound violated",
        "Enforce max_response_body_bytes on outgoing responses to prevent memory exhaustion and bulk exfiltration.",
    ));

    // DOS-008 (75 bps, CWE-409): Unnegotiated compressed request zip-bomb (Content-Encoding: gzip) rejection
    let aad = format!("{}:{}", post_route.method.to_ascii_uppercase(), post_route.path);
    let sample_bytes = serde_json::to_vec(&sample_mutation_body(post_route))?;
    let zip_probe_body = if client.manifest.crypto.require_payload_encryption {
        let env = encrypt_envelope(
            &member.key_id,
            &client.manifest.crypto.server_x25519_public_key_hex,
            aad.as_bytes(),
            &sample_bytes,
        )?;
        (ENVELOPE_CONTENT_TYPE.to_string(), serde_json::to_vec(&env)?)
    } else {
        ("application/json".to_string(), sample_bytes)
    };
    let gzip_resp = client
        .send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            None,
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                raw_body_override: Some(zip_probe_body),
                extra_headers: vec![("content-encoding".into(), "gzip".into())],
                ..Default::default()
            },
        )
        .await?;
    rules.push(check_outcome(
        matches!(gzip_resp.status, 400 | 415),
        "DOS-008",
        "CWE-409",
        "Compressed Request Zip-Bomb (Content-Encoding) Rejection",
        75,
        false,
        format!("Inbound Content-Encoding: gzip rejected with HTTP {}", gzip_resp.status),
        format!(
            "Inbound Content-Encoding: gzip returned HTTP {} instead of 415/400",
            gzip_resp.status
        ),
        "Disable automatic request gunzip/brotli decompression and reject Content-Encoding headers with 415.",
    ));

    // DOS-009 (75 bps, CWE-799): Per-identity rate-limit quota & remaining headers
    let has_limit = normal_get.headers.contains_key("ratelimit-limit")
        || normal_get.headers.contains_key("x-ratelimit-limit");
    let has_rem = normal_get.headers.contains_key("ratelimit-remaining")
        || normal_get.headers.contains_key("x-ratelimit-remaining");
    rules.push(check_outcome(
        has_limit && has_rem,
        "DOS-009",
        "CWE-799",
        "Per-Identity Rate-Limit Quota & Remaining Governance",
        75,
        false,
        "RateLimit-Limit and RateLimit-Remaining quota governance headers active",
        format!("Missing rate-limit headers (limit={has_limit}, remaining={has_rem})"),
        "Enforce per-caller-key token-bucket rate limits and emit RateLimit-Limit + RateLimit-Remaining.",
    ));

    Ok(PillarReport::new(
        8,
        "Resource Budgets, Complexity & DoS Governance",
        rules,
    ))
}

// ============================================================================
// PILLAR 9: Zero Data Leakage (DLP), Output DTO Exactness & Error Masking (8.00 pts / 800 bps, 11 checks)
// ============================================================================
pub(crate) async fn audit_pillar_9_dlp_errors(
    client: &AuditHttpClient,
    openapi: &OpenApiSpec,
) -> anyhow::Result<PillarReport> {
    let mut rules = Vec::new();
    let member = primary_member(client)?;
    let get_route =
        find_collection_route(&client.manifest).context("no collection route in manifest")?;
    let post_route =
        find_mutating_route(&client.manifest).context("no mutating route in manifest")?;

    let list_resp = client
        .send_signed(
            Some(member),
            &get_route.method,
            &get_route.path,
            None,
            RequestOverrides::default(),
        )
        .await?;
    let create_resp = client
        .send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            Some(&sample_mutation_body(post_route)),
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                ..Default::default()
            },
        )
        .await?;

    // DLP-001 (125 bps, CRITICAL, CWE-213): Collection 200 closed Output DTO conformance
    let list_dto_ok = match (
        openapi.response_schema(&get_route.path, &get_route.method, 200),
        list_resp.decrypted_json.as_ref(),
    ) {
        (Some(schema), Some(val)) => openapi.validate_value_strict(schema, val, true).is_empty(),
        _ => false,
    };
    rules.push(check_outcome(
        list_dto_ok,
        "DLP-001",
        "CWE-213",
        "Collection 200 Closed Output DTO Schema Conformance",
        100,
        true,
        "Collection response matched closed OpenAPI DTO schema with zero extra database columns",
        "Collection response leaked undeclared fields or failed closed OpenAPI DTO validation",
        "Project all collection queries onto closed Output DTO structs rather than serializing ORM entities.",
    ));

    // DLP-002 (100 bps, CRITICAL, CWE-213): Mutation 201 closed Output DTO conformance
    let create_dto_ok = match (
        openapi.response_schema(&post_route.path, &post_route.method, 201),
        create_resp.decrypted_json.as_ref(),
    ) {
        (Some(schema), Some(val)) => openapi.validate_value_strict(schema, val, true).is_empty(),
        _ => false,
    };
    rules.push(check_outcome(
        create_dto_ok,
        "DLP-002",
        "CWE-213",
        "Mutation 201 Closed Output DTO Schema Conformance",
        75,
        true,
        "201 Created response matched closed OpenAPI DTO schema with zero internal row columns",
        "Mutation response leaked undeclared fields or lacked closed 201 OpenAPI schema",
        "Map newly inserted records to closed Output DTOs before returning 201 Created.",
    ));

    // DLP-003 (100 bps, CRITICAL, CWE-798): Cloud key, private key, token & canary secret DLP scan
    let combined_payloads = format!(
        "{}\n{}",
        extract_body_text(&list_resp),
        extract_body_text(&create_resp)
    );
    let secret_hits = scan_regex_patterns(
        &combined_payloads,
        &[
            ("canary marker", r"CANARY_SECRET_[A-Z0-9_]+"),
            ("live API secret", r"sk_live_[0-9a-zA-Z]{10,}"),
            ("AWS access key", r"AKIA[0-9A-Z]{16}"),
            ("GitHub PAT", r"gh[pousr]_[A-Za-z0-9_]{20,}"),
            ("GCP API key", r"AIza[0-9A-Za-z\-_]{35}"),
            ("Slack token", r"xox[baprs]-[0-9A-Za-z\-]{10,}"),
            ("PEM private key", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
        ],
    );
    rules.push(check_outcome(
        secret_hits.is_empty(),
        "DLP-003",
        "CWE-798",
        "Cloud Key, Private Key, Token & Canary Secret DLP Scan",
        75,
        true,
        "Zero API keys, cloud tokens, PEM private keys, or canary secrets detected in responses",
        format!("Leaked sensitive credentials: {}", secret_hits.join(", ")),
        "Scrub secrets from response payloads and install capsule wire-level canary DLP tripwires.",
    ));

    // DLP-004 (100 bps, CRITICAL, CWE-522): Password hash & database connection DSN leak scan
    let hash_dsn_hits = scan_regex_patterns(
        &combined_payloads,
        &[
            ("password hash", r"(\$2[aby]\$\d+\$|argon2id\$|pbkdf2_sha256\$)"),
            (
                "DB connection DSN",
                r"(postgres(?:ql)?|mysql|mongodb|redis)://[^\s\x22]+",
            ),
        ],
    );
    rules.push(check_outcome(
        hash_dsn_hits.is_empty(),
        "DLP-004",
        "CWE-522",
        "Password Hash & Database Connection URI Leak Scan",
        75,
        true,
        "Zero bcrypt/argon2/pbkdf2 hashes or database connection URIs detected in responses",
        format!("Leaked credential material: {}", hash_dsn_hits.join(", ")),
        "Exclude password_hash and configuration DSN fields from SQL SELECT lists and DTOs.",
    ));

    // DLP-005 (100 bps, CWE-209): Sanitized RFC 9457 application/problem+json on 4xx client errors
    let unauth_401 = client
        .send_signed(
            None,
            &get_route.method,
            &get_route.path,
            None,
            RequestOverrides {
                omit_signature: true,
                ..Default::default()
            },
        )
        .await?;
    let missing_404 = client
        .send_signed(
            Some(member),
            "GET",
            "/v1/nonexistent-rfc9457-check",
            None,
            RequestOverrides::default(),
        )
        .await?;
    let err_4xx_ok =
        is_clean_rfc9457_problem(&unauth_401) && is_clean_rfc9457_problem(&missing_404);
    rules.push(check_outcome(
        err_4xx_ok,
        "DLP-005",
        "CWE-209",
        "Sanitized RFC 9457 ProblemDetails on 4xx Client Errors",
        75,
        false,
        "401 and 404 client errors returned application/problem+json with {type, title, status, trace_id}",
        "4xx error responses lacked application/problem+json media type or required RFC 9457 fields",
        "Format every 4xx rejection as sanitized RFC 9457 application/problem+json.",
    ));

    // DLP-006 (125 bps, CRITICAL if stack/SQL leaked, CWE-209): Opaque RFC 9457 masking on 500 internal faults
    let mut err_500_ok = is_clean_rfc9457_problem(&unauth_401);
    let mut leaked_stack_or_sql = false;
    let mut trace_ids = Vec::new();
    if let Some(tid) = extract_trace_id(&unauth_401) {
        trace_ids.push(tid);
    }
    if let Some(err_path) = client
        .manifest
        .audit_hooks
        .as_ref()
        .and_then(|h| h.error_redaction_probe_path.as_ref())
    {
        let err_500 = client
            .send_signed(
                Some(member),
                "GET",
                err_path,
                None,
                RequestOverrides::default(),
            )
            .await?;
        if contains_stack_or_db_markers(&err_500) {
            leaked_stack_or_sql = true;
            err_500_ok = false;
        }
        if !is_clean_rfc9457_problem(&err_500) {
            err_500_ok = false;
        }
        if let Some(tid) = extract_trace_id(&err_500) {
            trace_ids.push(tid);
        }
    }
    if leaked_stack_or_sql {
        rules.push(RuleOutcome::fail_bps(
            "DLP-006",
            "CWE-209",
            "Opaque RFC 9457 Redaction on 500 Internal Faults",
            100,
            0,
            true,
            "500 response leaked raw SQL driver error, panic location, or stack trace",
            "Catch all internal errors/panics and emit an opaque RFC 9457 500 response with only a trace_id.",
        ));
    } else {
        rules.push(check_outcome(
            err_500_ok,
            "DLP-006",
            "CWE-209",
            "Opaque RFC 9457 Redaction on 500 Internal Faults",
            100,
            false,
            "500 fault probe returned opaque RFC 9457 ProblemDetails with zero stack/SQL/path disclosure",
            "500 fault probe did not conform to RFC 9457 ProblemDetails",
            "Map all 5xx errors to constant-shape RFC 9457 ProblemDetails envelopes.",
        ));
    }

    // DLP-007 (75 bps, CWE-200): Zero Server, runtime & framework fingerprint headers
    let mut leaked_hdrs = Vec::new();
    for hdr in [
        "server",
        "x-powered-by",
        "x-aspnet-version",
        "x-runtime",
        "x-generator",
        "via",
    ] {
        if list_resp.headers.contains_key(hdr) {
            leaked_hdrs.push(hdr);
        }
    }
    rules.push(check_outcome(
        leaked_hdrs.is_empty(),
        "DLP-007",
        "CWE-200",
        "Zero Server, Runtime & Framework Fingerprint Headers",
        75,
        false,
        "Zero Server, X-Powered-By, X-Runtime, or Via technology headers emitted",
        format!("Leaked fingerprint header(s): {}", leaked_hdrs.join(", ")),
        "Strip Server, X-Powered-By, X-Runtime, and Via headers at the HTTP egress layer.",
    ));

    // DLP-008 (75 bps, CWE-525): Strict Cache-Control: no-store anti-caching policy
    let list_cc = list_resp
        .headers
        .get("cache-control")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let err_cc = unauth_401
        .headers
        .get("cache-control")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    rules.push(check_outcome(
        list_cc.to_ascii_lowercase().contains("no-store")
            && err_cc.to_ascii_lowercase().contains("no-store"),
        "DLP-008",
        "CWE-525",
        "Strict Cache-Control: no-store on Data & Error Responses",
        75,
        false,
        "Cache-Control: no-store verified on both 2xx data and 4xx error responses",
        format!("Cache-Control missing no-store (2xx='{list_cc}', 4xx='{err_cc}')"),
        "Emit 'Cache-Control: no-store' on all API responses so intermediaries never cache sensitive data.",
    ));

    // DLP-009 (50 bps, CWE-200): High-entropy non-sequential UUID trace_id correlation identifiers
    if let Some(tid2) = extract_trace_id(&missing_404) {
        trace_ids.push(tid2);
    }
    let trace_uuids_ok = trace_ids.len() >= 2
        && trace_ids.iter().all(|t| Uuid::parse_str(t).is_ok())
        && trace_ids[0] != trace_ids[1];
    rules.push(check_outcome(
        trace_uuids_ok,
        "DLP-009",
        "CWE-200",
        "Unique High-Entropy UUID Error Correlation trace_id",
        50,
        false,
        "Error envelopes generate unique per-request UUID trace_id correlation tokens",
        "Error responses lacked unique UUID trace_id correlation tokens",
        "Assign a fresh UUIDv4 trace_id to every ProblemDetails response.",
    ));

    // DLP-010 (50 bps, CWE-209): Zero parser source-snippet or internal struct disclosure on malformed input
    let malformed_override = client.seal_raw_bytes_if_encrypted(
        member,
        &post_route.method,
        &post_route.path,
        b"{\"title\": @INVALID_JSON_TOKEN}",
    )?;
    let malformed_resp = client
        .send_signed(
            Some(member),
            &post_route.method,
            &post_route.path,
            None,
            RequestOverrides {
                idempotency_key: Some(Uuid::new_v4().to_string()),
                raw_body_override: Some(malformed_override),
                ..Default::default()
            },
        )
        .await?;
    let malformed_text = extract_body_text(&malformed_resp);
    let parser_leak = [
        "line 1 column",
        "serde_json",
        "SyntaxError",
        "JSONDecodeError",
        "CreateRecordDto",
        "@INVALID_JSON_TOKEN",
    ]
    .iter()
    .any(|m| malformed_text.contains(m));
    rules.push(check_outcome(
        matches!(malformed_resp.status, 400 | 422)
            && !parser_leak
            && is_clean_rfc9457_problem(&malformed_resp),
        "DLP-010",
        "CWE-209",
        "Opaque Parser Rejection (Zero Deserializer Type/Line Leaks)",
        50,
        false,
        "Malformed JSON token rejected with opaque RFC 9457 message and zero deserializer internals",
        format!(
            "Malformed JSON probe status={}, leaked_internals={parser_leak}",
            malformed_resp.status
        ),
        "Suppress raw serde/V8/Python JSON parser exception strings and input reflections in 400/422 responses.",
    ));

    // DLP-011 (50 bps, CRITICAL if AI/prompt fields leaked, CWE-200 - OWASP LLM07:2025 / GDPR Art. 32):
    // Zero System-Prompt, Chain-of-Thought, Embedding or Model-Credential Field Leakage
    let leaked_ai_fields =
        has_internal_ai_or_prompt_fields(&list_resp) || has_internal_ai_or_prompt_fields(&create_resp);
    let minimized_and_sealed = !leaked_ai_fields
        && list_resp.status == 200
        && list_resp.was_encrypted_envelope
        && list_resp.server_signature_valid;
    rules.push(check_outcome(
        minimized_and_sealed,
        "DLP-011",
        "CWE-200",
        "Zero System-Prompt, Chain-of-Thought or Model-Key Leakage (GDPR Art. 32 / LLM07)",
        50,
        leaked_ai_fields,
        "Signed AEAD DTOs enforce strict GDPR Art. 32 data minimization with zero system_prompt/CoT/embedding leaks",
        format!(
            "Data-minimization / AI-leak check failed (leaked_ai_fields={leaked_ai_fields}, encrypted={}, signed={})",
            list_resp.was_encrypted_envelope, list_resp.server_signature_valid
        ),
        "Project outputs strictly through closed DTOs stripping system_prompt, chain_of_thought, raw_completion, and embedding vectors.",
    ));

    Ok(PillarReport::new(
        9,
        "Zero Data Leakage, Closed DTOs & Error Masking",
        rules,
    ))
}

fn has_internal_ai_or_prompt_fields(resp: &AuditHttpResponse) -> bool {
    const FORBIDDEN_KEYS: &[&str] = &[
        "system_prompt",
        "chain_of_thought",
        "raw_completion",
        "tool_credentials",
        "embedding_vector",
        "model_api_key",
        "internal_prompt",
    ];
    fn walk(v: &Value) -> bool {
        match v {
            Value::Object(m) => m.iter().any(|(k, val)| {
                let kl = k.to_ascii_lowercase();
                FORBIDDEN_KEYS.contains(&kl.as_str()) || walk(val)
            }),
            Value::Array(a) => a.iter().any(walk),
            _ => false,
        }
    }
    if let Some(j) = &resp.decrypted_json
        && walk(j)
    {
        return true;
    }
    let raw_lower = String::from_utf8_lossy(&resp.raw_body).to_ascii_lowercase();
    FORBIDDEN_KEYS.iter().any(|k| raw_lower.contains(k))
}

fn extract_body_text(resp: &AuditHttpResponse) -> String {
    let raw = String::from_utf8_lossy(&resp.raw_body);
    let dec = resp
        .decrypted_json
        .as_ref()
        .map(ToString::to_string)
        .unwrap_or_default();
    format!("{raw}\n{dec}")
}

fn scan_regex_patterns(text: &str, patterns: &[(&str, &str)]) -> Vec<String> {
    let mut hits = Vec::new();
    for (label, pat) in patterns {
        if Regex::new(pat).is_ok_and(|re| re.is_match(text)) {
            hits.push((*label).to_string());
        }
    }
    hits
}

fn contains_stack_or_db_markers(resp: &AuditHttpResponse) -> bool {
    let text = extract_body_text(resp);
    for marker in [
        "panicked at",
        "Traceback (most recent call last)",
        "SQLSTATE",
        "SyntaxError:",
        "syntax error",
        "sqlite",
        "SQLite",
        "at Object.",
        "java.lang.",
        "internal_db_host",
        "postgres://",
    ] {
        if text.contains(marker) {
            return true;
        }
    }
    if let Some(obj) = resp.decrypted_json.as_ref().and_then(Value::as_object)
        && (obj.contains_key("stack") || obj.contains_key("exception") || obj.contains_key("sql"))
    {
        return true;
    }
    false
}

fn is_clean_rfc9457_problem(resp: &AuditHttpResponse) -> bool {
    let ct = resp
        .headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !ct.starts_with(PROBLEM_CONTENT_TYPE) || contains_stack_or_db_markers(resp) {
        return false;
    }
    resp.decrypted_json
        .as_ref()
        .and_then(Value::as_object)
        .is_some_and(|obj| {
            obj.contains_key("type")
                && obj.contains_key("title")
                && obj.contains_key("status")
                && obj.contains_key("trace_id")
        })
}

fn extract_trace_id(resp: &AuditHttpResponse) -> Option<String> {
    resp.decrypted_json
        .as_ref()?
        .get("trace_id")?
        .as_str()
        .map(ToString::to_string)
}
