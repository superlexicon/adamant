use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct OpenApiSpec {
    pub raw: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContractFinding {
    pub code: String,
    pub path: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchemaViolation {
    pub json_path: String,
    pub message: String,
}

impl OpenApiSpec {
    pub fn from_file(path: impl AsRef<Path>) -> anyhow::Result<Self> {
        let content = std::fs::read_to_string(path.as_ref())?;
        let raw: Value = serde_json::from_str(&content)?;
        Ok(Self { raw })
    }

    pub fn from_value(raw: Value) -> Self {
        Self { raw }
    }

    /// Computes a canonical deterministic SHA-256 digest of the parsed OpenAPI specification
    /// (`serde_json::Value` uses sorted `BTreeMap` keys, making the digest invariant to whitespace).
    pub fn canonical_sha256(&self) -> String {
        let canonical = serde_json::to_vec(&self.raw).unwrap_or_default();
        crate::sha256_hex(&canonical)
    }

    pub fn resolve_ref<'a>(&'a self, schema: &'a Value) -> &'a Value {
        if let Some(ref_str) = schema.get("$ref").and_then(Value::as_str)
            && let Some(stripped) = ref_str.strip_prefix("#/")
        {
            let mut cur = &self.raw;
            for segment in stripped.split('/') {
                if let Some(next) = cur.get(segment) {
                    cur = next;
                } else {
                    return schema;
                }
            }
            return cur;
        }
        schema
    }

    /// Looks up the requestBody JSON schema for a given path template and HTTP method.
    pub fn request_schema(&self, path_template: &str, method: &str) -> Option<&Value> {
        let method_key = method.to_ascii_lowercase();
        let op = self.raw.get("paths")?.get(path_template)?.get(&method_key)?;
        let content = op.get("requestBody")?.get("content")?;
        let media = content
            .get("application/vnd.adamant-envelope+json")
            .or_else(|| content.get("application/json"))?;
        let schema = media.get("schema")?;
        Some(self.resolve_ref(schema))
    }

    /// Returns the explicit list of permitted `in: "query"` parameter names declared for `(path_template, method)`.
    pub fn declared_query_parameters(&self, path_template: &str, method: &str) -> Vec<String> {
        let method_key = method.to_ascii_lowercase();
        let mut allowed = Vec::new();
        let Some(path_item) = self.raw.get("paths").and_then(|p| p.get(path_template)) else {
            return allowed;
        };
        for container in [Some(path_item), path_item.get(&method_key)]
            .into_iter()
            .flatten()
        {
            if let Some(params) = container.get("parameters").and_then(Value::as_array) {
                for p in params {
                    let resolved = self.resolve_ref(p);
                    if resolved.get("in").and_then(Value::as_str) == Some("query")
                        && let Some(name) = resolved.get("name").and_then(Value::as_str)
                    {
                        allowed.push(name.to_string());
                    }
                }
            }
        }
        allowed
    }

    /// Looks up the response JSON schema for a given path template, method, and HTTP status code.
    pub fn response_schema(&self, path_template: &str, method: &str, status: u16) -> Option<&Value> {
        let method_key = method.to_ascii_lowercase();
        let status_key = status.to_string();
        let op = self.raw.get("paths")?.get(path_template)?.get(&method_key)?;
        let resp = op
            .get("responses")?
            .get(&status_key)
            .or_else(|| op.get("responses")?.get("default"))?;
        let content = resp.get("content")?;
        let media = content
            .get("application/vnd.adamant-envelope+json")
            .or_else(|| content.get("application/json"))
            .or_else(|| content.get("application/problem+json"))?;
        let schema = media.get("schema")?;
        Some(self.resolve_ref(schema))
    }

    /// Audits the OpenAPI contract itself for strict closed-schema & bounded-input best practices.
    pub fn audit_static_contract(&self) -> Vec<ContractFinding> {
        let mut findings = Vec::new();

        if let Some(schemas) = self
            .raw
            .get("components")
            .and_then(|c| c.get("schemas"))
            .and_then(Value::as_object)
        {
            for (name, schema) in schemas {
                self.inspect_schema_strictness(
                    schema,
                    &format!("#/components/schemas/{name}"),
                    &mut findings,
                );
            }
        }

        if let Some(paths) = self.raw.get("paths").and_then(Value::as_object) {
            for (path_key, item) in paths {
                let Some(item_obj) = item.as_object() else {
                    continue;
                };
                for (method, op) in item_obj {
                    if !matches!(
                        method.as_str(),
                        "get" | "post" | "put" | "patch" | "delete" | "options" | "head"
                    ) {
                        continue;
                    }
                    let loc = format!("{} {}", method.to_ascii_uppercase(), path_key);

                    // Check path parameters for sequential integers vs opaque UUIDs
                    if let Some(params) = op.get("parameters").and_then(Value::as_array) {
                        for param in params {
                            let in_loc = param.get("in").and_then(Value::as_str).unwrap_or("");
                            let p_name = param.get("name").and_then(Value::as_str).unwrap_or("param");
                            if in_loc == "path"
                                && let Some(p_schema) = param.get("schema")
                            {
                                let resolved = self.resolve_ref(p_schema);
                                let ty = resolved.get("type").and_then(Value::as_str).unwrap_or("");
                                let fmt =
                                    resolved.get("format").and_then(Value::as_str).unwrap_or("");
                                if ty == "integer" || fmt != "uuid" {
                                    findings.push(ContractFinding {
                                        code: "OAS-ID-001".into(),
                                        path: format!("{loc} ({p_name})"),
                                        message: "Path identifier must use string format 'uuid' rather than predictable integers or unbounded strings".into(),
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }

        findings
    }

    fn inspect_schema_strictness(
        &self,
        schema: &Value,
        location: &str,
        findings: &mut Vec<ContractFinding>,
    ) {
        let resolved = self.resolve_ref(schema);
        let ty = resolved.get("type").and_then(Value::as_str).unwrap_or("");

        match ty {
            "object" => {
                let closed = resolved
                    .get("additionalProperties")
                    .and_then(Value::as_bool)
                    == Some(false);
                if !closed {
                    findings.push(ContractFinding {
                        code: "OAS-SCHEMA-CLOSED".into(),
                        path: location.to_string(),
                        message: "Object schema must explicitly set 'additionalProperties: false'"
                            .into(),
                    });
                }
                if let Some(props) = resolved.get("properties").and_then(Value::as_object) {
                    for (prop_name, prop_schema) in props {
                        if prop_schema.get("$ref").is_none() {
                            self.inspect_schema_strictness(
                                prop_schema,
                                &format!("{location}.{prop_name}"),
                                findings,
                            );
                        }
                    }
                }
            }
            "string" => {
                let fmt = resolved.get("format").and_then(Value::as_str);
                let has_enum = resolved.get("enum").is_some();
                if fmt != Some("uuid")
                    && fmt != Some("date-time")
                    && !has_enum
                    && resolved.get("maxLength").is_none()
                {
                    findings.push(ContractFinding {
                        code: "OAS-STRING-UNBOUNDED".into(),
                        path: location.to_string(),
                        message: "String property lacks 'maxLength' upper bound".into(),
                    });
                }
            }
            "array" => {
                if resolved.get("maxItems").is_none() {
                    findings.push(ContractFinding {
                        code: "OAS-ARRAY-UNBOUNDED".into(),
                        path: location.to_string(),
                        message: "Array schema lacks 'maxItems' upper bound".into(),
                    });
                }
                if let Some(items) = resolved.get("items")
                    && items.get("$ref").is_none()
                {
                    self.inspect_schema_strictness(
                        items,
                        &format!("{location}[]"),
                        findings,
                    );
                }
            }
            _ => {}
        }
    }

    /// Validates a JSON value against an OpenAPI schema, enforcing closed objects (`additionalProperties: false`
    /// even if the spec author omitted it!) so undeclared leaked fields always fail.
    pub fn validate_value_strict(
        &self,
        schema: &Value,
        instance: &Value,
        enforce_closed_objects: bool,
    ) -> Vec<SchemaViolation> {
        let mut violations = Vec::new();
        self.validate_inner(schema, instance, "$", enforce_closed_objects, &mut violations);
        violations
    }

    fn validate_inner(
        &self,
        schema: &Value,
        instance: &Value,
        json_path: &str,
        enforce_closed_objects: bool,
        violations: &mut Vec<SchemaViolation>,
    ) {
        let resolved = self.resolve_ref(schema);
        let expected_type = resolved.get("type").and_then(Value::as_str);

        match expected_type {
            Some("object") => {
                let Some(obj) = instance.as_object() else {
                    violations.push(SchemaViolation {
                        json_path: json_path.into(),
                        message: format!("expected object, got {}", value_kind(instance)),
                    });
                    return;
                };

                if let Some(req) = resolved.get("required").and_then(Value::as_array) {
                    for r in req.iter().filter_map(Value::as_str) {
                        if !obj.contains_key(r) {
                            violations.push(SchemaViolation {
                                json_path: format!("{json_path}.{r}"),
                                message: "missing required property".into(),
                            });
                        }
                    }
                }

                let props = resolved.get("properties").and_then(Value::as_object);
                let disallow_extra = enforce_closed_objects
                    || resolved.get("additionalProperties").and_then(Value::as_bool)
                        == Some(false);

                for (k, v) in obj {
                    match props.and_then(|p| p.get(k)) {
                        Some(prop_schema) => {
                            self.validate_inner(
                                prop_schema,
                                v,
                                &format!("{json_path}.{k}"),
                                enforce_closed_objects,
                                violations,
                            );
                        }
                        None if disallow_extra => {
                            violations.push(SchemaViolation {
                                json_path: format!("{json_path}.{k}"),
                                message: format!(
                                    "undeclared property '{k}' leaked in response/payload"
                                ),
                            });
                        }
                        None => {}
                    }
                }
            }
            Some("array") => {
                let Some(arr) = instance.as_array() else {
                    violations.push(SchemaViolation {
                        json_path: json_path.into(),
                        message: format!("expected array, got {}", value_kind(instance)),
                    });
                    return;
                };
                if let Some(max_items) = resolved.get("maxItems").and_then(Value::as_u64)
                    && (arr.len() as u64) > max_items
                {
                    violations.push(SchemaViolation {
                        json_path: json_path.into(),
                        message: format!("array length {} exceeds maxItems {}", arr.len(), max_items),
                    });
                }
                if let Some(item_schema) = resolved.get("items") {
                    for (idx, elem) in arr.iter().enumerate() {
                        self.validate_inner(
                            item_schema,
                            elem,
                            &format!("{json_path}[{idx}]"),
                            enforce_closed_objects,
                            violations,
                        );
                    }
                }
            }
            Some("string") => {
                let Some(s) = instance.as_str() else {
                    violations.push(SchemaViolation {
                        json_path: json_path.into(),
                        message: format!("expected string, got {}", value_kind(instance)),
                    });
                    return;
                };
                if let Some(max_len) = resolved.get("maxLength").and_then(Value::as_u64)
                    && (s.chars().count() as u64) > max_len
                {
                    violations.push(SchemaViolation {
                        json_path: json_path.into(),
                        message: format!("string length exceeds maxLength {max_len}"),
                    });
                }
                if let Some(min_len) = resolved.get("minLength").and_then(Value::as_u64)
                    && (s.chars().count() as u64) < min_len
                {
                    violations.push(SchemaViolation {
                        json_path: json_path.into(),
                        message: format!("string length below minLength {min_len}"),
                    });
                }
                if resolved.get("format").and_then(Value::as_str) == Some("uuid")
                    && Uuid::parse_str(s).is_err()
                {
                    violations.push(SchemaViolation {
                        json_path: json_path.into(),
                        message: format!("value '{s}' is not a valid UUID"),
                    });
                }
                if let Some(allowed) = resolved.get("enum").and_then(Value::as_array)
                    && !allowed.iter().any(|e| e.as_str() == Some(s))
                {
                    violations.push(SchemaViolation {
                        json_path: json_path.into(),
                        message: format!("value '{s}' not in enum allowlist"),
                    });
                }
            }
            Some("integer") => {
                let Some(n) = instance.as_i64() else {
                    violations.push(SchemaViolation {
                        json_path: json_path.into(),
                        message: format!("expected integer, got {}", value_kind(instance)),
                    });
                    return;
                };
                if let Some(min) = resolved.get("minimum").and_then(Value::as_i64)
                    && n < min
                {
                    violations.push(SchemaViolation {
                        json_path: json_path.into(),
                        message: format!("integer {n} below minimum {min}"),
                    });
                }
                if let Some(max) = resolved.get("maximum").and_then(Value::as_i64)
                    && n > max
                {
                    violations.push(SchemaViolation {
                        json_path: json_path.into(),
                        message: format!("integer {n} exceeds maximum {max}"),
                    });
                }
            }
            Some("number") if !instance.is_number() => {
                violations.push(SchemaViolation {
                    json_path: json_path.into(),
                    message: format!("expected number, got {}", value_kind(instance)),
                });
            }
            Some("boolean") if !instance.is_boolean() => {
                violations.push(SchemaViolation {
                    json_path: json_path.into(),
                    message: format!("expected boolean, got {}", value_kind(instance)),
                });
            }
            _ => {}
        }
    }
    /// Projects a JSON value onto the declared OpenAPI schema, stripping any undeclared object properties
    /// before response serialization so legacy backend over-fetching cannot leak internal columns.
    pub fn project_to_schema(&self, schema: &Value, instance: &Value) -> Value {
        let resolved = self.resolve_ref(schema);
        match (resolved.get("type").and_then(Value::as_str), instance) {
            (Some("object"), Value::Object(obj)) => {
                let Some(props) = resolved.get("properties").and_then(Value::as_object) else {
                    return Value::Object(serde_json::Map::new());
                };
                let mut clean = serde_json::Map::new();
                for (k, prop_schema) in props {
                    if let Some(v) = obj.get(k) {
                        clean.insert(k.clone(), self.project_to_schema(prop_schema, v));
                    }
                }
                Value::Object(clean)
            }
            (Some("array"), Value::Array(arr)) => {
                if let Some(item_schema) = resolved.get("items") {
                    Value::Array(
                        arr.iter()
                            .map(|elem| self.project_to_schema(item_schema, elem))
                            .collect(),
                    )
                } else {
                    Value::Array(arr.clone())
                }
            }
            _ => instance.clone(),
        }
    }
}

pub fn contains_control_chars(val: &Value) -> bool {
    match val {
        Value::String(s) => s.chars().any(is_prohibited_char),
        Value::Array(arr) => arr.iter().any(contains_control_chars),
        Value::Object(map) => {
            map.keys().any(|k| k.chars().any(is_prohibited_char) || is_prototype_pollution_key(k))
                || map.values().any(contains_control_chars)
        }
        _ => false,
    }
}

pub const HDR_AUDIT_CHAIN: &str = "x-adamant-audit-chain";

/// Prohibited HTTP framing, proxy-rewrite, and agentic confused-deputy / tool-override headers.
pub const FORBIDDEN_OVERRIDE_AND_AGENT_HEADERS: [&str; 14] = [
    "x-original-url",
    "x-rewrite-url",
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
    "x-transfer-encoding",
    "x-content-length",
    "upgrade",
    "x-agent-tool",
    "x-tool-override",
    "x-llm-system-prompt",
    "x-mcp-delegate",
    "x-webhook-callback",
    "x-callback-url",
];

/// Tamper-evident in-memory SHA-256 hash-chained audit ledger (`EU CRA Annex I (2)(i)` /
/// `SWIFT CSP 6.4` / `CMMC 2.0 AU.L2-3.3.8`) recording cryptographic request/mutation metadata
/// with zero PII or payload plaintext exposure.
#[derive(Debug, Clone)]
pub struct AuditHashChain {
    seq: u64,
    tip_sha256: String,
}

impl Default for AuditHashChain {
    fn default() -> Self {
        Self {
            seq: 0,
            tip_sha256: "0".repeat(64),
        }
    }
}

impl AuditHashChain {
    pub fn record_event(
        &mut self,
        method: &str,
        path: &str,
        status: u16,
        caller_key_id: &str,
        request_nonce: &str,
    ) -> String {
        self.seq = self.seq.saturating_add(1);
        let preimage = format!(
            "ADAMANT-AUDIT-V1\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            self.seq, self.tip_sha256, method, path, status, caller_key_id, request_nonce
        );
        self.tip_sha256 = crate::sha256_hex(preimage.as_bytes());
        self.header_token()
    }

    pub fn header_token(&self) -> String {
        format!("{}:{}", self.seq, self.tip_sha256)
    }
}

pub fn is_prohibited_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FE00}'..='\u{FE0F}'
                | '\u{FEFF}'
                | '\u{FFF0}'..='\u{FFFF}'
                | '\u{E0000}'..='\u{E007F}'
                | '\u{E0100}'..='\u{E01EF}'
        )
}

pub fn is_prototype_pollution_key(key: &str) -> bool {
    matches!(key, "__proto__" | "constructor" | "prototype")
}

pub fn json_nesting_depth(val: &Value) -> usize {
    match val {
        Value::Array(arr) => 1 + arr.iter().map(json_nesting_depth).max().unwrap_or(0),
        Value::Object(map) => 1 + map.values().map(json_nesting_depth).max().unwrap_or(0),
        _ => 0,
    }
}

pub fn json_total_keys(val: &Value) -> usize {
    match val {
        Value::Array(arr) => arr.iter().map(json_total_keys).sum(),
        Value::Object(map) => map.len() + map.values().map(json_total_keys).sum::<usize>(),
        _ => 0,
    }
}

/// Strictly parses UTF-8 JSON bytes while rejecting:
/// - invalid UTF-8 or unpaired UTF-16 surrogates (`\uD800`..`\uDFFF`),
/// - duplicate keys within any JSON object (`CWE-436` parser-differential / WAF bypass),
/// - JavaScript prototype-pollution keys (`__proto__`, `constructor`, `prototype`, `CWE-1321`),
/// - trailing non-whitespace tokens after the root JSON value.
pub fn parse_strict_json_bytes(bytes: &[u8]) -> Result<Value, &'static str> {
    let text = std::str::from_utf8(bytes).map_err(|_| "invalid UTF-8 encoding")?;
    if text.trim().is_empty() {
        return Err("empty JSON payload");
    }
    scan_json_no_duplicate_or_proto_keys(text)?;
    serde_json::from_str::<Value>(text).map_err(|_| "invalid JSON syntax or lone surrogate")
}

fn scan_json_no_duplicate_or_proto_keys(text: &str) -> Result<(), &'static str> {
    let bytes = text.as_bytes();
    let mut idx = 0usize;
    skip_ws(bytes, &mut idx);
    scan_json_value(bytes, &mut idx)?;
    skip_ws(bytes, &mut idx);
    if idx != bytes.len() {
        return Err("trailing data after root JSON value");
    }
    Ok(())
}

fn skip_ws(bytes: &[u8], idx: &mut usize) {
    while *idx < bytes.len() && matches!(bytes[*idx], b' ' | b'\t' | b'\r' | b'\n') {
        *idx += 1;
    }
}

fn scan_json_value(bytes: &[u8], idx: &mut usize) -> Result<(), &'static str> {
    skip_ws(bytes, idx);
    if *idx >= bytes.len() {
        return Err("unexpected EOF in JSON");
    }
    match bytes[*idx] {
        b'{' => scan_json_object(bytes, idx),
        b'[' => scan_json_array(bytes, idx),
        b'"' => {
            let _ = parse_json_string_token(bytes, idx)?;
            Ok(())
        }
        b't' => consume_literal(bytes, idx, b"true"),
        b'f' => consume_literal(bytes, idx, b"false"),
        b'n' => consume_literal(bytes, idx, b"null"),
        b'-' | b'0'..=b'9' => scan_json_number(bytes, idx),
        _ => Err("unexpected token in JSON"),
    }
}

fn scan_json_object(bytes: &[u8], idx: &mut usize) -> Result<(), &'static str> {
    *idx += 1; // '{'
    skip_ws(bytes, idx);
    if *idx < bytes.len() && bytes[*idx] == b'}' {
        *idx += 1;
        return Ok(());
    }
    let mut seen_keys = std::collections::HashSet::new();
    loop {
        skip_ws(bytes, idx);
        if *idx >= bytes.len() || bytes[*idx] != b'"' {
            return Err("expected JSON object key string");
        }
        let key = parse_json_string_token(bytes, idx)?;
        if is_prototype_pollution_key(&key) {
            return Err("prototype pollution key prohibited");
        }
        if !seen_keys.insert(key) {
            return Err("duplicate JSON object key prohibited");
        }
        skip_ws(bytes, idx);
        if *idx >= bytes.len() || bytes[*idx] != b':' {
            return Err("expected ':' after object key");
        }
        *idx += 1;
        scan_json_value(bytes, idx)?;
        skip_ws(bytes, idx);
        if *idx >= bytes.len() {
            return Err("unterminated JSON object");
        }
        match bytes[*idx] {
            b',' => *idx += 1,
            b'}' => {
                *idx += 1;
                return Ok(());
            }
            _ => return Err("expected ',' or '}' in JSON object"),
        }
    }
}

fn scan_json_array(bytes: &[u8], idx: &mut usize) -> Result<(), &'static str> {
    *idx += 1; // '['
    skip_ws(bytes, idx);
    if *idx < bytes.len() && bytes[*idx] == b']' {
        *idx += 1;
        return Ok(());
    }
    loop {
        scan_json_value(bytes, idx)?;
        skip_ws(bytes, idx);
        if *idx >= bytes.len() {
            return Err("unterminated JSON array");
        }
        match bytes[*idx] {
            b',' => *idx += 1,
            b']' => {
                *idx += 1;
                return Ok(());
            }
            _ => return Err("expected ',' or ']' in JSON array"),
        }
    }
}

fn parse_json_string_token(bytes: &[u8], idx: &mut usize) -> Result<String, &'static str> {
    let start = *idx;
    *idx += 1; // '"'
    while *idx < bytes.len() {
        let b = bytes[*idx];
        if b == b'\\' {
            *idx += 2;
            if *idx > bytes.len() {
                return Err("unterminated escape in JSON string");
            }
        } else if b == b'"' {
            *idx += 1;
            let raw_slice =
                std::str::from_utf8(&bytes[start..*idx]).map_err(|_| "invalid UTF-8")?;
            return serde_json::from_str::<String>(raw_slice)
                .map_err(|_| "invalid JSON string or lone surrogate");
        } else if b < 0x20 {
            return Err("unescaped control character in JSON string");
        } else {
            *idx += 1;
        }
    }
    Err("unterminated JSON string")
}

fn consume_literal(bytes: &[u8], idx: &mut usize, lit: &[u8]) -> Result<(), &'static str> {
    if bytes.get(*idx..*idx + lit.len()) == Some(lit) {
        *idx += lit.len();
        Ok(())
    } else {
        Err("invalid JSON literal")
    }
}

fn scan_json_number(bytes: &[u8], idx: &mut usize) -> Result<(), &'static str> {
    let start = *idx;
    while *idx < bytes.len()
        && matches!(
            bytes[*idx],
            b'-' | b'+' | b'0'..=b'9' | b'.' | b'e' | b'E'
        )
    {
        *idx += 1;
    }
    if *idx == start {
        Err("invalid JSON number")
    } else {
        Ok(())
    }
}

/// Inspects a raw URI path-and-query for path traversal, double-encoding, null bytes,
/// semicolon matrix parameters, query-string credential leaks, and HTTP Parameter Pollution.
pub fn check_uri_hygiene(path_and_query: &str) -> Result<(), &'static str> {
    let (raw_path, raw_query) = match path_and_query.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path_and_query, None),
    };
    let lower_path = raw_path.to_ascii_lowercase();
    if lower_path.contains("..")
        || lower_path.contains("%2e")
        || lower_path.contains("%252e")
        || lower_path.contains('\\')
        || lower_path.contains("%5c")
        || lower_path.contains("%00")
        || lower_path.contains('\0')
        || lower_path.contains("%2f")
        || lower_path.contains(';')
        || lower_path.contains("//")
    {
        return Err("prohibited traversal, encoding, or matrix-parameter sequence in URI path");
    }

    if let Some(q) = raw_query {
        let lower_q = q.to_ascii_lowercase();
        if lower_q.contains("%00") || q.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err("control or null byte in query string");
        }
        let mut seen_params = std::collections::HashSet::new();
        for pair in q.split('&').filter(|s| !s.is_empty()) {
            let key = pair.split_once('=').map_or(pair, |(k, _)| k);
            let key_lower = key.to_ascii_lowercase();
            if matches!(
                key_lower.as_str(),
                "api_key"
                    | "apikey"
                    | "access_token"
                    | "token"
                    | "auth"
                    | "password"
                    | "secret"
                    | "client_secret"
                    | "jwt"
                    | "bearer"
                    | "redirect"
                    | "redirect_uri"
                    | "return_url"
                    | "next"
                    | "callback"
                    | "callback_url"
                    | "webhook"
                    | "webhook_url"
                    | "prompt"
                    | "system_prompt"
            ) {
                return Err("prohibited credential, callback, prompt, or redirect parameter in query string");
            }
            if !seen_params.insert(key_lower) {
                return Err("duplicate query parameter (HTTP Parameter Pollution) prohibited");
            }
        }
    }
    Ok(())
}

/// Validates an `Idempotency-Key` header value for high-entropy length and printable ASCII safety.
pub fn validate_idempotency_key_str(val: &str) -> bool {
    let len = val.len();
    (8..=128).contains(&len)
        && val
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b';' && b != b'\'' && b != b'"')
}

fn value_kind(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}
