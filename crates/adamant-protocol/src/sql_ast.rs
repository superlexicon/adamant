use serde::{Deserialize, Serialize};
use sqlparser::ast::{
    Expr, Ident, Query, SelectItem, SetExpr, Statement, TableFactor, Value as SqlValue, VisitMut,
    VisitorMut,
};
use sqlparser::dialect::{Dialect, MySqlDialect, PostgreSqlDialect};
use sqlparser::parser::Parser;
use std::ops::ControlFlow;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SqlAuditError {
    #[error("SQL parse error: {0}")]
    ParseError(String),
    #[error("empty SQL statement")]
    EmptyStatement,
    #[error("multi-statement SQL batch prohibited (found {0} statements)")]
    MultiStatementProhibited(usize),
    #[error("raw inline literal values prohibited; must use bind placeholders ($1, ?)")]
    InlineLiteralsDetected,
    #[error("system catalog access prohibited: {0}")]
    SystemCatalogProhibited(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SqlAstAnalysis {
    pub fingerprint: String,
    pub had_inline_literals: bool,
    pub had_placeholders: bool,
}

struct LiteralNormalizer {
    placeholder_index: usize,
    had_inline_literals: bool,
    had_placeholders: bool,
    prohibited_catalog: Option<String>,
    strip_backtick_quotes: bool,
}

impl LiteralNormalizer {
    fn next_placeholder(&mut self) -> Expr {
        self.placeholder_index += 1;
        Expr::Value(SqlValue::Placeholder(format!("${}", self.placeholder_index)))
    }

    fn strip_ident_backticks(&self, ident: &mut Ident) {
        if self.strip_backtick_quotes && ident.quote_style == Some('`') {
            ident.quote_style = None;
        }
    }
}

impl VisitorMut for LiteralNormalizer {
    type Break = ();

    fn pre_visit_table_factor(&mut self, table_factor: &mut TableFactor) -> ControlFlow<Self::Break> {
        if let TableFactor::Table { name, .. } = table_factor {
            for ident in &mut name.0 {
                self.strip_ident_backticks(ident);
            }
            let lower = name.to_string().to_ascii_lowercase();
            if lower.contains("pg_catalog")
                || lower.contains("information_schema")
                || lower.contains("pg_shadow")
                || lower.contains("performance_schema")
                || lower == "mysql"
                || lower.starts_with("mysql.")
                || lower == "sys"
                || lower.starts_with("sys.")
            {
                self.prohibited_catalog = Some(lower);
            }
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expr: &mut Expr) -> ControlFlow<Self::Break> {
        match expr {
            Expr::Identifier(ident) => {
                self.strip_ident_backticks(ident);
            }
            Expr::CompoundIdentifier(idents) => {
                for ident in idents {
                    self.strip_ident_backticks(ident);
                }
            }
            Expr::Value(val) => match val {
                SqlValue::Placeholder(_) => {
                    self.had_placeholders = true;
                    *expr = self.next_placeholder();
                }
                SqlValue::Null => {}
                _ => {
                    self.had_inline_literals = true;
                    *expr = self.next_placeholder();
                }
            },
            _ => {}
        }
        ControlFlow::Continue(())
    }
}

/// Parses a single PostgreSQL/SQLite SQL statement, rejects multi-statement batches and system catalog queries,
/// detects unparameterized inline literals, and produces a normalized AST structural fingerprint.
pub fn analyze_sql_ast(sql: &str) -> Result<SqlAstAnalysis, SqlAuditError> {
    analyze_sql_ast_with_dialect(&PostgreSqlDialect {}, sql, false)
}

/// Parses a single MariaDB / MySQL SQL statement (`?` bind placeholders & backtick-quoted identifiers),
/// rejects stacked batches and `mysql.*`/`information_schema`/`performance_schema`/`sys.*` catalog access,
/// detects inline literals, and normalizes placeholders (`?` -> `$1, $2, ...`) into a canonical AST fingerprint.
pub fn analyze_mysql_sql_ast(sql: &str) -> Result<SqlAstAnalysis, SqlAuditError> {
    analyze_sql_ast_with_dialect(&MySqlDialect {}, sql, true)
}

fn analyze_sql_ast_with_dialect(
    dialect: &dyn Dialect,
    sql: &str,
    strip_backtick_quotes: bool,
) -> Result<SqlAstAnalysis, SqlAuditError> {
    let mut statements =
        Parser::parse_sql(dialect, sql).map_err(|e| SqlAuditError::ParseError(e.to_string()))?;

    if statements.is_empty() {
        return Err(SqlAuditError::EmptyStatement);
    }
    if statements.len() > 1 {
        return Err(SqlAuditError::MultiStatementProhibited(statements.len()));
    }

    let mut stmt: Statement = statements.remove(0);
    if strip_backtick_quotes
        && let Statement::Insert(ins) = &mut stmt
    {
        for ident in &mut ins.table_name.0 {
            if ident.quote_style == Some('`') {
                ident.quote_style = None;
            }
        }
        for col in &mut ins.columns {
            if col.quote_style == Some('`') {
                col.quote_style = None;
            }
        }
    }

    let mut visitor = LiteralNormalizer {
        placeholder_index: 0,
        had_inline_literals: false,
        had_placeholders: false,
        prohibited_catalog: None,
        strip_backtick_quotes,
    };
    let _ = stmt.visit(&mut visitor);

    if let Some(cat) = visitor.prohibited_catalog {
        return Err(SqlAuditError::SystemCatalogProhibited(cat));
    }

    // Also normalize top-level query projection/limit formatting via Statement Display
    let _ = (&stmt as &dyn std::fmt::Display, normalize_hint(&stmt));

    Ok(SqlAstAnalysis {
        fingerprint: stmt.to_string(),
        had_inline_literals: visitor.had_inline_literals,
        had_placeholders: visitor.had_placeholders,
    })
}

fn normalize_hint(stmt: &Statement) -> usize {
    match stmt {
        Statement::Query(q) => count_query_items(q),
        _ => 0,
    }
}

fn count_query_items(q: &Query) -> usize {
    match q.body.as_ref() {
        SetExpr::Select(s) => s
            .projection
            .iter()
            .filter(|p| matches!(p, SelectItem::UnnamedExpr(_) | SelectItem::Wildcard(_)))
            .count(),
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::*;

    #[test]
    fn test_pki_request_and_response_signing_and_envelope_encryption() {
        let client = generate_identity_keys();
        let server = generate_identity_keys();

        let plaintext = br#"{"title":"Quarterly Audit","classification":"CONFIDENTIAL"}"#;
        let req_aad = b"POST:/v1/records";
        let env = encrypt_envelope("client-1", &server.x25519_public_hex, req_aad, plaintext)
            .expect("encrypt envelope");
        let body_bytes = serde_json::to_vec(&env).expect("serialize envelope");

        let nonce = generate_nonce_hex();
        let now = 1_750_000_000;
        let signed = sign_http_request(
            &client.ed25519_signing_hex,
            "client-1",
            "POST",
            "/v1/records",
            &body_bytes,
            now,
            nonce.clone(),
        )
        .expect("sign request");

        verify_http_request_signature(
            &client.ed25519_public_hex,
            &signed,
            "POST",
            "/v1/records",
            &body_bytes,
            now + 5,
            60,
        )
        .expect("verify signature");

        // Stale clock skew fails
        assert!(matches!(
            verify_http_request_signature(
                &client.ed25519_public_hex,
                &signed,
                "POST",
                "/v1/records",
                &body_bytes,
                now + 120,
                60,
            ),
            Err(CryptoError::ClockSkewExceeded)
        ));

        // Decrypt envelope on server
        let decrypted =
            decrypt_envelope(&server.x25519_secret_hex, &env, req_aad).expect("decrypt");
        assert_eq!(decrypted, plaintext);

        // Sign response bound to client request nonce
        let resp_body = b"encrypted-response";
        let resp_sig = sign_http_response(
            &server.ed25519_signing_hex,
            "srv-main",
            201,
            &nonce,
            resp_body,
            now + 1,
        )
        .expect("sign response");
        verify_http_response_signature(
            &server.ed25519_public_hex,
            &resp_sig,
            201,
            &nonce,
            resp_body,
        )
        .expect("verify response");
    }

    #[test]
    fn test_sql_ast_fingerprinting_and_literal_detection() {
        let safe = analyze_sql_ast("SELECT id, title FROM records WHERE owner_id = $1 AND archived = $2")
            .expect("analyze parameterized sql");
        assert!(!safe.had_inline_literals);
        assert!(safe.had_placeholders);
        assert_eq!(
            safe.fingerprint,
            "SELECT id, title FROM records WHERE owner_id = $1 AND archived = $2"
        );

        let inline =
            analyze_sql_ast("SELECT id, title FROM records WHERE owner_id = 'abc' AND archived = false")
                .expect("analyze inline literal sql");
        assert!(inline.had_inline_literals);
        assert_eq!(inline.fingerprint, safe.fingerprint);

        // Altered boolean structure produces a distinct AST fingerprint
        let altered = analyze_sql_ast(
            "SELECT id, title FROM records WHERE owner_id = 'abc' OR 1 = 1",
        )
        .expect("analyze altered sql");
        assert_ne!(altered.fingerprint, safe.fingerprint);
    }
}
