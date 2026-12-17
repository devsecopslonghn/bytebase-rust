use crate::auth::wire::bytebase::v1::SQLReviewRule;
use connectrpc::ConnectError;
use regex::Regex;
use serde_json::{Value, json};
use std::sync::LazyLock;

pub(super) fn payload(rules: &[SQLReviewRule]) -> Result<String, ConnectError> {
    if rules.is_empty() {
        return Err(ConnectError::invalid_argument(
            "invalid payload, rule list cannot be empty",
        ));
    }
    let mut values = Vec::with_capacity(rules.len());
    for rule in rules {
        let value = json!(rule);
        let kind = value
            .get("type")
            .map(|t| {
                t.as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| t.to_string())
            })
            .unwrap_or_else(|| "TYPE_UNSPECIFIED".into());
        if rule.level.to_i32() == 0 {
            return Err(ConnectError::invalid_argument(format!(
                "invalid rule level: LEVEL_UNSPECIFIED is not allowed for rule {kind:?}"
            )));
        }
        if rule.r#type.to_i32() == 0 {
            return Err(ConnectError::invalid_argument(
                "invalid rule type: TYPE_UNSPECIFIED is not allowed",
            ));
        }
        if rule.engine.to_i32() == 0 {
            return Err(ConnectError::invalid_argument(format!(
                "invalid rule engine: ENGINE_UNSPECIFIED is not allowed for rule {kind:?}"
            )));
        }
        validate(&kind, &value, rule.payload.is_some()).map_err(ConnectError::invalid_argument)?;
        values.push(value);
    }
    Ok(json!({"sqlReviewRules":values}).to_string())
}

fn validate(kind: &str, value: &Value, has_payload: bool) -> Result<(), String> {
    let require = |key: &str, label: &str| {
        value
            .get(key)
            .ok_or_else(|| format!("rule {kind} requires {label} payload"))
    };
    match kind {
        "NAMING_TABLE"
        | "NAMING_COLUMN"
        | "NAMING_COLUMN_AUTO_INCREMENT"
        | "NAMING_INDEX_FK"
        | "NAMING_INDEX_IDX"
        | "NAMING_INDEX_UK"
        | "NAMING_INDEX_PK"
        | "TABLE_DROP_NAMING_CONVENTION" => {
            let data = require("namingPayload", "naming")?;
            let pattern = data["format"].as_str().unwrap_or("");
            let max = data["maxLength"].as_i64().unwrap_or(0);
            if pattern.is_empty() && max <= 0 {
                return Err(format!(
                    "naming rule must specify either format or max_length for rule {kind}"
                ));
            }
            if matches!(
                kind,
                "NAMING_TABLE" | "NAMING_COLUMN" | "NAMING_COLUMN_AUTO_INCREMENT"
            ) {
                Regex::new(pattern).map_err(|e| {
                    let raw = e.to_string();
                    let detail = if raw.ends_with("unclosed character class") {
                        let start = pattern.rfind('[').unwrap_or(0);
                        format!(
                            "error parsing regexp: missing closing ]: `{}`",
                            &pattern[start..]
                        )
                    } else if raw.ends_with("unclosed group") {
                        format!("error parsing regexp: missing closing ): `{pattern}`")
                    } else {
                        raw
                    };
                    format!(
                        "invalid naming rule format pattern {pattern:?} for rule {kind}: {detail}"
                    )
                })?;
            } else {
                static TOKEN: LazyLock<Regex> =
                    LazyLock::new(|| Regex::new(r"\{\{[^{}]+\}\}").unwrap());
                for token in TOKEN.find_iter(pattern).map(|m| m.as_str()) {
                    let valid = match kind {
                        "NAMING_INDEX_FK" => matches!(
                            token,
                            "{{referencing_table}}"
                                | "{{referencing_column}}"
                                | "{{referenced_table}}"
                                | "{{referenced_column}}"
                        ),
                        "NAMING_INDEX_IDX" | "NAMING_INDEX_PK" | "NAMING_INDEX_UK" => {
                            matches!(token, "{{table}}" | "{{column_list}}")
                        }
                        _ => false,
                    };
                    if !valid {
                        return Err(format!("invalid template token {token} for rule {kind}"));
                    }
                }
            }
            if max < 0 {
                return Err(format!(
                    "naming rule max_length cannot be negative for rule {kind}, got {max}"
                ));
            }
        }
        "STATEMENT_INSERT_ROW_LIMIT"
        | "STATEMENT_AFFECTED_ROW_LIMIT"
        | "STATEMENT_WHERE_MAXIMUM_LOGICAL_OPERATOR_COUNT"
        | "STATEMENT_MAXIMUM_STATEMENTS_IN_TRANSACTION"
        | "BUILTIN_STATEMENT_MAXIMUM_SQL_SIZE"
        | "COLUMN_MAXIMUM_CHARACTER_LENGTH"
        | "COLUMN_MAXIMUM_VARCHAR_LENGTH"
        | "COLUMN_AUTO_INCREMENT_INITIAL_VALUE"
        | "INDEX_KEY_NUMBER_LIMIT"
        | "INDEX_TOTAL_NUMBER_LIMIT"
        | "TABLE_TEXT_FIELDS_TOTAL_LENGTH"
        | "TABLE_LIMIT_SIZE"
        | "SYSTEM_COMMENT_LENGTH"
        | "ADVICE_ONLINE_MIGRATION" => {
            let n = require("numberPayload", "number")?["number"]
                .as_i64()
                .unwrap_or(0);
            if n <= 0 {
                return Err(format!(
                    "number payload must be positive for rule {kind}, got {n}"
                ));
            }
        }
        "COLUMN_REQUIRED"
        | "COLUMN_TYPE_DISALLOW_LIST"
        | "INDEX_PRIMARY_KEY_TYPE_ALLOWLIST"
        | "INDEX_TYPE_ALLOW_LIST"
        | "SYSTEM_CHARSET_ALLOWLIST"
        | "SYSTEM_COLLATION_ALLOWLIST"
        | "SYSTEM_FUNCTION_DISALLOWED_LIST"
        | "TABLE_DISALLOW_DDL"
        | "TABLE_DISALLOW_DML" => {
            if require("stringArrayPayload", "string array")?["list"]
                .as_array()
                .is_none_or(Vec::is_empty)
            {
                return Err(format!(
                    "string array payload cannot be empty for rule {kind}"
                ));
            }
        }
        "COLUMN_COMMENT" | "TABLE_COMMENT" => {
            let n = require("commentConventionPayload", "comment convention")?["maxLength"]
                .as_i64()
                .unwrap_or(0);
            if n <= 0 {
                return Err(format!(
                    "comment convention max_length must be positive for rule {kind}, got {n}"
                ));
            }
        }
        "NAMING_IDENTIFIER_CASE" => {
            require("namingCasePayload", "naming case")?;
        }
        _ if value["type"].is_number() => return Err(format!("unknown rule type {kind}")),
        _ if has_payload => return Err(format!("rule {kind} should not have a payload")),
        _ => {}
    }
    Ok(())
}
