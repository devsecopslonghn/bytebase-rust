//! Bounded PostgreSQL backup ranges. Reject the whole script if a write
//! cannot be classified, even if an earlier command matched the log.
use crate::auth::rollouts::postgres_dml::{IDENTIFIER, advance, assigned_value, identifier};
use regex::Regex;
use std::sync::LazyLock;

type Position = (u64, u64);

static DML: LazyLock<Regex> = LazyLock::new(|| {
    let table = format!(r"(?:(?:{IDENTIFIER})\.)?{IDENTIFIER}");
    let value = assigned_value(IDENTIFIER);
    let pair = format!(r"{IDENTIFIER}\s*=\s*{value}");
    let predicate = crate::auth::rollouts::postgres_dml::predicate();
    let update = format!(r"UPDATE\s+({table})\s+SET\s+({pair}(?:\s*,\s*{pair})*)");
    let delete = format!(r"DELETE\s+FROM\s+({table})");
    Regex::new(&format!(
        r"(?i-u)^(?:{update}|{delete})(?:\s+WHERE\s+{predicate})?(?:\s*;|\s*\z)"
    ))
    .unwrap()
});
static FIELD: LazyLock<Regex> = LazyLock::new(|| {
    let value = assigned_value(IDENTIFIER);
    Regex::new(&format!(r"(?i-u)({IDENTIFIER})\s*=\s*{value}")).unwrap()
});
static PART: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&format!(r"(?i-u){IDENTIFIER}")).unwrap());

pub(super) struct Write<'a> {
    pub sql: &'a str,
    pub schema: Option<String>,
    pub table: String,
    pub fields: Vec<String>,
}

pub(super) fn parse(mut rest: &str, from: Position, to: Position) -> Option<Vec<Write<'_>>> {
    if rest.len() > 8192 {
        return None;
    }
    let mut writes = Vec::new();
    let mut position = (1, 0);
    loop {
        let body = rest.trim_ascii_start();
        if body.is_empty() {
            break;
        }
        position = advance(position, &rest[..rest.len() - body.len()]);
        let captures = DML.captures(body)?;
        if let Some(assignments) = captures.get(2)
            && !crate::auth::rollouts::postgres_dml::valid_defaults(assignments.as_str())
        {
            return None;
        }
        let command = captures.get(0)?.as_str();
        let original = command.strip_suffix(';').unwrap_or(command);
        let (line, col) = advance(position, original.trim_ascii_end());
        if position >= from && (line, col + 1) <= to {
            let relation = captures.get(1).or_else(|| captures.get(3))?.as_str();
            let mut parts = PART.find_iter(relation).map(|m| identifier(m.as_str()));
            let first = parts.next()?;
            let (schema, table) = match parts.next() {
                Some(name) => (Some(first), name),
                None => (None, first),
            };
            let mut fields = Vec::new();
            if let Some(assignments) = captures.get(2) {
                for pair in FIELD.captures_iter(assignments.as_str()) {
                    fields.push(identifier(&pair[1]));
                }
                if fields.is_empty() {
                    return None;
                }
            }
            writes.push(Write {
                sql: original.trim_end(),
                schema,
                table,
                fields,
            });
        }
        position = advance(position, command);
        rest = &body[command.len()..];
    }
    Some(writes)
}

// Keep the preview comment inert even for overlapping delimiters.
pub(super) fn comment(writes: &[Write<'_>]) -> String {
    let sql = writes.iter().map(|w| w.sql).collect::<Vec<_>>().join(";\n");
    let mut out = String::new();
    let mut previous = None;
    for (index, ch) in sql.chars().enumerate() {
        if index == 1000 {
            out.push_str("...");
            break;
        }
        if matches!((previous, ch), (Some('/'), '*') | (Some('*'), '/')) {
            out.push(' ');
        }
        out.push(ch);
        previous = Some(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn selected_range_honors_quoted_delimiters_and_end_column() {
        let sql = "DELETE FROM users WHERE id=7;\r\n  UPDATE \"Mix.ed\".t SET a='é; b=42',\"C\"=false WHERE id=2;";
        let end = sql.lines().last().unwrap().chars().count() as u64;
        let selected = parse(sql, (2, 2), (2, end)).unwrap();
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].schema.as_deref(), Some("Mix.ed"));
        assert_eq!(selected[0].fields, ["a", "C"]);
        assert!(parse(sql, (2, 2), (2, end - 1)).unwrap().is_empty());
    }
    #[test]
    fn null_expressions_contribute_only_assignment_targets() {
        let sql = r#"UPDATE public.x SET a=COALESCE(b,'c=7,;'),"D"=NULLIF("E", 2), f=DEFAULT WHERE id=1;"#;
        let writes = parse(sql, (1, 0), (2, 0)).unwrap();
        assert_eq!(writes[0].fields, ["a", "D", "f"]);
        assert!(
            parse(
                &format!("{sql} UPDATE x SET b=COALESCE(c, now());"),
                (1, 0),
                (2, 0)
            )
            .is_none()
        );
    }

    #[test]
    fn no_partial_or_active_comment() {
        let sql = "UPDATE x SET a='/*/ */' WHERE id=2;";
        let writes = parse(sql, (1, 0), (2, 0)).unwrap();
        assert_eq!(comment(&writes), "UPDATE x SET a='/ * / * /' WHERE id=2");
        let batch = format!("{sql} UPDATE x SET b=b+1;");
        let writes = parse(&batch, (1, 0), (2, 0)).unwrap();
        assert_eq!(writes[1].fields, ["b"]);
        assert!(parse(&format!("{batch} UPDATE x SET c=c+now();"), (1, 0), (2, 0)).is_none());
    }
}
