//! Recognize whole constant SELECT batches without splitting string literals.
use regex::Regex;
use std::sync::LazyLock;

// Backslash escapes depend on server configuration. Only doubled quotes
// are unambiguous across the two supported SQL dialects.
const LITERAL: &str =
    r"(?:-?[0-9]{1,18}(?:\.[0-9]{1,18})?|(?i-u:TRUE|FALSE|NULL)|'(?:[^'\\\x00-\x1f]|'')*')";
fn statement(atom: &str) -> Regex {
    Regex::new(&format!(
        r"\A[ \t\r\n]*(?i-u:SELECT)[ \t\r\n]+{atom}(?:[ \t\r\n]*,[ \t\r\n]*{atom})*[ \t\r\n]*(?:;|\z)"
    )).unwrap()
}

pub(super) fn constant_projections(sql: &str) -> bool {
    static SELECT: LazyLock<Regex> = LazyLock::new(|| statement(LITERAL));
    visit(sql, &SELECT, |_| true)
}

// Only PostgreSQL uses this path. An explicit AS cannot consume a clause
// boundary. Keep the review and plan-check recognizer dialect-neutral.
pub(super) fn projection_statements(sql: &str) -> Option<Vec<&str>> {
    static SELECT: LazyLock<Regex> = LazyLock::new(|| {
        let alias = r#"(?:(?i-u:[a-z_][a-z_0-9]{0,62})|"(?:[^"\\\x00-\x1f]|"")+")"#;
        let ws = r"[ \t\r\n]";
        let atom = format!(r"{LITERAL}(?:[ \t]+(?i-u:AS)[ \t]+{alias})?");
        let columns = format!(r"{atom}(?:{ws}*,{ws}*{atom})*");
        // A bounded list of single integers has a fixed column count and
        // compatible types without needing set-operation type resolution.
        let integer = r"-?[0-9]{1,18}";
        let union = format!(
            r"{integer}(?:{ws}+(?i-u:UNION){ws}+(?i-u:ALL){ws}+(?i-u:SELECT){ws}+{integer}){{1,31}}"
        );
        Regex::new(&format!(
            r"\A{ws}*(?i-u:SELECT){ws}+(?:{columns}|{union})(?:{ws}+(?i-u:LIMIT){ws}+[0-9]{{1,9}})?{ws}*(?:;|\z)"
        )).unwrap()
    });
    let mut statements = Vec::new();
    visit(sql, &SELECT, |s| {
        statements.push(s);
        statements.len() <= 32
    })
    .then_some(statements)
}

// Called only for validated editor projections. A terminal integer LIMIT
// cannot be inside a literal or a quoted alias (both end in a quote).
pub(super) fn limit_projection(sql: &str, limit: i32) -> std::borrow::Cow<'_, str> {
    static LIMIT: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"[ \t\r\n]+(?i-u:LIMIT)[ \t\r\n]+([0-9]{1,9})\z").unwrap());
    if limit <= 0 {
        return sql.into();
    }
    let body = sql
        .strip_suffix(';')
        .unwrap_or(sql)
        .trim_end_matches([' ', '\t', '\r', '\n']);
    if let Some(captures) = LIMIT.captures(body) {
        let value = captures.get(1).unwrap();
        if value.as_str().parse::<i32>().unwrap() <= limit {
            return sql.into();
        }
        return format!("{}{limit}{}", &body[..value.start()], &sql[body.len()..]).into();
    }
    format!("{body} LIMIT {limit}{}", &sql[body.len()..]).into()
}

fn visit<'a>(sql: &'a str, select: &Regex, mut accept: impl FnMut(&'a str) -> bool) -> bool {
    let mut rest = sql.trim_end_matches([' ', '\t', '\r', '\n']);
    while let Some(m) = select.find(rest) {
        if !accept(m.as_str()) {
            return false;
        }
        rest = &rest[m.end()..];
        if rest.is_empty() {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_editor_sets_and_limits() {
        let sql = "SELECT 1 UNION ALL SELECT 2 limit 10 ;";
        assert!(projection_statements(sql).is_some());
        assert!(!constant_projections(sql));
        assert_eq!(limit_projection(sql, 20), sql);
        assert_eq!(
            limit_projection(sql, 1),
            "SELECT 1 UNION ALL SELECT 2 limit 1 ;"
        );
        assert_eq!(
            limit_projection("SELECT ' LIMIT 1';", 2),
            "SELECT ' LIMIT 1' LIMIT 2;"
        );
        assert_eq!(limit_projection("SELECT 3 LIMIT 0", 2), "SELECT 3 LIMIT 0");
        let max = format!("SELECT 1{}", " UNION ALL SELECT 2".repeat(31));
        assert!(projection_statements(&max).is_some());
        assert!(projection_statements(&format!("{max} UNION ALL SELECT 3")).is_none());
        for tail in [
            " LIMIT ALL",
            " LIMIT 1+1",
            " LIMIT 1 FROM x",
            " UNION ALL SELECT id FROM x",
            " UNION SELECT 1",
            " LIMIT 2; DELETE FROM x",
        ] {
            assert!(projection_statements(&format!("SELECT 1{tail}")).is_none());
        }
    }

    #[test]
    fn editor_aliases_do_not_expand_review_coverage() {
        let sql = r#"SELECT 1 AS "a;""b", 'x;y' AS txt; SELECT 2;"#;
        assert!(!constant_projections(sql));
        let statements = projection_statements(sql).unwrap();
        assert_eq!(statements.len(), 2);
        assert_eq!(statements[1], " SELECT 2;");
        for tail in [
            "x FROM tab",
            "x; DROP TABLE tab",
            "x -- skip",
            "x, other",
            "x/*",
        ] {
            assert!(projection_statements(&format!("SELECT 1 AS {tail}")).is_none());
        }
    }
}
