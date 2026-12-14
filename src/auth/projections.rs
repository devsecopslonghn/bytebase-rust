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
        statement(&format!(r"{LITERAL}(?:[ \t]+(?i-u:AS)[ \t]+{alias})?"))
    });
    let mut statements = Vec::new();
    visit(sql, &SELECT, |s| {
        statements.push(s);
        statements.len() <= 32
    })
    .then_some(statements)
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
