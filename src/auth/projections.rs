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
    static COLUMN: LazyLock<Regex> = LazyLock::new(|| {
        let alias = r#"(?:(?i-u:[a-z_][a-z_0-9]{0,62})|"(?:[^"\\\x00-\x1f]|"")+")"#;
        Regex::new(&format!(r"\A({LITERAL})(?:[ \t]+(?i-u:AS)[ \t]+{alias})?")).unwrap()
    });
    static SELECT: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\A(?i-u:SELECT)[ \t\r\n]+").unwrap());
    static UNION: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\A[ \t\r\n]+(?i-u:UNION)[ \t\r\n]+(?i-u:ALL)[ \t\r\n]+").unwrap()
    });
    // Ordinals refer only to projected values. Named expressions and
    // functions could introduce dependencies outside the authorized batch.
    static ORDER: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\A(?i-u:[ \t\r\n]+ORDER[ \t\r\n]+BY[ \t\r\n]+)").unwrap());
    static KEY: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\A(?i-u:([1-9][0-9]{0,2})(?:[ \t\r\n]+(?:ASC|DESC))?(?:[ \t\r\n]+NULLS[ \t\r\n]+(?:FIRST|LAST))?)").unwrap()
    });
    static END: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\A(?i-u:(?:[ \t\r\n]+LIMIT[ \t\r\n]+[0-9]{1,9})?(?:[ \t\r\n]+OFFSET[ \t\r\n]+[0-9]{1,9})?[ \t\r\n]*)(?:;|\z)").unwrap()
    });
    const SPACE: [char; 4] = [' ', '\t', '\r', '\n'];
    let mut statements = Vec::new();
    let mut rest = sql.trim_end_matches(SPACE);
    while !rest.is_empty() {
        if statements.len() >= 32 {
            return None;
        }
        let original = rest;
        rest = rest.trim_start_matches(SPACE);
        let mut columns = Vec::new();
        for arm in 0..32 {
            rest = &rest[SELECT.find(rest)?.end()..];
            let mut width = 0;
            loop {
                let col = COLUMN.captures(rest)?;
                let value = &col[1];
                // PostgreSQL resolves chained UNIONs left to right. Two
                // leading untyped NULLs resolve to text before the next arm.
                let class = if value.eq_ignore_ascii_case("null") {
                    None
                } else if value.starts_with('\'') {
                    Some("text")
                } else if value.as_bytes()[0].is_ascii_alphabetic() {
                    Some("bool")
                } else {
                    Some("number")
                };
                if arm == 0 {
                    columns.push(class);
                } else {
                    let current = columns.get_mut(width)?;
                    match (*current, class) {
                        (None, None) => *current = Some("text"),
                        (None, known) => *current = known,
                        (Some(a), Some(b)) if a != b => return None,
                        _ => {}
                    }
                }
                width += 1;
                rest = &rest[col.get(0)?.end()..];
                let Some(next) = rest.trim_start_matches(SPACE).strip_prefix(',') else {
                    break;
                };
                rest = next.trim_start_matches(SPACE);
            }
            if width != columns.len() {
                return None;
            }
            let Some(join) = UNION.find(rest) else { break };
            if arm == 31 || width > 64 {
                return None;
            }
            rest = &rest[join.end()..];
        }
        if let Some(order) = ORDER.find(rest) {
            rest = &rest[order.end()..];
            let mut keys = 0;
            loop {
                let key = KEY.captures(rest)?;
                keys += 1;
                if keys > 16 || key[1].parse::<usize>().ok()? > columns.len() {
                    return None;
                }
                rest = &rest[key.get(0)?.end()..];
                let Some(next) = rest.trim_start_matches(SPACE).strip_prefix(',') else {
                    break;
                };
                rest = next.trim_start_matches(SPACE);
            }
        }
        rest = &rest[END.find(rest)?.end()..];
        statements.push(&original[..original.len() - rest.len()]);
    }
    (!statements.is_empty()).then_some(statements)
}

// Match LIMIT and an optional trailing OFFSET only on validated projections.
// A quoted literal or alias would end in a quote instead of a digit.
pub(super) fn limit_projection(sql: &str, limit: i32) -> std::borrow::Cow<'_, str> {
    static LIMIT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i-u:[ \t\r\n]+LIMIT[ \t\r\n]+([0-9]{1,9})(?:[ \t\r\n]+OFFSET[ \t\r\n]+[0-9]{1,9})?)\z").unwrap()
    });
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
        return format!("{}{limit}{}", &body[..value.start()], &sql[value.end()..]).into();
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
    fn editor_sort_keys_are_bounded_by_the_projection() {
        let sql = "SELECT 1,'a' UNION ALL SELECT 2,NULL ORDER BY 2 DESC NULLS LAST, 1 ASC LIMIT 30 OFFSET 1;";
        assert_eq!(projection_statements(sql).unwrap(), [sql]);
        assert!(!constant_projections(sql));
        assert_eq!(limit_projection(sql, 2), sql.replace("30", "2"));
        assert_eq!(limit_projection(sql, 40), sql);
        assert_eq!(
            limit_projection("SELECT 8 OFFSET 1;", 2),
            "SELECT 8 OFFSET 1 LIMIT 2;"
        );
        for tail in [
            "ORDER BY 0",
            "ORDER BY 2",
            "ORDER BY 1,",
            "ORDER BY random()",
            "ORDER BY 1 LIMIT 2 OFFSET -1",
            "OFFSET 1; UPDATE t SET x=1",
            "LIMIT 2 OFFSET 1 LIMIT 5",
            "ORDER BY 1 NULLS",
            "ORDER BY 1 ASC DESC",
        ] {
            assert!(projection_statements(&format!("SELECT 1 {tail}")).is_none());
        }
    }

    #[test]
    fn union_columns_preserve_quoted_delimiters_and_type_boundaries() {
        let sql = r#"SELECT NULL AS id, 'x,; UNION ALL SELECT' AS "a,""b" UNION ALL SELECT 2, 'two'; SELECT TRUE;"#;
        let parts = projection_statements(sql).unwrap();
        assert_eq!(parts.len(), 2);
        assert_eq!(parts.concat(), sql);
        assert!(!constant_projections(sql));
        assert!(
            projection_statements("SELECT NULL UNION ALL SELECT NULL UNION ALL SELECT 'ok'")
                .is_some()
        );
        for bad in [
            "SELECT 1, TRUE UNION ALL SELECT 2;",
            "SELECT 1 UNION ALL SELECT 2, TRUE;",
            "SELECT 1 UNION ALL SELECT TRUE;",
            "SELECT '2' UNION ALL SELECT 2;",
            "SELECT NULL UNION ALL SELECT NULL UNION ALL SELECT 2;",
            "SELECT 1 UNION ALL SELECT 2 FROM accounts;",
            "SELECT 1 UNION ALL SELECT 2; DELETE FROM accounts;",
            "SELECT 1 UNION ALL SELECT current_user;",
            "SELECT 1 UNION ALL SELECT 2 LIMIT 3 OFFSET 1+1;",
            "SELECT 1 UNION ALL SELECT 2 UNION ALL",
        ] {
            assert!(projection_statements(bad).is_none(), "{bad}");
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
