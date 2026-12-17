//! SQL summaries that need neither execution nor an EXPLAIN estimate.
use crate::auth::{postgres_types::preview_identifier, rollouts::mysql_insert};

pub(in crate::auth) enum Batch {
    Constants,
    Values {
        postgres: bool,
        tables: Vec<String>,
        rows: usize,
    },
}

/// Validated VALUES tuples with borrowed literals for catalog checks.
pub(in crate::auth) struct PgInsert<'a> {
    pub table: &'a str,
    pub fields: Vec<(&'a str, &'a str)>,
    rows: usize,
}

// Return the unconsumed batch. Match one literal at a time so punctuation
// inside a string never changes statement or tuple boundaries.
fn pg_values(sql: &str) -> Option<(PgInsert<'_>, &str)> {
    use regex::Regex;
    use std::sync::LazyLock;
    static HEADER: LazyLock<Regex> = LazyLock::new(|| {
        let id = r"[a-z_][a-z_0-9]{0,62}";
        Regex::new(&format!(
            r"\AINSERT INTO public\.({id}) ?\(({id}(?:, ?{id}){{0,15}})\) VALUES "
        ))
        .unwrap()
    });
    static VALUE: LazyLock<Regex> = LazyLock::new(|| {
        let text = crate::auth::rollouts::POSTGRES_TEXT;
        Regex::new(&format!(
            r"\A(?:-?(?:0|[1-9][0-9]{{0,8}})|TRUE|FALSE|NULL|DEFAULT|{text})"
        ))
        .unwrap()
    });
    let header = HEADER.captures(sql)?;
    let table = header.get(1)?.as_str();
    if !preview_identifier(table) {
        return None;
    }
    let mut columns = Vec::new();
    for name in header
        .get(2)?
        .as_str()
        .split(',')
        .map(str::trim_ascii_start)
    {
        if columns.contains(&name) || !preview_identifier(name) {
            return None;
        }
        columns.push(name);
    }
    let mut rest = &sql[header.get(0)?.end()..];
    let mut fields = Vec::new();
    let mut rows = 0;
    loop {
        if rows == 32 {
            return None;
        }
        rest = rest.strip_prefix('(')?;
        for (i, &name) in columns.iter().enumerate() {
            if i != 0 {
                rest = rest.strip_prefix(',')?;
            }
            rest = rest.strip_prefix(' ').unwrap_or(rest);
            let value = VALUE.find(rest)?.as_str();
            if value == "DEFAULT" && name == "id" {
                return None;
            }
            fields.push((name, value));
            rest = &rest[value.len()..];
        }
        rest = rest.strip_prefix(')')?;
        rows += 1;
        let Some(next) = rest.strip_prefix(',') else {
            break;
        };
        rest = next.strip_prefix(' ').unwrap_or(next);
    }
    Some((
        PgInsert {
            table,
            fields,
            rows,
        },
        rest,
    ))
}

pub(in crate::auth) fn review_insert(line: &str) -> Option<PgInsert<'_>> {
    let (insert, tail) = pg_values(line)?;
    (tail == ";" && !insert.fields.iter().any(|(_, v)| *v == "DEFAULT")).then_some(insert)
}

impl Batch {
    pub(in crate::auth) fn parse(sql: &str) -> Option<Self> {
        Self::parse_with(sql, |_, _, _| {})
    }

    // Release rules need the original statement boundaries. Summary-only
    // callers need no retained copy of the SQL.
    pub(in crate::auth) fn parse_with(
        sql: &str,
        mut visit: impl FnMut(usize, usize, usize),
    ) -> Option<Self> {
        if super::constant_projections(sql) {
            return Some(Self::Constants);
        }
        let sql = sql.trim_end_matches([' ', '\t', '\r', '\n']);
        let mut rest = sql.trim_start_matches([' ', '\t', '\r', '\n']);
        let postgres = rest.starts_with("INSERT INTO public.");
        let mut tables = Vec::new();
        let mut rows = 0;
        while !rest.is_empty() {
            if tables.len() == 32 {
                return None;
            }
            let start = sql.len() - rest.len();
            let previous = rows;
            if postgres {
                let (insert, tail) = pg_values(rest)?;
                rows += insert.rows;
                tables.push(insert.table.to_owned());
                rest = tail;
            } else {
                // MySQL accepts only integer and DEFAULT values here.
                let end = rest.find(';').unwrap_or(rest.len());
                let body = rest[..end].trim_ascii_end();
                let (table, _) = mysql_insert(body)?;
                tables.push(table.to_owned());
                rows += body.matches("),").count() + 1;
                rest = &rest[end..];
            }
            rest = rest.trim_start_matches([' ', '\t', '\r', '\n']);
            visit(start, sql.len() - rest.len(), rows - previous);
            if !rest.is_empty() {
                rest = rest
                    .strip_prefix(';')?
                    .trim_start_matches([' ', '\t', '\r', '\n']);
            }
        }
        if tables.is_empty() {
            return None;
        }
        tables.sort_unstable();
        tables.dedup();
        Some(Self::Values {
            postgres,
            tables,
            rows,
        })
    }

    pub(in crate::auth) fn affected_rows(&self, engine: &str) -> Option<usize> {
        match (self, engine) {
            (Self::Constants, _) => Some(0),
            (
                Self::Values {
                    postgres: true,
                    rows,
                    ..
                },
                "POSTGRES",
            )
            | (
                Self::Values {
                    postgres: false,
                    rows,
                    ..
                },
                "MYSQL" | "MARIADB",
            ) => Some(*rows),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_rules_use_statement_counts_and_utf8_byte_offsets() {
        let first = "INSERT INTO public.items (id, label) VALUES (1, 'a;b'),(2, 'Đà Nẵng')";
        let second = "INSERT INTO public.items (id) VALUES (3)";
        let sql = format!("  {first};\n  {second};");
        let mut parts = Vec::new();
        let batch = Batch::parse_with(&sql, |start, end, count| {
            parts.push((&sql[start..end], count))
        })
        .unwrap();
        assert_eq!(parts, [(first, 2), (second, 1)]);
        assert_eq!(batch.affected_rows("POSTGRES"), Some(3));
    }

    #[test]
    fn pg_values_preserve_tuple_and_statement_boundaries() {
        let sql = "INSERT INTO public.items (label, flag) VALUES ('a),(''x;y', TRUE), ('',FALSE);";
        let insert = review_insert(sql).unwrap();
        assert_eq!(insert.fields[0], ("label", "'a),(''x;y'"));
        assert_eq!(insert.fields.len(), 4);
        assert_eq!(
            Batch::parse(&sql.repeat(2))
                .unwrap()
                .affected_rows("POSTGRES"),
            Some(4)
        );
        for bad in [
            sql.replace("TRUE", "now()"),
            sql.replace("flag", "label"),
            sql.replace("FALSE", "FALSE,NULL"),
            sql.replace("TRUE", "1.5"),
            sql.replace("''x", "'x"),
            sql.replace(";", ";DELETE FROM x;"),
            sql.replace("''", "'\\x'"),
        ] {
            assert!(Batch::parse(&bad).is_none(), "{bad}");
        }
        assert!(review_insert(&sql.repeat(2)).is_none());
        assert!(review_insert(&sql.replace("FALSE", "DEFAULT")).is_none());
    }

    #[test]
    fn count_complete_values_batches_for_the_target_dialect() {
        let stmt = "INSERT INTO accounts (id, amount) VALUES (1, 5),(2, -1);";
        let pg = stmt.replace("accounts", "public.accounts");
        let summary = Batch::parse(&format!("{pg}\n{pg}")).unwrap();
        assert_eq!(summary.affected_rows("POSTGRES"), Some(4));
        assert_eq!(summary.affected_rows("MYSQL"), None);
        let summary = Batch::parse(stmt).unwrap();
        assert_eq!(summary.affected_rows("POSTGRES"), None);
        assert_eq!(summary.affected_rows("MYSQL"), Some(2));
        assert_eq!(summary.affected_rows("MARIADB"), Some(2));
        let combined = format!("{stmt}{}{stmt}", stmt.replace("accounts", "aa"));
        let Some(Batch::Values { tables, rows, .. }) = Batch::parse(&combined) else {
            panic!()
        };
        assert_eq!(tables, ["aa", "accounts"]);
        assert_eq!(rows, 6);
        for bad in [
            stmt.repeat(33),
            format!("{stmt};"),
            format!("{stmt}{pg}"),
            format!("{stmt} DELETE FROM accounts"),
            stmt.replace("5", "'a),('"),
            stmt.replace("5", "abs(1)"),
            stmt.replace("5", "5,1"),
            stmt.replace(";", " ON DUPLICATE KEY UPDATE amount=7"),
        ] {
            assert!(Batch::parse(&bad).is_none(), "{bad}");
        }
    }
}
