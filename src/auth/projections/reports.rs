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

impl Batch {
    pub(in crate::auth) fn parse(sql: &str) -> Option<Self> {
        if super::constant_projections(sql) {
            return Some(Self::Constants);
        }
        // Only the integer VALUES grammar can reach the counter. No comments,
        // strings, nested expressions or upsert clauses can hide delimiters.
        let sql = sql.trim_matches([' ', '\t', '\r', '\n']);
        let postgres = sql.starts_with("INSERT INTO public.");
        let mut tables = Vec::new();
        let mut rows = 0;
        for (index, stmt) in sql.strip_suffix(';').unwrap_or(sql).split(';').enumerate() {
            if index >= 32 {
                return None;
            }
            let stmt = stmt.trim_matches([' ', '\t', '\r', '\n']);
            let normalized;
            let body = if postgres {
                normalized = format!("INSERT INTO {}", stmt.strip_prefix("INSERT INTO public.")?);
                &normalized
            } else {
                stmt
            };
            let (name, columns) = mysql_insert(body)?;
            if postgres
                && (!preview_identifier(name) || !columns.into_iter().all(preview_identifier))
            {
                return None;
            }
            tables.push(name.to_owned());
            rows += body.matches("),").count() + 1;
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
