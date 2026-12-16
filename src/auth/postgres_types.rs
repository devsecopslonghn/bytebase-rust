//! PostgreSQL type fragments for editor casts and plain column declarations.
//! Caller grammars supply ASCII case folding and consume the whole input.

// Bounded modifiers exclude expressions, quoted identifiers and nested lists.
pub(super) const SIZED: &str =
    r"(?:varchar\([1-9][0-9]{0,5}\)|(?:decimal|numeric)\([1-9][0-9]{0,2}(?:, *[0-9]{1,3})?\))";
pub(super) const PAYLOAD: &str = r"(?:varchar|numeric|decimal|timestamp(?:tz)?(?:\([0-6]\))?)";

// Called only after matching a complete field list. Parentheses here
// surround type modifiers, never expressions, strings or nested groups.
pub(super) fn columns(fields: &str) -> impl Iterator<Item = &str> {
    let mut modifier = false;
    fields
        .split(move |ch| {
            match ch {
                '(' => modifier = true,
                ')' => modifier = false,
                ',' => return !modifier,
                _ => {}
            }
            false
        })
        .map(str::trim_ascii)
}

// Synchronized column types use format_type spellings rather than
// aliases from the original CREATE. Do not infer a key for domains,
// arrays or expressions from a matching type prefix.
pub(super) fn catalog_scalar(ty: &str) -> bool {
    use regex::Regex;
    use std::sync::LazyLock;
    static SCALAR: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
        r"\A(?:smallint|integer|bigint|uuid|text|boolean|date|character varying(?:\([1-9][0-9]{0,5}\))?|numeric(?:\([1-9][0-9]{0,2}(?:,[0-9]{1,3})?\))?|timestamp(?:\([0-6]\))? with(?:out)? time zone)\z"
    ).unwrap()
    });
    SCALAR.is_match(ty)
}

pub(super) fn preview_identifier(name: &str) -> bool {
    use std::sync::LazyLock;
    static NAME: LazyLock<regex::Regex> =
        LazyLock::new(|| regex::Regex::new(r"\A[a-z_][a-z_0-9]{0,62}\z").unwrap());
    NAME.is_match(name)
        && !include_str!("review_run/worker/rules/postgres.txt")
            .lines()
            .any(|kw| kw == name)
}

// A whole migration containing only ADD COLUMN and integer type changes
// cannot remove a key or rename an object under the supported review rules.
pub(super) fn preview_edits(sql: &str) -> bool {
    fn edit(line: &str) -> Option<(&str, &str)> {
        let (table, op) = line.strip_prefix("ALTER TABLE public.")?.split_once(' ')?;
        let column = if let Some(rest) = op.strip_prefix("ADD COLUMN ") {
            let (column, definition) = rest.split_once(' ')?;
            let (kind, default) = definition
                .split_once(" DEFAULT ")
                .map_or((definition, None), |(k, d)| (k, Some(d)));
            let kind = kind.strip_suffix(" NOT NULL").unwrap_or(kind);
            if !catalog_scalar(kind)
                || default.is_some_and(|expr| !super::pg_schema::column_default(kind, expr))
            {
                return None;
            }
            column
        } else {
            let (column, ty) = op.strip_prefix("ALTER COLUMN ")?.split_once(" TYPE ")?;
            if !matches!(ty, "integer" | "bigint") {
                return None;
            }
            column
        };
        (preview_identifier(table) && preview_identifier(column)).then_some((table, column))
    }
    let mut table = None;
    let mut columns = std::collections::HashSet::new();
    for line in sql.strip_suffix(';').unwrap_or(sql).split(";\n") {
        let Some((name, column)) = edit(line) else {
            return false;
        };
        if table.replace(name).is_some_and(|old| old != name)
            || columns.len() >= 64
            || !columns.insert(column)
        {
            return false;
        }
    }
    true
}

// DiffSchema appends the public schema comment reset as a separate
// command. Return the validated prefix including its final semicolon,
// so statement ranges and review anchors still refer to the original SQL.
pub(super) fn before_comment_reset(sql: &str) -> Option<&str> {
    let suffix = r#"COMMENT ON SCHEMA "public" IS NULL"#;
    let head = sql.strip_suffix(';').unwrap_or(sql).strip_suffix(suffix)?;
    if head.is_empty() {
        return Some(head);
    }
    let prefix = head.strip_suffix('\n')?;
    if !prefix.ends_with(';') || (preview_table(prefix).is_none() && !preview_edits(prefix)) {
        return None;
    }
    Some(prefix)
}

// A single CREATE emitted by DiffMetadata, with no defaults or keys.
// Both ReviewRun and the executor consume the complete sheet. Keep the
// quoted spelling and original newlines for statement anchors and logs.
pub(super) fn preview_table(sql: &str) -> Option<&str> {
    let body = sql.strip_suffix(';').unwrap_or(sql);
    let (table, fields) = body
        .strip_prefix("CREATE TABLE \"public\".\"")?
        .strip_suffix("\n)")?
        .split_once("\" (\n")?;
    if !preview_identifier(table) {
        return None;
    }
    let mut names = std::collections::HashSet::new();
    for field in fields.split(",\n") {
        let (name, kind) = field.strip_prefix("    \"")?.split_once("\" ")?;
        if names.len() >= 128
            || !preview_identifier(name)
            || !names.insert(name)
            || !catalog_scalar(kind.strip_suffix(" NOT NULL").unwrap_or(kind))
        {
            return None;
        }
    }
    Some(table)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognize_only_complete_schema_comment_previews() {
        let ddl = "ALTER TABLE public.items ADD COLUMN note text;";
        let reset = r#"COMMENT ON SCHEMA "public" IS NULL"#;
        assert_eq!(before_comment_reset(reset), Some(""));
        assert_eq!(before_comment_reset(&format!("{ddl}\n{reset};")), Some(ddl));
        for bad in [
            format!("{reset}; SELECT 1"),
            format!("{ddl}\n{reset};\n{reset}"),
            format!("DROP TABLE public.items;\n{reset}"),
            reset.replace("public", "other"),
        ] {
            assert!(before_comment_reset(&bad).is_none());
        }
    }

    #[test]
    fn synchronized_keys_require_a_whole_scalar_type() {
        for ty in [
            "numeric(12,2)",
            "character varying(32)",
            "timestamp(3) without time zone",
            "timestamp with time zone",
            "text",
            "date",
            "boolean",
        ] {
            assert!(catalog_scalar(ty), "{ty}");
        }
        for ty in [
            "integer[]",
            "public.text",
            "text COLLATE custom",
            "numeric(12,2)[]",
            "timestamp(7) with time zone",
            "jsonb",
        ] {
            assert!(!catalog_scalar(ty), "{ty}");
        }
    }
}
