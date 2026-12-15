//! SQL-only reviews. The keyword lists follow bytebase/omni 39506855859e
//! pg/parser/keywords.go (all except UnreservedKeyword) and mysql/parser
//! lexer.go plus name.go (kwCatReserved). See rules/omni.LICENSE.
use regex::Regex;
use std::{collections::HashSet, sync::LazyLock};

pub(super) struct Violation {
    pub rule: &'static str,
    pub code: &'static str,
    pub message: String,
    pub start: usize,
}

struct Dialect {
    write: Regex,
    filtered_prefix: Regex,
    comparison: Regex,
    alter: Regex,
    create: Regex,
    add_key: Regex,
    keywords: HashSet<&'static str>,
}

impl Dialect {
    fn new(table: &str, column: &str, keywords: &'static str, postgres: bool) -> Self {
        let integer = r"-?[0-9]{1,9}";
        // MySQL may interpret || as logical OR. Keep the literal pattern
        // and concatenation extension confined to the PostgreSQL dialect.
        let text = crate::auth::rollouts::POSTGRES_TEXT;
        let (suffix, pattern) = if postgres {
            (
                format!(r"|TRUE|FALSE|{text}|{column} \|\| {text}"),
                format!(r"|(?:NOT )?I?LIKE {text}(?: ESCAPE '[!#@~]')?"),
            )
        } else {
            (String::new(), String::new())
        };
        let value = format!(r"(?:{integer}|NULL|{column} [*/+-] [0-9]{{1,9}}{suffix})");
        let write = format!(
            r"\A(DELETE FROM|UPDATE|DROP TABLE|DROP VIEW|TRUNCATE(?: TABLE)?) ({table})( SET ({column}) *= *({value}))?\z"
        );
        let filtered_prefix = format!(
            r"\A(?:SELECT \* FROM|DELETE FROM|UPDATE) ({table})(?: SET ({column}) *= *({value}))? WHERE "
        );
        let extra = if postgres {
            format!(
                r"|IS (?:NOT )?(?:TRUE|FALSE|UNKNOWN|DISTINCT FROM (?:{integer}|NULL|TRUE|FALSE|{text}))|(?:NOT )?IN \({integer}(?:, {integer})*\)|(?:=|!=|<>|<=|>=|<|>) (?:TRUE|FALSE|{text})"
            )
        } else {
            String::new()
        };
        // MySQL task sheets commonly omit spaces on both sides of '='.
        let gap = if postgres { " " } else { " *" };
        let comparison = format!(
            r"\A(?P<expr>(?:(?P<left>{column}){gap}(?P<op>=|!=|<>){gap}NULL|NULL{gap}(?P<rev>=|!=|<>){gap}(?P<right>{column})|(?P<tested>{column})(?:{gap}(?:=|!=|<>|<=|>=|<|>){gap}{integer}| (?:IS (?:NOT )?NULL|(?:NOT )?BETWEEN {integer} AND {integer}{pattern}{extra}))))"
        );
        let id = r"[a-z_][a-z_0-9]{0,62}";
        let alter = format!(
            r"\AALTER TABLE ({table}) (DROP COLUMN ({id})|RENAME (?:COLUMN ({id}) )?TO ({id}))\z"
        );
        let types = if postgres {
            use crate::auth::postgres_types::{PAYLOAD, SIZED};
            format!(
                "INT|INTEGER|BIGINT|TEXT|SMALLINT|UUID|BOOL|BOOLEAN|DATE|(?i-u:{SIZED}|{PAYLOAD})"
            )
        } else {
            // Keep variable-width keys short enough for a composite utf8mb4
            // index. Validate the decimal scale against its precision below.
            r"(?:TINYINT|SMALLINT|MEDIUMINT|INT|INTEGER|BIGINT)(?: UNSIGNED)?|TEXT|DATE|DATETIME|VARCHAR\((?:[1-9]|[12][0-9]|3[0-2])\)|DECIMAL\((?:[1-9]|1[0-8]), ?[0-9]\)".to_owned()
        };
        let key = if postgres {
            format!(r"(?:CONSTRAINT {id} )?PRIMARY KEY")
        } else {
            "PRIMARY KEY".to_owned()
        };
        let default = if postgres { "" } else { "(?: DEFAULT 0)?" };
        let field = format!(r"{id} (?:{types})(?: NOT NULL)?{default}(?: {key})?");
        let create = format!(
            r"\ACREATE TABLE ({table}) \(({field}(?:, {field}){{0,31}})(?:, {key} \(({id}(?:, {id}){{0,15}})\))?\)\z"
        );
        let add_key = format!(
            r"\AALTER TABLE ({table}) ADD (?:CONSTRAINT ({id}) )?PRIMARY KEY \(({id}(?:, {id}){{0,15}})\)\z"
        );
        Self {
            add_key: Regex::new(&add_key).unwrap(),
            write: Regex::new(&write).unwrap(),
            filtered_prefix: Regex::new(&filtered_prefix).unwrap(),
            comparison: Regex::new(&comparison).unwrap(),
            create: Regex::new(&create).unwrap(),
            alter: Regex::new(&alter).unwrap(),
            keywords: keywords.lines().collect(),
        }
    }

    fn primary_key<'a>(
        &self,
        body: &'a str,
        postgres: bool,
    ) -> Option<(&'a str, CreatedTable<'a>)> {
        let body = if postgres {
            body
        } else {
            body.strip_suffix(" ENGINE=InnoDB").unwrap_or(body)
        };
        let parts = self.create.captures(body)?;
        let table = parts.get(1)?.as_str();
        let mut columns = HashSet::new();
        let mut primary = false;
        let mut keyable = HashSet::new();
        if self.keywords.contains(table.trim_start_matches("public.")) {
            return None;
        }
        for field in crate::auth::postgres_types::columns(parts.get(2)?.as_str()) {
            let (name, ty) = field.split_once(' ')?;
            if self.keywords.contains(name) || !columns.insert(name) {
                return None;
            }
            if !postgres
                && ty.contains(" DEFAULT ")
                && !matches!(ty.split_once(' ')?.0, "INT" | "BIGINT")
            {
                return None;
            }
            if !postgres && let Some(decimal) = ty.strip_prefix("DECIMAL(") {
                let (precision, scale) = decimal.split_once(')')?.0.split_once(',')?;
                if scale.trim_ascii().parse::<u8>().ok()? > precision.parse::<u8>().ok()? {
                    return None;
                }
            }
            let supported = postgres || !ty.starts_with("TEXT");
            if supported {
                keyable.insert(name);
            }
            if ty.ends_with(" PRIMARY KEY") {
                if primary || !supported {
                    return None;
                }
                primary = true;
            }
        }
        if let Some(key) = parts.get(3) {
            let mut seen = HashSet::new();
            if primary
                || !key
                    .as_str()
                    .split(", ")
                    .all(|col| keyable.contains(col) && seen.insert(col))
            {
                return None;
            }
            primary = true;
        }
        // The full CREATE grammar above permits CONSTRAINT only on a
        // primary key. The column checks already rejected multiple keys.
        let constraint = body
            .split_once(" CONSTRAINT ")
            .and_then(|(_, rest)| rest.split_once(' ').map(|(name, _)| name));
        Some((
            table,
            CreatedTable {
                primary,
                keyable,
                constraint,
                named_keys: constraint.into_iter().collect(),
            },
        ))
    }

    fn alteration(&self, body: &str, engine: &str) -> Option<Violation> {
        let parts = self.alter.captures(body)?;
        let name = &parts[1];
        if [1, 3, 4, 5]
            .into_iter()
            .filter_map(|i| parts.get(i))
            .any(|part| {
                self.keywords
                    .contains(part.as_str().trim_start_matches("public."))
            })
        {
            return None;
        }
        let start = parts.get(2)?.start();
        if let Some(column) = parts.get(3) {
            return Some(Violation {
                rule: "DISALLOW_DROP_OBJECT",
                code: "DO101",
                start,
                message: format!("Drops column `{}` of `{name}`.", column.as_str()),
            });
        }
        let new = &parts[5];
        let message = if let Some(old) = parts.get(4) {
            if old.as_str() == new {
                return None;
            }
            format!("Renames column `{}` of `{name}` to `{new}`.", old.as_str())
        } else {
            if name.trim_start_matches("public.") == new {
                return None;
            }
            format!("Renames table `{name}` to `{new}`.")
        };
        // PostgreSQL locates the full rename, MySQL the ALTER subcommand.
        Some(Violation {
            rule: "DISALLOW_RENAME",
            code: "RN101",
            message,
            start: if engine == "POSTGRES" { 0 } else { start },
        })
    }
}

fn dialect(engine: &str) -> Option<&'static Dialect> {
    static PG: LazyLock<Dialect> = LazyLock::new(|| {
        Dialect::new(
            r"public\.[a-z_][a-z_0-9]{0,62}",
            r#"(?:[a-z_][a-z_0-9]{0,62}|"[a-z_][a-z_0-9]{0,62}")"#,
            include_str!("rules/postgres.txt"),
            true,
        )
    });
    static MYSQL: LazyLock<Dialect> = LazyLock::new(|| {
        Dialect::new(
            r"[a-z_][a-z_0-9]{0,63}",
            r"[a-z_][a-z_0-9]{0,63}",
            include_str!("rules/mysql.txt"),
            false,
        )
    });
    match engine {
        "POSTGRES" => Some(&PG),
        "MYSQL" => Some(&MYSQL),
        _ => None,
    }
}

pub(super) struct CreatedTable<'a> {
    pub primary: bool,
    pub named_keys: Vec<&'a str>,
    constraint: Option<&'a str>,
    keyable: HashSet<&'a str>,
}

// Only follow keys attached to a table declared earlier in this same
// sheet. An unknown target or invalid key defers the complete review.
pub(super) fn creations<'a>(
    sql: &'a str,
    engine: &str,
) -> Option<std::collections::HashMap<&'a str, CreatedTable<'a>>> {
    let dialect = dialect(engine)?;
    let mut tables = std::collections::HashMap::new();
    let mut constraints = HashSet::new();
    for (index, line) in sql.lines().filter(|l| !l.is_empty()).enumerate() {
        if index >= 64 {
            return None;
        }
        let body = line.strip_suffix(';')?;
        if body.starts_with("CREATE TABLE ") {
            let (name, table) = dialect.primary_key(body, engine == "POSTGRES")?;
            if let Some(key) = table.constraint
                && (dialect.keywords.contains(key)
                    || tables.contains_key(format!("public.{key}").as_str())
                    || !constraints.insert(key))
            {
                return None;
            }
            if constraints.contains(name.trim_start_matches("public."))
                || tables.insert(name, table).is_some()
            {
                return None;
            }
        } else {
            if engine == "POSTGRES"
                && let Some((name, key, _)) = constraints::pg_constraint(body)
            {
                // This key was created by this sheet, so it can revive
                // PK101 on the CREATE but cannot remove a synced constraint.
                let table = tables.get_mut(name)?;
                if table.constraint != Some(key) || body.ends_with(" CASCADE") {
                    return None;
                }
                table.primary = false;
                table.constraint = None;
                continue;
            }
            let parts = dialect.add_key.captures(body)?;
            if let Some(name) = parts.get(2) {
                let name = name.as_str();
                if engine != "POSTGRES"
                    || dialect.keywords.contains(name)
                    || tables.contains_key(format!("public.{name}").as_str())
                    || !constraints.insert(name)
                {
                    return None;
                }
            }
            let table = tables.get_mut(&parts[1])?;
            let mut seen = HashSet::new();
            if table.primary
                || !parts[3]
                    .split(", ")
                    .all(|col| table.keyable.contains(col) && seen.insert(col))
            {
                return None;
            }
            table.primary = true;
            table.constraint = parts.get(2).map(|m| m.as_str());
            table.named_keys.extend(table.constraint);
        }
    }
    Some(tables)
}

impl Dialect {
    fn valid_assignment(&self, target: &str, value: &str) -> bool {
        !self.keywords.contains(target)
            && !value
                .split_once(' ')
                .is_some_and(|(name, _)| self.keywords.contains(name))
    }
}

// Parse a whole term before consuming its separator. BETWEEN, strings and
// quoted identifiers can all contain text that looks like a connector.
pub(super) fn filtered(body: &str, engine: &str) -> Option<Vec<(Violation, usize)>> {
    let dialect = dialect(engine)?;
    let prefix = dialect.filtered_prefix.captures(body)?;
    if dialect
        .keywords
        .contains(prefix[1].trim_start_matches("public."))
        || body.starts_with("UPDATE ") != prefix.get(2).is_some()
        || prefix
            .get(2)
            .is_some_and(|target| !dialect.valid_assignment(target.as_str(), &prefix[3]))
    {
        return None;
    }
    let mut rest = &body[prefix.get(0)?.end()..];
    let mut findings = Vec::new();
    let mut group = None;
    for i in 0..64 {
        if engine == "POSTGRES"
            && let Some(inner) = rest
                .strip_prefix('(')
                .or_else(|| rest.strip_prefix("NOT ("))
        {
            if group.replace(i).is_some() {
                return None;
            }
            rest = inner;
        }
        // Findings point to the comparison itself even when the WHERE
        // clause negates that comparison or its enclosing group.
        if engine == "POSTGRES" {
            rest = rest.strip_prefix("NOT ").unwrap_or(rest);
        }
        let start = body.len() - rest.len();
        let captures = dialect.comparison.captures(rest)?;
        if ["left", "right", "tested"]
            .into_iter()
            .filter_map(|name| captures.name(name))
            .any(|c| dialect.keywords.contains(c.as_str()))
        {
            return None;
        }
        let expr = captures.name("expr")?;
        if let Some(op) = captures.name("op").or_else(|| captures.name("rev")) {
            let fix = if op.as_str() == "=" {
                "IS NULL"
            } else {
                "IS NOT NULL"
            };
            let message = format!("`{}` is never true.\n\nUse `{fix}` instead.", expr.as_str());
            findings.push((
                Violation {
                    rule: "REQUIRE_IS_NULL",
                    code: "NU101",
                    message,
                    start,
                },
                start + expr.end(),
            ));
        }
        rest = &rest[expr.end()..];
        if let Some(after) = rest.strip_prefix(')') {
            if group.take()? == i {
                return None;
            }
            rest = after;
        }
        if rest.is_empty() {
            return group.is_none().then_some(findings);
        }
        rest = rest
            .strip_prefix(" AND ")
            .or_else(|| rest.strip_prefix(" OR "))?;
    }
    None
}

pub(super) mod constraints;

pub(super) fn classify(body: &str, engine: &str) -> Option<Violation> {
    let dialect = dialect(engine)?;
    if engine == "MYSQL"
        && (body.starts_with("DROP INDEX ") || body.starts_with("ALTER TABLE "))
        && let Some(finding) = constraints::mysql_constraint(body, &dialect.keywords)
    {
        return Some(finding);
    }
    if body.starts_with("ALTER TABLE ") {
        return dialect.alteration(body, engine);
    }
    let captures = dialect.write.captures(body)?;
    let name = &captures[2];
    if captures
        .get(4)
        .is_some_and(|column| !dialect.valid_assignment(column.as_str(), &captures[5]))
    {
        return None;
    }
    let quoted;
    let name = if let Some(table) = name.strip_prefix("public.")
        && dialect.keywords.contains(table)
    {
        quoted = format!("public.\"{table}\"");
        quoted.as_str()
    } else if dialect.keywords.contains(name) {
        return None;
    } else {
        name
    };
    let (rule, code, message) = match (&captures[1], captures.get(3)) {
        ("DELETE FROM", None) => (
            "REQUIRE_WHERE",
            "WH101",
            format!("`DELETE` from `{name}` has no `WHERE` clause."),
        ),
        ("UPDATE", Some(_)) => (
            "REQUIRE_WHERE",
            "WH101",
            format!("`UPDATE` of `{name}` has no `WHERE` clause."),
        ),
        ("DROP TABLE", None) => (
            "DISALLOW_DROP_OBJECT",
            "DO101",
            format!("Drops table `{name}`."),
        ),
        ("DROP VIEW", None) => (
            "DISALLOW_DROP_OBJECT",
            "DO102",
            format!("Drops view `{name}`."),
        ),
        ("TRUNCATE" | "TRUNCATE TABLE", None) => {
            ("DISALLOW_TRUNCATE", "TR101", format!("Truncates `{name}`."))
        }
        _ => return None,
    };
    Some(Violation {
        rule,
        code,
        message,
        start: 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mysql_sized_primary_key_columns() {
        let sql = "CREATE TABLE entries (id BIGINT UNSIGNED, tenant VARCHAR(16), amount DECIMAL(10, 2), PRIMARY KEY (tenant, id));";
        assert!(creations(sql, "MYSQL").unwrap()["entries"].primary);
        for bad in [
            "DECIMAL(1, 2)",
            "DECIMAL(0, 0)",
            "VARCHAR(0)",
            "UUID",
            "DATETIME DEFAULT NOW()",
        ] {
            assert!(creations(&sql.replace("DECIMAL(10, 2)", bad), "MYSQL").is_none());
        }
        assert!(creations(&sql.replace("VARCHAR(16)", "TEXT"), "MYSQL").is_none());
    }

    #[test]
    fn mixed_postgres_keys_use_declared_scalar_columns() {
        let create = "CREATE TABLE public.events (id INT, active BOOL, issued DATE, price NUMERIC(12, 2), code VARCHAR(8), changed TIMESTAMP(3), tenant UUID, PRIMARY KEY (tenant, id));";
        assert!(creations(create, "POSTGRES").unwrap()["public.events"].primary);
        for name in ["active", "issued", "price", "code", "changed"] {
            assert!(creations(&create.replace("tenant, id", name), "POSTGRES").unwrap()["public.events"].primary);
        }
        assert!(creations("CREATE TABLE events (id INT, active BOOL);", "MYSQL").is_none());
        assert!(creations("CREATE TABLE events (id TEXT PRIMARY KEY);", "MYSQL").is_none());
    }

    #[test]
    fn keep_dialects_separate() {
        assert!(classify("DELETE FROM select", "MYSQL").is_none());
        assert!(classify("DELETE FROM public.accounts", "MYSQL").is_none());
        assert!(classify("UPDATE accounts SET select=0", "MYSQL").is_none());
        assert!(classify("UPDATE accounts SET amount=0", "MYSQL").is_some());
        assert!(classify("DELETE FROM accounts", "POSTGRES").is_none());
        assert!(
            classify("DELETE FROM public.select", "POSTGRES")
                .unwrap()
                .message
                .contains("public.\"select\"")
        );
    }
}
