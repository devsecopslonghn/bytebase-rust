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
        // Both dialects support doubled quotes. Exclude backslash escapes
        // because their meaning depends on session settings.
        let text = crate::auth::rollouts::POSTGRES_TEXT;
        let scalar = format!(r"(?:{integer}|TRUE|FALSE|{text})");
        let (concat, pattern, distinct, comma, gap) = if postgres {
            (
                format!(r"|{column} \|\| {text}"),
                format!(r"I?LIKE {text}(?: ESCAPE '[!#@~]')?"),
                format!(r"|DISTINCT FROM (?:{scalar}|NULL)"),
                ", ",
                " ",
            )
        } else {
            (
                String::new(),
                format!(r"LIKE {text}"),
                String::new(),
                ", *",
                " *",
            )
        };
        let value = format!(r"(?:{scalar}|NULL|{column} [*/+-] [0-9]{{1,9}}{concat})");
        let write = format!(
            r"\A(DELETE FROM|UPDATE|DROP TABLE|DROP VIEW|TRUNCATE(?: TABLE)?) ({table})( SET ({column}) *= *({value}))?\z"
        );
        let filtered_prefix = format!(
            r"\A(?:SELECT \* FROM|DELETE FROM|UPDATE) ({table})(?: SET ({column}) *= *({value}))? WHERE "
        );
        let list = format!(r"IN \({scalar}(?:{comma}{scalar})*\)");
        let test = format!(
            r"IS (?:NOT )?(?:NULL|TRUE|FALSE|UNKNOWN{distinct})|(?:NOT )?(?:BETWEEN {integer} AND {integer}|{list}|{pattern})"
        );
        // Only ordinary equality and inequality against NULL emit NU101.
        let null_comparison = format!(
            r"(?P<left>{column}){gap}(?P<op>=|!=|<>){gap}NULL|NULL{gap}(?P<rev>=|!=|<>){gap}(?P<right>{column})"
        );
        let null_safe = if postgres {
            String::new()
        } else {
            format!(
                r"|(?P<safe>{column}) *<=> *(?:NULL|{scalar})|NULL *<=> *(?P<safe_rev>{column})"
            )
        };
        let comparison = format!(
            r"\A(?P<expr>{null_comparison}|(?P<tested>{column})(?:{gap}(?:=|!=|<>|<=|>=|<|>){gap}{scalar}| (?:{test})){null_safe})"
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
                columns,
                indexes: HashSet::new(),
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
    columns: HashSet<&'a str>,
    indexes: HashSet<&'a str>,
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
            if engine == "MYSQL" {
                if let Some(add) = crate::auth::rollouts::mysql_addition(body) {
                    let table = tables.get_mut(add.table)?;
                    if let Some(index) = add.index {
                        if !table.keyable.contains(add.column) || !table.indexes.insert(index) {
                            return None;
                        }
                    } else {
                        if !table.columns.insert(add.column) {
                            return None;
                        }
                        table.keyable.insert(add.column);
                    }
                    continue;
                }
                if let Some((name, columns)) = crate::auth::rollouts::mysql_write_insert(body) {
                    let table = tables.get(name)?;
                    if !columns.into_iter().all(|c| table.columns.contains(c)) {
                        return None;
                    }
                    continue;
                }
            }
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
    let mut rest = if engine == "MYSQL"
        && let Some((head, rest)) = body.split_once(" WHERE ")
        && crate::auth::rollouts::mysql_update(head).is_some()
    {
        rest
    } else {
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
        &body[prefix.get(0)?.end()..]
    };
    let mut findings = Vec::new();
    // Logical operators do not affect the set of comparisons visited by
    // REQUIRE_IS_NULL. Track opening terms to validate balanced groups
    // without recursion or evaluating SQL precedence.
    let mut groups = Vec::new();
    for i in 0..64 {
        loop {
            rest = rest.strip_prefix("NOT ").unwrap_or(rest);
            let Some(inner) = rest.strip_prefix('(') else {
                break;
            };
            if groups.len() == 16 {
                return None;
            }
            groups.push(i);
            rest = inner;
        }
        let start = body.len() - rest.len();
        let captures = dialect.comparison.captures(rest)?;
        if ["left", "right", "tested", "safe", "safe_rev"]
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
            // Omni collapses whitespace in diagnostic text only. Keep
            // the original byte range for inline comments.
            let quoted = expr
                .as_str()
                .split_ascii_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            let message = format!("`{quoted}` is never true.\n\nUse `{fix}` instead.");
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
        while let Some(after) = rest.strip_prefix(')') {
            if groups.pop()? == i && engine == "POSTGRES" {
                return None;
            }
            rest = after;
        }
        if rest.is_empty() {
            return groups.is_empty().then_some(findings);
        }
        rest = rest
            .strip_prefix(" AND ")
            .or_else(|| rest.strip_prefix(" OR "))
            .or_else(|| rest.strip_prefix(" XOR ").filter(|_| engine == "MYSQL"))?;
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
    if engine == "MYSQL"
        && let Some((name, _)) = crate::auth::rollouts::mysql_update(body)
    {
        return Some(Violation {
            rule: "REQUIRE_WHERE",
            code: "WH101",
            message: format!("`UPDATE` of `{name}` has no `WHERE` clause."),
            start: 0,
        });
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
    fn mysql_additions_follow_declarations_in_order() {
        let create = "CREATE TABLE ledger (id INT, amount BIGINT NOT NULL) ENGINE=InnoDB;";
        let add = "ALTER TABLE ledger ADD COLUMN fee INT NOT NULL DEFAULT 0;";
        let index = "ALTER TABLE ledger ADD INDEX by_fee (fee);";
        let key = "ALTER TABLE ledger ADD PRIMARY KEY (id, fee);";
        let insert = "INSERT INTO ledger (id, fee) VALUES (1, 2);";
        let wide = "INSERT INTO ledger (fee, id, amount) VALUES (2,1,4),(5,2,-3);";
        assert!(creations(&[create, add, wide].join("\n"), "MYSQL").is_some());
        assert!(creations(&[create, wide, add].join("\n"), "MYSQL").is_none());
        let script = [create, add, index, key, insert].join("\n");
        assert!(creations(&script, "MYSQL").unwrap()["ledger"].primary);
        assert!(creations(&script, "POSTGRES").is_none());
        for suffix in [
            index,
            insert,
            key,
            "ALTER TABLE ledger ADD COLUMN amount INT NOT NULL DEFAULT 0;",
            "ALTER TABLE ledger ADD INDEX select (id);",
            "ALTER TABLE ledger ADD INDEX by_id (id), DROP COLUMN amount;",
        ] {
            assert!(creations(&format!("{create}\n{suffix}"), "MYSQL").is_none());
        }
        assert!(creations(&format!("{script}\n{index}"), "MYSQL").is_none());
    }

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
