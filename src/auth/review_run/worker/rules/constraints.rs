//! DC101 reports a constraint removed from a target. Named indexes in
//! MySQL and named constraints in PostgreSQL need the synchronized schema.
use super::{HashSet, LazyLock, Regex, Violation, dialect};
use crate::store::metadata_json;
use serde_json::Value;

// Keep named index drops separate from SQL-only drops. The same index
// can be unique on only part of the plan's target set.
fn mysql_index(body: &str) -> Option<(&str, &str, usize)> {
    static INDEX: LazyLock<Regex> = LazyLock::new(|| {
        let id = r"[a-z_][a-z_0-9]{0,63}";
        Regex::new(&format!(
            r"\A(?:ALTER TABLE ({id}) (DROP (?:INDEX|KEY) ({id}))|DROP INDEX ({id}) ON ({id}))\z"
        ))
        .unwrap()
    });
    let parts = INDEX.captures(body)?;
    let table = parts.get(1).or_else(|| parts.get(5))?.as_str();
    let index = parts.get(3).or_else(|| parts.get(4))?.as_str();
    let keywords = &dialect("MYSQL")?.keywords;
    if keywords.contains(table) || keywords.contains(index) || index == "primary" {
        return None;
    }
    Some((
        table,
        index,
        parts.get(2).map_or(0, |action| action.start()),
    ))
}

// MySQL identifies these drops from the command alone. Ordinary DROP
// INDEX also needs the synchronized uniqueness and index history.
pub(super) fn mysql_constraint(body: &str, keywords: &HashSet<&str>) -> Option<Violation> {
    static DROP: LazyLock<Regex> = LazyLock::new(|| {
        let id = r"[a-z_][a-z_0-9]{0,63}";
        Regex::new(&format!(
            r"\A(?:ALTER TABLE ({id}) (DROP (?:PRIMARY KEY|(FOREIGN KEY|CHECK|CONSTRAINT) ({id})))|DROP INDEX `PRIMARY` ON ({id}))\z"
        )).unwrap()
    });
    let parts = DROP.captures(body)?;
    let table = parts.get(1).or_else(|| parts.get(5))?.as_str();
    if keywords.contains(table) {
        return None;
    }
    let message = if let Some(name) = parts.get(4) {
        let name = name.as_str();
        if keywords.contains(name) {
            return None;
        }
        let kind = match &parts[3] {
            "FOREIGN KEY" => "foreign key",
            "CHECK" => "check constraint",
            "CONSTRAINT" => "constraint",
            _ => return None,
        };
        format!("Drops {kind} `{name}` of `{table}`.")
    } else {
        format!("Drops the primary key of `{table}`.")
    };
    Some(Violation {
        rule: "DISALLOW_DROP_CONSTRAINT",
        code: "DC101",
        message,
        start: parts.get(2).map_or(0, |action| action.start()),
    })
}

// MySQL's primary key rule looks ahead to the end of the change. Track
// only explicit drops and matching additions. Defer renames, unrelated
// statements and repeated drops whose table identity would need simulation.
pub(in crate::auth::review_run::worker) struct KeyChanges<'a> {
    pub lost: std::collections::HashMap<usize, &'a str>,
    pub additions: HashSet<usize>,
}

pub(in crate::auth::review_run::worker) fn mysql_keys(sql: &str) -> Option<KeyChanges<'_>> {
    let dialect = dialect("MYSQL")?;
    let mut dropped = std::collections::HashMap::new();
    let mut changes = KeyChanges {
        lost: Default::default(),
        additions: HashSet::new(),
    };
    for (line, text) in sql.lines().enumerate() {
        if text.is_empty() {
            continue;
        }
        if dropped.len() + changes.additions.len() >= 64 {
            return None;
        }
        let body = text.strip_suffix(';')?;
        if let Some(table) = body
            .strip_prefix("ALTER TABLE ")
            .and_then(|s| s.strip_suffix(" DROP PRIMARY KEY"))
            .or_else(|| body.strip_prefix("DROP INDEX `PRIMARY` ON "))
        {
            mysql_constraint(body, &dialect.keywords)?;
            if dropped.insert(table, line).is_some() {
                return None;
            }
            changes.lost.insert(line, table);
        } else {
            let parts = dialect.add_key.captures(body)?;
            let mut cols = HashSet::new();
            if parts.get(2).is_some()
                || parts[3]
                    .split(", ")
                    .any(|c| dialect.keywords.contains(c) || !cols.insert(c))
            {
                return None;
            }
            let original = dropped.get(&parts[1])?;
            changes.lost.remove(original)?;
            changes.additions.insert(line);
        }
    }
    Some(changes)
}

pub(super) fn pg_constraint(body: &str) -> Option<(&str, &str, usize)> {
    static DROP: LazyLock<Regex> = LazyLock::new(|| {
        let id = r"[a-z_][a-z_0-9]{0,62}";
        Regex::new(&format!(
            r"\AALTER TABLE (public\.{id}) (DROP CONSTRAINT (?:IF EXISTS )?({id})(?: CASCADE| RESTRICT)?)\z"
        ))
        .unwrap()
    });
    let parts = DROP.captures(body)?;
    let table = parts.get(1)?.as_str();
    let name = parts.get(3)?.as_str();
    let keywords = &dialect("POSTGRES")?.keywords;
    if keywords.contains(table.strip_prefix("public.")?) || keywords.contains(name) {
        return None;
    }
    Some((table, name, parts.get(2)?.start()))
}

fn list<'a>(object: &'a Value, key: &str) -> &'a [Value] {
    object[key].as_array().map_or(&[], Vec::as_slice)
}

// Compare index names without case. Defer table case differences until
// lower_case_table_names is available for every target.
fn mysql_kind(db: &Value, table: &str, name: &str) -> Option<Option<&'static str>> {
    for relation in list(db, "schemas").iter().flat_map(|s| list(s, "tables")) {
        let actual = relation["name"].as_str()?;
        if !actual.is_ascii() || (actual != table && actual.eq_ignore_ascii_case(table)) {
            return None;
        }
        if actual != table {
            continue;
        }
        for key in list(relation, "indexes") {
            let actual = key["name"].as_str()?;
            if !actual.is_ascii() {
                return None;
            }
            if actual.eq_ignore_ascii_case(name) {
                return Some(
                    (key["unique"] == true || key["primary"] == true)
                        .then_some("unique constraint"),
                );
            }
        }
        break;
    }
    Some(None)
}

// Match omni's constraint lookup order. Withhold sheets requiring
// inheritance or foreign key dependency analysis.
fn pg_kind(db: &Value, table: &str, name: &str, cascade: bool) -> Option<Option<&'static str>> {
    if !list(db, "eventTriggers").is_empty() {
        return None;
    }
    let table = table.strip_prefix("public.")?;
    let all = || list(db, "schemas").iter().flat_map(|s| list(s, "tables"));
    let mut relations = list(db, "schemas")
        .iter()
        .filter(|s| s["name"] == "public")
        .flat_map(|s| list(s, "tables"))
        .filter(|t| t["name"] == table);
    let Some(relation) = relations.next() else {
        return Some(None);
    };
    if relations.next().is_some() {
        return None;
    }
    let has = |key| list(relation, key).iter().any(|c| c["name"] == name);
    if has("foreignKeys") {
        return Some(Some("foreign key"));
    }
    if has("checkConstraints") {
        if all().count() != 1 {
            return None;
        }
        return Some(Some("check constraint"));
    }
    if has("excludeConstraints") {
        return Some(None);
    }
    for index in list(relation, "indexes") {
        if index["name"] == name && index["isConstraint"] == true {
            if !cascade && all().any(|t| !list(t, "foreignKeys").is_empty()) {
                return None;
            }
            if index["primary"] == true {
                return Some(Some("primary key"));
            }
            if index["unique"] == true {
                return Some(Some("unique constraint"));
            }
            break;
        }
    }
    Some(None)
}

// A replacement can settle PK102 without erasing DC101. Limit the
// inference to an adjacent DROP and ADD on one known table. An invalid
// addition or an incomplete target must never silently clear the review.
fn pg_replacement(db: &Value, table: &str, old: &str, body: &str) -> Option<()> {
    let dialect = dialect("POSTGRES")?;
    let parts = dialect.add_key.captures(body)?;
    if &parts[1] != table {
        return None;
    }
    let mut relations = list(db, "schemas")
        .iter()
        .filter(|s| s["name"] == "public")
        .flat_map(|s| list(s, "tables"));
    let local = table.strip_prefix("public.")?;
    let relation = relations.clone().find(|t| t["name"] == local)?;
    // Reusing the dropped name is legal. A different name must be free
    // for both the constraint and its backing index.
    if let Some(name) = parts
        .get(2)
        .map(|part| part.as_str())
        .filter(|name| *name != old)
    {
        let in_use = relations
            .any(|t| t["name"] == name || list(t, "indexes").iter().any(|i| i["name"] == name))
            || ["checkConstraints", "foreignKeys", "excludeConstraints"]
                .iter()
                .any(|k| list(relation, k).iter().any(|v| v["name"] == name));
        if dialect.keywords.contains(name) || in_use {
            return None;
        }
    }
    let mut seen = HashSet::new();
    for name in parts[3].split(", ") {
        if !seen.insert(name) || dialect.keywords.contains(name) {
            return None;
        }
        let mut columns = list(relation, "columns")
            .iter()
            .filter(|c| c["name"] == name);
        let column = columns.next()?;
        if columns.next().is_some()
            || column["nullable"] == true
            || !crate::auth::postgres_types::catalog_scalar(column["type"].as_str()?)
        {
            return None;
        }
    }
    Some(())
}

pub(in crate::auth::review_run::worker) enum Resolution {
    Unrelated,
    Clean,
    Finding(Violation, Option<String>),
    Replaced(Violation),
}

// Neither supported shape permits a preceding rename or USE. Bind
// schemas before sorting the targets for the finding fingerprint.
pub(in crate::auth::review_run::worker) fn resolve(
    sql: &str,
    engine: &str,
    targets: &mut Vec<String>,
    schemas: Option<&[String]>,
) -> Option<Resolution> {
    let Some(schemas) = schemas else {
        return Some(Resolution::Unrelated);
    };
    let mut lines = sql.lines();
    let Some(body) = lines.next().and_then(|line| line.strip_suffix(';')) else {
        return Some(Resolution::Unrelated);
    };
    let replacement = lines.next();
    if replacement.is_some() && (engine != "POSTGRES" || lines.next().is_some()) {
        return Some(Resolution::Unrelated);
    }
    let parsed = match engine {
        "MYSQL" => mysql_index(body),
        "POSTGRES" => pg_constraint(body),
        _ => None,
    };
    let Some((table, name, start)) = parsed else {
        return Some(Resolution::Unrelated);
    };
    if targets.is_empty()
        || targets.len() != schemas.len()
        || targets.iter().collect::<HashSet<_>>().len() != targets.len()
    {
        return None;
    }
    let mut kind = None;
    let mut eligible = Vec::new();
    for (target, raw) in targets.iter().zip(schemas) {
        if raw == "null" {
            return None;
        }
        let decoded = metadata_json::decode("omni.metadata.DatabaseSchemaMetadata", raw).ok()?;
        let db = serde_json::to_value(decoded).ok()?;
        let found = if engine == "MYSQL" {
            mysql_kind(&db, table, name)?
        } else {
            pg_kind(&db, table, name, body.ends_with(" CASCADE"))?
        };
        if let Some(add) = replacement {
            if found != Some("primary key") {
                return None;
            }
            pg_replacement(&db, table, name, add.strip_suffix(';')?)?;
        }
        if let Some(label) = found {
            if kind.is_some_and(|prior| prior != label) {
                return None;
            }
            kind = Some(label);
            eligible.push(target.clone());
        }
    }
    let Some(kind) = kind else {
        return Some(Resolution::Clean);
    };
    *targets = eligible;
    let lost_key = (kind == "primary key").then(|| table.to_owned());
    let finding = Violation {
        rule: "DISALLOW_DROP_CONSTRAINT",
        code: "DC101",
        message: format!("Drops {kind} `{name}` of `{table}`."),
        start,
    };
    Some(if replacement.is_some() {
        Resolution::Replaced(finding)
    } else {
        Resolution::Finding(finding, lost_key)
    })
}

// PostgreSQL drops the whole key with any of its columns. MySQL can
// retain the other parts. Restrict this to one drop and a possible replacement key on simple
// catalogs, without dependent objects that could make the server refuse it.
pub(in crate::auth::review_run::worker) struct ColumnDrop {
    pub table: String,
    pub affected: Vec<String>,
    pub replaced: bool,
}

pub(in crate::auth::review_run::worker) fn column_loss(
    sql: &str,
    engine: &str,
    targets: &[String],
    schemas: &[String],
) -> Option<ColumnDrop> {
    let mut lines = sql.lines();
    let body = lines.next()?.strip_suffix(';')?;
    let replacement = match lines.next() {
        None => None,
        Some(line) if engine == "POSTGRES" && lines.next().is_none() => {
            Some(line.strip_suffix(';')?)
        }
        _ => return None,
    };
    if super::classify(body, engine)?.code != "DO101" || targets.len() != schemas.len() {
        return None;
    }
    let (relation, column) = body
        .strip_prefix("ALTER TABLE ")?
        .split_once(" DROP COLUMN ")?;
    let (namespace, name) = match engine {
        "POSTGRES" => ("public", relation.strip_prefix("public.")?),
        "MYSQL" => ("", relation),
        _ => return None,
    };
    let mut affected = Vec::new();
    for (target, raw) in targets.iter().zip(schemas) {
        let decoded = metadata_json::decode("omni.metadata.DatabaseSchemaMetadata", raw).ok()?;
        let db = serde_json::to_value(decoded).ok()?;
        let [schema] = list(&db, "schemas") else {
            return None;
        };
        if schema["name"].as_str().unwrap_or_default() != namespace
            || !list(&db, "eventTriggers").is_empty()
            || ["views", "materializedViews", "sequences"]
                .iter()
                .any(|key| !list(schema, key).is_empty())
        {
            return None;
        }
        let tables = list(schema, "tables");
        if tables.iter().any(|t| {
            !list(t, "foreignKeys").is_empty()
                || !list(t, "partitions").is_empty()
                || !list(t, "inherits").is_empty()
        }) {
            return None;
        }
        let mut matches = tables.iter().filter(|t| {
            t["name"]
                .as_str()
                .is_some_and(|s| s.eq_ignore_ascii_case(name))
        });
        let table = matches.next()?;
        if matches.next().is_some()
            || table["name"] != name
            || [
                "checkConstraints",
                "excludeConstraints",
                "triggers",
                "rules",
                "policies",
            ]
            .iter()
            .any(|key| !list(table, key).is_empty())
            || table["rowLevelSecurity"] == true
        {
            return None;
        }
        let mut names = HashSet::new();
        for c in list(table, "columns") {
            let id = c["name"].as_str()?;
            if !id.is_ascii()
                || id.bytes().any(|b| b.is_ascii_uppercase())
                || !names.insert(id)
                || !c["generation"].is_null()
                || c["isInvisible"] == true
                || c["default"]
                    .as_str()
                    .is_some_and(|v| v.eq_ignore_ascii_case("AUTO_INCREMENT"))
            {
                return None;
            }
        }
        if !names.contains(column) || names.len() < 2 {
            return None;
        }
        let indexes = list(table, "indexes");
        if indexes.is_empty() && replacement.is_none() {
            continue;
        }
        let [index] = indexes else { return None };
        let keys = list(index, "expressions");
        if index["primary"] != true
            || keys.is_empty()
            || keys
                .iter()
                .any(|k| !k.as_str().is_some_and(|key| names.contains(key)))
        {
            return None;
        }
        if (engine == "POSTGRES" || keys.len() == 1) && keys.iter().any(|k| k == column) {
            if let Some(add) = replacement {
                let parts = dialect(engine)?.add_key.captures(add)?;
                if parts[3].split(", ").any(|k| k == column) {
                    return None;
                }
                pg_replacement(&db, relation, index["name"].as_str()?, add)?;
            } else {
                affected.push(target.clone());
            }
        } else if replacement.is_some() {
            return None;
        }
    }
    affected.sort_unstable();
    Some(ColumnDrop {
        table: relation.to_owned(),
        affected,
        replaced: replacement.is_some(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn pg_requires_a_constraint_and_defers_uncertain_dependencies() {
        let mut db = json!({"schemas":[{"name":"public","tables":[{"name":"items",
            "indexes":[{"name":"kind","unique":true}],
            "checkConstraints":[{"name":"positive"}]
        }]}]});
        let lookup = |snapshot: &Value, cascade| pg_kind(snapshot, "public.items", "kind", cascade);
        assert_eq!(lookup(&db, false), Some(None));
        db["schemas"][0]["tables"][0]["indexes"][0]["isConstraint"] = json!(true);
        assert_eq!(lookup(&db, false), Some(Some("unique constraint")));
        db["schemas"][0]["tables"]
            .as_array_mut()
            .unwrap()
            .push(json!({"name":"orders","foreignKeys":[{"name":"fk_item"}]}));
        assert_eq!(lookup(&db, false), None);
        assert_eq!(lookup(&db, true), Some(Some("unique constraint")));
        assert_eq!(pg_kind(&db, "public.items", "positive", true), None);
        db["eventTriggers"] = json!([{"name":"log"}]);
        assert_eq!(lookup(&db, true), None);
    }

    #[test]
    fn different_constraint_types_require_separate_target_groups() {
        let key = r#"{"schemas":[{"name":"public","tables":[{"name":"items","indexes":[{"name":"item_key","unique":true,"isConstraint":true}]}]}]}"#;
        let other = key.replace("\"unique\"", "\"primary\"");
        let mut targets = vec!["a".into(), "b".into()];
        assert!(
            resolve(
                "ALTER TABLE public.items DROP CONSTRAINT item_key;",
                "POSTGRES",
                &mut targets,
                Some(&[key.into(), other])
            )
            .is_none()
        );
    }
}
