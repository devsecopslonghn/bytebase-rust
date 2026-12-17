//! PostgreSQL previews only. Never send user-provided SDL to a database.
use super::{AuthService, internal, metadata_json, resource_ids};
use crate::auth::{
    database_target::DatabaseTarget,
    wire::bytebase::v1::{
        DiffMetadataRequest, DiffMetadataResponse, DiffSchemaRequest, DiffSchemaResponse,
    },
};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use regex::Regex;
use serde_json::{Value, json};
use std::sync::LazyLock;

pub(in crate::auth) const METADATA: &str = "/bytebase.v1.DatabaseService/DiffMetadata";
pub(in crate::auth) const SCHEMA: &str = "/bytebase.v1.DatabaseService/DiffSchema";

fn unsupported() -> ConnectError {
    ConnectError::unimplemented("unsupported PostgreSQL schema diff")
}

struct Location<'a> {
    owner: Option<&'a str>,
    instance: &'a str,
    database: &'a str,
    log: Option<&'a str>,
}

fn split_log(name: &str) -> (&str, Option<&str>) {
    if let Some((parent, id)) = name.rsplit_once("/changelogs/")
        && !id.contains('/')
        && !id.is_empty()
        && matches!(parent.split('/').count(), 4 | 6)
    {
        return (parent, Some(id));
    }
    (name, None)
}

fn location(name: &str) -> Result<Location<'_>, ConnectError> {
    let (base, log) = split_log(name);
    if let Ok([instance, database]) = resource_ids(base, ["instances", "databases"]) {
        return Ok(Location {
            owner: None,
            instance,
            database,
            log,
        });
    }
    let [owner, instance, database] = resource_ids(base, ["projects", "instances", "databases"])?;
    Ok(Location {
        owner: Some(owner),
        instance,
        database,
        log,
    })
}

// Scope both snapshots to the authorized project. A target in a different
// project must be indistinguishable from a target that does not exist.
async fn snapshot(
    target: &DatabaseTarget,
    name: &str,
    destination: bool,
    metadata: bool,
) -> Result<Value, ConnectError> {
    let loc = location(name)?;
    if destination && loc.log.is_none() {
        return Err(unsupported());
    }
    let rows=target.db.query_static(
        "SELECT i.metadata->>'engine',c.resource_id,
                CASE WHEN c.sync_history IS NOT NULL THEN h.metadata::text ELSE s.metadata::text END
         FROM instance i JOIN db d ON i.resource_id=d.instance
         LEFT JOIN db_schema s ON s.instance=d.instance AND s.db_name=d.name
         LEFT JOIN changelog c ON c.instance=d.instance AND c.db_name=d.name AND c.resource_id=$6
         LEFT JOIN sync_history h ON h.resource_id=c.sync_history AND h.instance=d.instance AND h.db_name=d.name
         WHERE i.workspace=$1 AND i.project IS NOT DISTINCT FROM $2::text
           AND d.instance=$3 AND d.name=$4 AND d.project=$5 AND NOT i.deleted AND NOT d.deleted",
        vec![Box::new(target.access.claims.workspace_id.clone()),Box::new(loc.owner.map(str::to_owned)),
            Box::new(loc.instance.to_owned()),Box::new(loc.database.to_owned()),Box::new(target.project.clone()),
            Box::new(loc.log.map(str::to_owned))]).await.map_err(internal)?;
    let row = rows.first().ok_or_else(|| {
        if destination {
            ConnectError::not_found(format!("changelog {name:?} not found"))
        } else {
            ConnectError::not_found(format!("database {name:?} not found"))
        }
    })?;
    if row.get::<_, Option<&str>>(0) != Some("POSTGRES") {
        return Err(unsupported());
    }
    let side = if destination { "target" } else { "source" };
    if let Some(id) = loc.log
        && row.get::<_, Option<&str>>(1).is_none()
    {
        return Err(ConnectError::internal(format!(
            "failed to get {side} schema: changelog {id:?} not found"
        )));
    }
    let raw = row.get::<_, Option<&str>>(2).ok_or_else(|| {
        if metadata {
            ConnectError::not_found(format!(
                "schema not found for database {name:?}; sync the database first"
            ))
        } else {
            ConnectError::internal(format!(
                "failed to get {side} schema: database schema not found for {}/{}",
                loc.instance, loc.database
            ))
        }
    })?;
    let message =
        metadata_json::decode("omni.metadata.DatabaseSchemaMetadata", raw).map_err(internal)?;
    Ok(json!(message))
}

impl AuthService {
    pub(in crate::auth) async fn diff_metadata(
        &self,
        ctx: RequestContext,
        req: DiffMetadataRequest,
    ) -> ServiceResult<DiffMetadataResponse> {
        let source = self
            .database_target(&ctx, &req.name, METADATA, "bb.databases.diffMetadata", "")
            .await
            .map_err(|mut e| {
                if e.code == connectrpc::ErrorCode::InvalidArgument
                    && let Some(message) = e.message.as_mut()
                    && let Some(reason) =
                        message.strip_prefix(&format!("failed to parse {:?}: ", req.name))
                {
                    *message = reason.to_owned();
                }
                e
            })?;
        let target = req
            .target_metadata
            .as_option()
            .ok_or_else(|| ConnectError::invalid_argument("target_metadata is required"))?;
        let old = snapshot(&source, &req.name, false, true).await?;
        let diff = preview(&old, &json!(target))?;
        Ok(Response::new(DiffMetadataResponse {
            diff,
            ..Default::default()
        }))
    }
    pub(in crate::auth) async fn diff_schema(
        &self,
        ctx: RequestContext,
        req: DiffSchemaRequest,
    ) -> ServiceResult<DiffSchemaResponse> {
        let (base, _) = split_log(&req.name);
        let source = self
            .database_target(&ctx, base, SCHEMA, "bb.databases.get", "")
            .await?;
        let request = json!(req);
        let old = snapshot(&source, &req.name, false, false)
            .await
            .map_err(|mut e| {
                if request.get("schema").is_some()
                    && let Some(reason) = e.message.as_mut()
                    && let Some(message) = reason.strip_prefix("failed to get source schema: ")
                {
                    *reason = format!("failed to compute schema diff: {message}");
                }
                e
            })?;
        let new = if let Some(name) = request["changelog"].as_str() {
            snapshot(&source, name, true, false).await?
        } else if let Some(schema) = request["schema"].as_str() {
            parse_sdl(schema)?
        } else {
            return Err(ConnectError::internal(
                "failed to get target schema: must set the schema or change history id as the target",
            ));
        };
        let diff = if request.get("schema").is_some()
            && let Some(commands) = additive(&old, &new)
        {
            commands.join(";\n")
        } else {
            preview(&old, &new)?
        };
        Ok(Response::new(DiffSchemaResponse {
            diff,
            ..Default::default()
        }))
    }
}

#[derive(Debug, PartialEq)]
struct Column<'a> {
    name: &'a str,
    kind: &'a str,
    nullable: bool,
    default: Option<&'a str>,
}
struct Table<'a> {
    name: &'a str,
    columns: Vec<Column<'a>>,
}

fn only(v: &Value, keys: &[&str]) -> Option<()> {
    v.as_object()?
        .keys()
        .all(|k| keys.contains(&k.as_str()))
        .then_some(())
}
fn identifier(value: &Value) -> Option<&str> {
    let name = value["name"].as_str()?;
    crate::auth::postgres_types::preview_identifier(name).then_some(name)
}

// A partial view must not turn an unrecognized object into DROP SQL.
fn table<'a>(meta: &'a Value, peer: &Value) -> Option<Option<Table<'a>>> {
    // Preserve context from a synchronized editor draft only when both
    // sides agree. An omitted owner must not imply an ownership change.
    let context = |a: &Value, b: &Value, keys: &[&str]| {
        keys.iter().all(|k| a.get(*k) == b.get(*k)).then_some(())
    };
    only(
        meta,
        &[
            "name",
            "schemas",
            "characterSet",
            "collation",
            "owner",
            "searchPath",
        ],
    )?;
    context(
        meta,
        peer,
        &["characterSet", "collation", "owner", "searchPath"],
    )?;
    let [schema] = meta["schemas"].as_array()?.as_slice() else {
        return None;
    };
    only(schema, &["name", "tables", "owner", "comment"])?;
    let other = &peer["schemas"][0];
    context(schema, other, &["owner", "comment"])?;
    if schema["name"] != "public" {
        return None;
    }
    let Some(tables) = schema.get("tables") else {
        return Some(None);
    };
    let tables = tables.as_array()?;
    if tables.is_empty() {
        return Some(None);
    }
    let [t] = tables.as_slice() else { return None };
    only(
        t,
        &[
            "name",
            "columns",
            "rowCount",
            "dataSize",
            "indexSize",
            "owner",
        ],
    )?;
    context(t, &other["tables"][0], &["owner"])?;
    let name = identifier(t)?;
    let input = t["columns"].as_array()?;
    if input.is_empty() || input.len() > 128 {
        return None;
    }
    let mut columns = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (i, c) in input.iter().enumerate() {
        only(
            c,
            &[
                "name",
                "type",
                "position",
                "nullable",
                "default",
                "notNullConstraintName",
            ],
        )?;
        // PostgreSQL 18 records a constraint even for a plain NOT NULL.
        // The editor can reconstruct only the ordinary generated name.
        // Do not silently discard an explicit name or a collision suffix.
        if let Some(nn) = c.get("notNullConstraintName") {
            let generated = format!("{name}_{}_not_null", identifier(c)?);
            if c["nullable"] == true
                || generated.len() > 63
                || nn.as_str() != Some(generated.as_str())
            {
                return None;
            }
        }
        let name = identifier(c)?;
        if !seen.insert(name) || c.get("position").is_some_and(|p| p != i + 1) {
            return None;
        }
        let kind = c["type"].as_str()?;
        if !crate::auth::postgres_types::catalog_scalar(kind) {
            return None;
        }
        let default = c.get("default").and_then(Value::as_str);
        if default.is_some_and(|v| !crate::auth::pg_schema::column_default(kind, v)) {
            return None;
        }
        columns.push(Column {
            default,
            name,
            kind,
            nullable: c["nullable"] == true,
        });
    }
    Some(Some(Table { name, columns }))
}

// SDL declarations and stored metadata meet at PostgreSQL format_type names.
// Only normalize aliases after matching the entire declaration.
fn sdl_type(raw: &str) -> Option<String> {
    let mut kind = raw
        .split_ascii_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
        .replace(", ", ",");
    let base = kind.split(['(', ' ']).next()?;
    match base {
        "varchar" => kind.replace_range(..base.len(), "character varying"),
        "decimal" => kind.replace_range(..base.len(), "numeric"),
        "timestamptz" if !kind.contains(' ') => {
            kind.replace_range(..base.len(), "timestamp");
            kind.push_str(" with time zone");
        }
        "timestamp" if !kind.contains(' ') => kind.push_str(" without time zone"),
        _ => {}
    }
    crate::auth::postgres_types::catalog_scalar(&kind).then_some(kind)
}

fn parse_sdl(sql: &str) -> Result<Value, ConnectError> {
    static CREATE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?i-u)^\s*create\s+table\s+public\.([a-z_][a-z_0-9]{0,62})\s*\(([a-z_0-9,()\s]+)\)\s*;?\s*$",
        )
        .unwrap()
    });
    static COLUMN: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i-u)^\s*([a-z_][a-z_0-9]{0,62})\s+([a-z]+(?:\s+varying)?(?:\([0-9]+(?:,\s*[0-9]+)?\))?(?:\s+with(?:out)?\s+time\s+zone)?)(\s+not\s+null)?\s*$").unwrap()
    });
    if sql.len() > 65536 {
        return Err(unsupported());
    }
    let captures = CREATE.captures(sql).ok_or_else(unsupported)?;
    let mut columns = Vec::new();
    for raw in crate::auth::postgres_types::columns(&captures[2]) {
        if columns.len() >= 128 {
            return Err(unsupported());
        }
        let c = COLUMN.captures(raw).ok_or_else(unsupported)?;
        let kind = sdl_type(&c[2]).ok_or_else(unsupported)?;
        columns.push(
            json!({"name":c[1].to_ascii_lowercase(),"type":kind,"nullable":c.get(3).is_none()}),
        );
    }
    Ok(
        json!({"schemas":[{"name":"public","tables":[{"name":captures[1].to_ascii_lowercase(),"columns":columns}]}]}),
    )
}

// Restrict executable SDL to one validated declaration. A broader preview
// may include removals or rewrites and must never be used as a task script.
pub(in crate::auth) fn release_commands(sheet: &str, source: &str) -> Option<Vec<String>> {
    let old: Value = serde_json::from_str(source).ok()?;
    let new = parse_sdl(sheet).ok()?;
    additive(&old, &new)
}

fn additive(old: &Value, new: &Value) -> Option<Vec<String>> {
    // Schema text carries no database owner, encoding or search path.
    // Validate these catalog fields without treating them as edits.
    let before = table(old, old)?;
    let after = table(new, new)??;
    if after.columns.len() > 16 || after.columns.iter().any(|col| col.default.is_some()) {
        return None;
    }
    if let Some(current) = &before {
        if current.name != after.name || !after.columns.starts_with(&current.columns) {
            return None;
        }
        let fields = old["schemas"][0]["tables"][0]["columns"].as_array()?;
        for (index, field) in fields.iter().enumerate() {
            if field["position"] != index + 1
                || field.get("default").is_some()
                || field.get("nullable").is_some_and(|v| !v.is_boolean())
            {
                return None;
            }
        }
    }
    let mut commands = render(before, Some(after)).ok()?;
    match old["schemas"][0].get("comment") {
        None => (),
        Some(value) if value == "standard public schema" => {
            commands.push("COMMENT ON SCHEMA \"public\" IS NULL".into())
        }
        _ => return None,
    }
    Some(commands)
}

fn preview(old: &Value, new: &Value) -> Result<String, ConnectError> {
    let before = table(old, new).ok_or_else(unsupported)?;
    let after = table(new, old).ok_or_else(unsupported)?;
    Ok(render(before, after)?.join(";\n"))
}

fn render(
    before: Option<Table<'_>>,
    after: Option<Table<'_>>,
) -> Result<Vec<String>, ConnectError> {
    let suffix = |c: &Column<'_>| {
        let mut out = if c.nullable {
            String::new()
        } else {
            " NOT NULL".to_owned()
        };
        if let Some(expr) = c.default {
            out.push_str(" DEFAULT ");
            out.push_str(expr);
        }
        out
    };
    let (a, b) = match (before, after) {
        (None, None) => return Ok(Vec::new()),
        (None, Some(b)) => {
            let cols = b
                .columns
                .iter()
                .map(|c| format!("    \"{}\" {}{}", c.name, c.kind, suffix(c)))
                .collect::<Vec<_>>()
                .join(",\n");
            return Ok(vec![format!(
                "CREATE TABLE \"public\".\"{}\" (\n{cols}\n)",
                b.name
            )]);
        }
        (Some(a), None) => {
            return Ok(vec![format!(
                "DROP TABLE \"public\".\"{}\" CASCADE",
                a.name
            )]);
        }
        (Some(a), Some(b)) if a.name == b.name => (a, b),
        _ => return Err(unsupported()),
    };
    let prefix = format!("ALTER TABLE public.{}", a.name);
    let mut ops = Vec::new();
    let mut removed: Vec<_> = a.columns.iter().skip(b.columns.len()).collect();
    removed.sort_unstable_by_key(|col| col.name);
    for col in removed {
        ops.push(format!("{prefix} DROP COLUMN {}", col.name));
    }
    // Omni orders changes by name, then fills ADD slots in target order
    // because PostgreSQL always appends new columns.
    let mut order: Vec<_> = (0..b.columns.len()).collect();
    order.sort_unstable_by_key(|&i| b.columns[i].name);
    let mut added = b.columns.iter().skip(a.columns.len());
    for i in order {
        let Some(from) = a.columns.get(i) else {
            let col = added.next().ok_or_else(unsupported)?;
            ops.push(format!(
                "{prefix} ADD COLUMN {} {}{}",
                col.name,
                col.kind,
                suffix(col)
            ));
            continue;
        };
        let to = &b.columns[i];
        if from.name != to.name {
            return Err(unsupported());
        }
        if from.kind != to.kind {
            if !matches!(
                (from.kind, to.kind),
                ("smallint", "integer" | "bigint") | ("integer", "bigint")
            ) {
                return Err(unsupported());
            }
            ops.push(format!(
                "{prefix} ALTER COLUMN {} TYPE {}",
                to.name, to.kind
            ));
        }
        if from.nullable != to.nullable {
            let action = if to.nullable { "DROP" } else { "SET" };
            ops.push(format!(
                "{prefix} ALTER COLUMN {} {action} NOT NULL",
                to.name
            ));
        }
        if from.default != to.default {
            // A type rewrite can consume a default change in the upstream
            // planner. Do not emit an unverified combined conversion.
            if from.kind != to.kind || from.nullable != to.nullable {
                return Err(unsupported());
            }
            let change = to.default.map_or_else(
                || "DROP DEFAULT".to_owned(),
                |expr| format!("SET DEFAULT {expr}"),
            );
            ops.push(format!("{prefix} ALTER COLUMN {} {change}", to.name));
        }
    }
    Ok(ops)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unsupported_input_cannot_remove_objects() {
        let old = parse_sdl("CREATE TABLE public.t (id integer NOT NULL);").unwrap();
        let mut target = old.clone();
        target["schemas"][0]["tables"][0]["indexes"] = json!([{"name":"idx"}]);
        assert!(preview(&old, &target).is_err());
        assert!(preview(&target, &old).is_err());
        assert!(preview(&old, &json!({})).is_err());
        assert!(parse_sdl("CREATE TABLE public.t (x text); SELECT 1").is_err());
        let duplicate = parse_sdl("CREATE TABLE public.t (x text, x integer)").unwrap();
        assert!(preview(&old, &duplicate).is_err());
    }
    #[test]
    fn pg18_generated_not_null_name_round_trips_through_editor() {
        let mut saved = parse_sdl("CREATE TABLE public.t (id integer NOT NULL)").unwrap();
        let draft = parse_sdl("CREATE TABLE public.t (id bigint NOT NULL)").unwrap();
        let column =
            |name: &str| json!({"name":"id","type":"integer","notNullConstraintName":name});
        saved["schemas"][0]["tables"][0]["columns"][0] = column("t_id_not_null");
        assert!(preview(&saved, &draft).unwrap().contains("bigint"));
        assert_eq!(preview(&saved, &saved).unwrap(), "");
        for name in ["named", "t_id_not_null1", "t_other_not_null"] {
            saved["schemas"][0]["tables"][0]["columns"][0] = column(name);
            assert!(preview(&saved, &draft).is_err());
            assert!(preview(&draft, &saved).is_err());
        }
        saved["schemas"][0]["tables"][0]["columns"][0] = column("t_id_not_null");
        saved["schemas"][0]["tables"][0]["columns"][0]["nullable"] = json!(true);
        assert!(preview(&saved, &draft).is_err());
    }

    #[test]
    fn diff_typed_columns_keeps_modifiers_and_rejects_partial_types() {
        let old = parse_sdl("CREATE TABLE public.t (id integer)").unwrap();
        let typed = parse_sdl("CREATE TABLE public.t (id integer, val DECIMAL(12, 2), label varchar(8), seen timestamptz(3) NOT NULL, stamp timestamp)").unwrap();
        assert_eq!(
            preview(&old, &typed).unwrap(),
            concat!(
                "ALTER TABLE public.t ADD COLUMN val numeric(12,2);\n",
                "ALTER TABLE public.t ADD COLUMN label character varying(8);\n",
                "ALTER TABLE public.t ADD COLUMN seen timestamp(3) with time zone NOT NULL;\n",
                "ALTER TABLE public.t ADD COLUMN stamp timestamp without time zone"
            )
        );
        let canonical = parse_sdl("CREATE TABLE public.t (id integer, val numeric(12,2), label character varying(8), seen timestamp(3) with time zone NOT NULL, stamp timestamp without time zone)").unwrap();
        assert_eq!(preview(&canonical, &typed).unwrap(), "");
        for bad in [
            "numeric(2,)",
            "numeric((4))",
            "varchar(0)",
            "timestamp(7)",
            "text unique",
            "varchar(1)[]",
            "mytype",
            "timestamptz without time zone",
        ] {
            assert!(
                parse_sdl(&format!("CREATE TABLE public.t (val {bad})")).is_err(),
                "{bad}"
            );
        }
        let mut narrowed = typed.clone();
        narrowed["schemas"][0]["tables"][0]["columns"][2]["type"] = json!("character varying(2)");
        assert!(preview(&typed, &narrowed).is_err());
    }

    #[test]
    fn synchronized_context_must_match_the_editor_draft() {
        let mut original = parse_sdl("CREATE TABLE public.t (id integer)").unwrap();
        original["owner"] = json!("db_owner");
        original["schemas"][0]["comment"] = json!("standard public schema");
        original["schemas"][0]["tables"][0]["owner"] = json!("editor");
        assert_eq!(preview(&original, &original).unwrap(), "");
        for path in ["/owner", "/schemas/0/comment", "/schemas/0/tables/0/owner"] {
            let mut draft = original.clone();
            *draft.pointer_mut(path).unwrap() = json!("changed");
            assert!(preview(&original, &draft).is_err());
            assert!(preview(&draft, &original).is_err());
        }
    }

    #[test]
    fn diff_literal_defaults_without_accepting_expressions() {
        let old = parse_sdl("CREATE TABLE public.t (x integer NOT NULL)").unwrap();
        let mut new = old.clone();
        new["schemas"][0]["tables"][0]["columns"][0]["default"] = json!("7");
        assert_eq!(
            preview(&old, &new).unwrap(),
            "ALTER TABLE public.t ALTER COLUMN x SET DEFAULT 7"
        );
        assert_eq!(
            preview(&new, &old).unwrap(),
            "ALTER TABLE public.t ALTER COLUMN x DROP DEFAULT"
        );
        assert_eq!(preview(&new, &new).unwrap(), "");
        new["schemas"][0]["tables"][0]["columns"][0]["type"] = json!("bigint");
        assert!(preview(&old, &new).is_err());
        new["schemas"][0]["tables"][0]["columns"][0]["type"] = json!("integer");
        for expr in ["1+2", "1; DROP TABLE t", "nextval('seq')", "false"] {
            new["schemas"][0]["tables"][0]["columns"][0]["default"] = json!(expr);
            assert!(preview(&old, &new).is_err());
        }
    }

    #[test]
    fn changelog_segment_is_not_an_instance_or_project_id() {
        for name in [
            "instances/changelogs/databases/app",
            "projects/changelogs/instances/local/databases/app",
        ] {
            assert_eq!(split_log(name), (name, None));
            assert_eq!(
                split_log(&format!("{name}/changelogs/snap")),
                (name, Some("snap"))
            );
        }
    }
}
