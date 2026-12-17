//! Claim synchronized constant projections and bounded PostgreSQL and MySQL rule reviews.
use super::{Error, RequestDb};
use crate::auth::plans::constant_projections;

const PAGE: &str = r#"SELECT r.project,r.issue_id,b.content,
 item.entry->>'id',spec.cfg->>'sheetSha256',ARRAY(SELECT jsonb_array_elements_text(sample.targets)),
 (jsonb_array_length(sample.targets) BETWEEN 1 AND 16
   AND pol.payload->'rules' <@ '["SYNTAX","REQUIRE_IS_NULL","REQUIRE_WHERE","DISALLOW_DROP_OBJECT","DISALLOW_TRUNCATE","DISALLOW_DROP_CONSTRAINT","DISALLOW_RENAME","REQUIRE_PRIMARY_KEY",1,5,6,7,8,9,10,11]'
 ) IS TRUE, (pol.payload->'rules')::text,
 ARRAY(SELECT ins.metadata->>'engine'
     FROM jsonb_array_elements_text(sample.targets) WITH ORDINALITY AS t(target,ord)
     JOIN db d ON d.project=r.project AND NOT d.deleted
     JOIN instance ins ON ins.workspace=p.workspace AND ins.resource_id=d.instance AND NOT ins.deleted
     WHERE jsonb_array_length(sample.targets)<=16 AND t.target=COALESCE('projects/'||ins.project||'/','')||'instances/'||ins.resource_id||'/databases/'||d.name
     ORDER BY t.ord),
 CASE WHEN (b.content LIKE 'INSERT INTO %' OR b.content LIKE 'DELETE FROM %' OR b.content LIKE 'UPDATE %'
     OR b.content LIKE '%CREATE TABLE %' OR b.content LIKE '%DROP INDEX %' OR b.content LIKE '% DROP KEY %' OR b.content LIKE '% DROP CONSTRAINT %' OR b.content LIKE '% DROP COLUMN %') AND jsonb_array_length(sample.targets) <= 16
 THEN ARRAY(SELECT CASE WHEN octet_length(ds.metadata::text) <= 65536 THEN ds.metadata::text ELSE 'null' END
     FROM jsonb_array_elements_text(sample.targets) WITH ORDINALITY AS t(target,ord)
     JOIN db d ON d.project=r.project AND NOT d.deleted
     JOIN instance ins ON ins.workspace=p.workspace AND ins.resource_id=d.instance AND NOT ins.deleted
     LEFT JOIN db_schema ds ON ds.instance=d.instance AND ds.db_name=d.name
     WHERE t.target=COALESCE('projects/'||ins.project||'/','')||'instances/'||ins.resource_id||'/databases/'||d.name
     ORDER BY t.ord) END,
 -- DeriveCheckTargets skips database creation and release-backed specs.
 -- A missing direct sheet must still count, so a partial join cannot win.
 (SELECT count(*)::int FROM jsonb_array_elements(pl.config->'specs') AS candidate(cfg)
    WHERE NOT (candidate.cfg ? 'createDatabaseConfig' AND NOT candidate.cfg ? 'changeDatabaseConfig')
      AND COALESCE(candidate.cfg#>>'{changeDatabaseConfig,release}','')=''),
 COALESCE(spec.cfg->>'enablePriorBackup','false')='false'
 FROM review_run r
 JOIN issue i ON i.project=r.project AND i.id=r.issue_id
 JOIN project p ON p.resource_id=r.project
 JOIN plan pl ON pl.project=i.project AND pl.id=i.plan_id
 CROSS JOIN LATERAL jsonb_array_elements(pl.config->'specs') WITH ORDINALITY AS item(entry,ord)
 CROSS JOIN LATERAL (SELECT item.entry->'changeDatabaseConfig' AS cfg) spec
 -- DeriveCheckTargets samples the ordered direct targets first.
 -- Use that same prefix for eligibility, dialect, schema and comments.
 CROSS JOIN LATERAL (SELECT COALESCE((p.setting->>'ciSamplingSize')::int,0) AS size) sampling
 CROSS JOIN LATERAL (SELECT CASE WHEN sampling.size>0 AND sampling.size<jsonb_array_length(spec.cfg->'targets')
    THEN (SELECT jsonb_agg(t.target ORDER BY t.ord)
          FROM jsonb_array_elements(spec.cfg->'targets') WITH ORDINALITY AS t(target,ord)
          WHERE t.ord<=sampling.size)
    ELSE spec.cfg->'targets' END AS targets) sample
 JOIN sheet_blob b ON b.sha256=CASE WHEN spec.cfg->>'sheetSha256' ~ '^[0-9a-fA-F]{64}$'
    THEN decode(spec.cfg->>'sheetSha256','hex') END
 JOIN sheet_blob_ref ref ON ref.sha256=b.sha256 AND ref.project=r.project
 LEFT JOIN LATERAL (SELECT payload
    FROM policy pol
    WHERE pol.workspace=p.workspace AND pol.type='REVIEW_RULE' AND pol.enforce
    AND ((pol.resource_type='PROJECT' AND pol.resource='projects/'||r.project)
      OR (pol.resource_type='WORKSPACE' AND pol.resource='workspaces/'||p.workspace))
    ORDER BY pol.resource_type LIMIT 1) pol ON true
 WHERE r.status='AVAILABLE' AND NOT p.deleted AND NOT pl.deleted
 AND (r.project,r.issue_id)>($1,$2)
 AND COALESCE(r.payload->>'approvalInputVersion','0')=COALESCE(pl.config->>'approvalInputVersion','0')
 AND octet_length(b.content)<=65536
 AND jsonb_array_length(pl.config->'specs') BETWEEN 1 AND 4 AND COALESCE(spec.cfg->>'release','')=''
 AND jsonb_array_length(sample.targets)>0
 AND NOT EXISTS(SELECT FROM setting WHERE workspace=p.workspace AND name='AI'
    AND value @> '{"enabled":true,"sqlReviewEnabled":true}')
 AND position('gh-ost' in lower(b.content))=0
 AND COALESCE((
    jsonb_typeof(pol.payload->'rules')='array'
       AND (pol.payload->'rules' @> '["SYNTAX"]' OR pol.payload->'rules' @> '[1]')
       AND pol.payload->'rules' <@ '["SYNTAX","WALK_THROUGH","ONLINE_MIGRATION","PRIOR_BACKUP",
          "REQUIRE_IS_NULL","REQUIRE_WHERE","DISALLOW_DROP_OBJECT","DISALLOW_TRUNCATE",
          "DISALLOW_DROP_CONSTRAINT","DISALLOW_RENAME","REQUIRE_PRIMARY_KEY",1,2,3,4,5,6,7,8,9,10,11]'
 ),true)
 AND NOT EXISTS (
    SELECT FROM jsonb_array_elements_text(sample.targets) t(target)
    WHERE NOT EXISTS (
        SELECT FROM instance ins JOIN db d ON d.instance=ins.resource_id
        LEFT JOIN db_schema ds ON ds.instance=d.instance AND ds.db_name=d.name
        WHERE ins.workspace=p.workspace AND NOT ins.deleted AND NOT d.deleted
        AND (ins.metadata->>'engine'=ANY($3::text[]) OR
          (ds.instance IS NOT NULL AND ins.metadata->>'engine' IN ('POSTGRES','MYSQL','MARIADB')))
        AND d.project=r.project AND (ins.project IS NULL OR ins.project=d.project)
        AND target=COALESCE('projects/'||ins.project||'/','')||'instances/'||ins.resource_id||'/databases/'||d.name
    )
 )
 ORDER BY r.project,r.issue_id,item.ord LIMIT 8 FOR UPDATE OF r SKIP LOCKED"#;

pub(super) fn review_dialect<'a>(engine: &'a str, sql: &str) -> Option<&'a str> {
    if engine != "MARIADB" {
        return Some(engine);
    }
    // Only share syntax for the common forms. The classifier still checks
    // every identifier and requires the whole statement to match.
    sql.lines()
        .filter(|line| !line.trim().is_empty())
        .all(|line| {
            let line = line.trim_start();
            [
                "CREATE TABLE ",
                "INSERT INTO ",
                "UPDATE ",
                "DELETE FROM ",
                "DROP TABLE ",
                "DROP VIEW ",
                "TRUNCATE ",
            ]
            .iter()
            .any(|prefix| line.starts_with(prefix))
                || (line.starts_with("ALTER TABLE ")
                    && (line.ends_with(" DROP PRIMARY KEY;")
                        || [
                            " ADD PRIMARY KEY ",
                            " ADD INDEX ",
                            " ADD COLUMN ",
                            " DROP COLUMN ",
                            " RENAME COLUMN ",
                            " RENAME TO ",
                        ]
                        .iter()
                        .any(|form| line.contains(form))))
        })
        .then_some("MYSQL")
}

#[derive(Default)]
pub(super) struct Cursor(String, i64);

impl Cursor {
    pub(super) async fn claim(
        &mut self,
        db: &RequestDb,
        replica: &str,
    ) -> Result<Option<super::Claim>, Error> {
        let replica = replica.to_owned();
        let project = self.0.clone();
        let issue = self.1;
        let (next,job)=db.run(move |client| Box::pin(async move {
            let tx=client.transaction().await?;
            let rows=tx.query(PAGE,&[&project,&issue,&crate::auth::engine_checks::without_reviewer()]).await?;
            let mut next=Self::default();
            let mut consumed = 0;
            for group in rows.chunk_by(|a,b| a.get::<_,&str>(0)==b.get::<_,&str>(0)
                && a.get::<_,i64>(1)==b.get::<_,i64>(1)) {
                let row=&group[0];
                consumed+=group.len();
                if group.len()!=row.get::<_,i32>(10) as usize && consumed==8 {
                    // The last issue may straddle a page boundary. Retry it
                    // first on the next page, never a subset of its specs.
                    break;
                }
                next=Self(row.get(0),row.get(1));
                let Some(findings)=evaluate_specs(group) else {continue};
                let changed=tx.query_opt("UPDATE review_run SET status='RUNNING',updated_at=now(),replica_id=$3
                    WHERE project=$1 AND issue_id=$2 AND status='AVAILABLE' RETURNING attempt",
                    &[&next.0,&next.1,&replica]).await?;
                if let Some(attempt)=changed {
                    tx.commit().await?;
                    let job=super::Claim{project:next.0.clone(),issue:next.1,attempt:attempt.get(0),findings};
                    return Ok((next,Some(job)));
                }
            }
            if rows.len()<8 {next=Self::default();}
            Ok((next,None))
        })).await?;
        *self = next;
        Ok(job)
    }
}

// Overlapping specs execute in no fixed order. Only share targets when
// every affected statement can be reviewed without catalog simulation.
// The dialect evaluator must still consume the complete sheet.
fn independent(sql: &str) -> bool {
    constant_projections(sql)
        || sql
            .lines()
            .filter(|line| !line.is_empty())
            .all(|line| line.starts_with("DELETE FROM ") || line.starts_with("UPDATE "))
}

// A scalar CREATE against a synchronized empty public schema has no
// external dependencies. Accept a standalone inline key correction too.
// Limit this path to the preview grammar and reject catalog ambiguity.
fn fresh_preview(sql: &str, engines: &[String], schemas: &[String]) -> bool {
    use crate::auth::postgres_types::{before_comment_reset, preview_table};
    let create = before_comment_reset(sql).unwrap_or(sql);
    let inline_key = sql
        .strip_prefix("CREATE TABLE public.")
        .and_then(|s| s.strip_suffix(" PRIMARY KEY);"))
        .and_then(|s| s.split_once(" ("))
        .and_then(|(name, field)| {
            let (column, kind) = field.split_once(' ')?;
            Some(
                crate::auth::postgres_types::preview_identifier(name)
                    && crate::auth::postgres_types::preview_identifier(column)
                    && matches!(kind, "INTEGER" | "BIGINT" | "INT"),
            )
        })
        .unwrap_or(false);
    if (!inline_key && preview_table(create).is_none())
        || engines.is_empty()
        || engines.len() != schemas.len()
        || engines.iter().any(|engine| engine != "POSTGRES")
    {
        return false;
    }
    schemas.iter().all(|raw| {
        let Ok(serde_json::Value::Object(db)) = serde_json::from_str(raw) else {
            return false;
        };
        if db.keys().any(|key| {
            !matches!(
                key.as_str(),
                "name" | "schemas" | "owner" | "characterSet" | "collation" | "searchPath"
            )
        }) {
            return false;
        }
        let Some([serde_json::Value::Object(schema)]) = db
            .get("schemas")
            .and_then(|v| v.as_array())
            .map(Vec::as_slice)
        else {
            return false;
        };
        schema.get("name").and_then(|s| s.as_str()) == Some("public")
            && schema
                .keys()
                .all(|key| matches!(key.as_str(), "name" | "owner" | "comment" | "tables"))
            && schema
                .get("tables")
                .is_none_or(|tables| tables.as_array().is_some_and(Vec::is_empty))
    })
}

// Restrict conflict review to a single explicit key and one typed
// payload. The executor accepts more forms than the reviewer can resolve.
pub(super) struct Upsert<'a> {
    table: &'a str,
    key: &'a str,
    values: [(&'a str, &'a str); 2],
}

pub(super) fn upsert(line: &str) -> Option<Upsert<'_>> {
    use crate::auth::postgres_types::preview_identifier;
    use std::sync::LazyLock;
    static SQL: LazyLock<regex::Regex> = LazyLock::new(|| {
        let id = r"[a-z_][a-z_0-9]{0,62}";
        let text = crate::auth::rollouts::POSTGRES_TEXT;
        let int = r"-?[0-9]{1,9}";
        regex::Regex::new(&format!(
            r"\AINSERT INTO public\.({id}) \(({id}), ({id})\) VALUES \(({int}), ({int}|TRUE|FALSE|{text})\) ON CONFLICT \(({id})\) DO UPDATE SET ({id}) *= *(?i-u:excluded)\.({id});\z"
        )).unwrap()
    });
    let (_, [table, key, column, id, value, target, dest, src]) = SQL.captures(line)?.extract();
    if ![table, key, column].into_iter().all(preview_identifier)
        || key == column
        || key != target
        || column != dest
        || column != src
    {
        return None;
    }
    Some(Upsert {
        table,
        key,
        values: [(key, id), (column, value)],
    })
}

// Resolve every write against each synchronized target before handing a
// complete sheet to the rules. DML does not mutate the schema between lines.
fn known_writes(sql: &str, engines: &[String], schemas: &[String]) -> bool {
    use crate::auth::postgres_types::preview_identifier;
    use serde_json::Value;
    use std::{collections::HashMap, sync::LazyLock};
    static POSTGRES: LazyLock<regex::Regex> = LazyLock::new(|| write_pattern(false));
    static MYSQL: LazyLock<regex::Regex> = LazyLock::new(|| write_pattern(true));
    if engines.is_empty() || engines.len() != schemas.len() {
        return false;
    }
    let mysql = engines
        .iter()
        .all(|e| matches!(e.as_str(), "MYSQL" | "MARIADB"));
    let pattern = if mysql {
        &MYSQL
    } else if engines.iter().all(|e| e == "POSTGRES") {
        &POSTGRES
    } else {
        return false;
    };
    let mut writes = HashMap::new();
    let mut keys = HashMap::new();
    for (index, line) in sql.lines().enumerate() {
        if index >= 64 {
            return false;
        }
        if mysql && line.starts_with("INSERT INTO ") {
            use crate::auth::rollouts::{MYSQL_DUPLICATE, mysql_write_insert_with};
            let Some(body) = line.strip_suffix(';') else {
                return false;
            };
            let mut fields = Vec::new();
            let Some((table, _)) =
                mysql_write_insert_with(body, |name, value| fields.push((name, value)))
            else {
                return false;
            };
            if body.contains(MYSQL_DUPLICATE) {
                keys.insert(table, "id");
            }
            writes.entry(table).or_insert_with(Vec::new).extend(fields);
            continue;
        }
        if !mysql && line.starts_with("INSERT INTO ") {
            if let Some(insert) = crate::auth::projections::reports::review_insert(line) {
                writes
                    .entry(insert.table)
                    .or_insert_with(Vec::new)
                    .extend(insert.fields);
                continue;
            }
            let Some(insert) = upsert(line) else {
                return false;
            };
            if keys
                .insert(insert.table, insert.key)
                .is_some_and(|prior| prior != insert.key)
            {
                return false;
            }
            writes
                .entry(insert.table)
                .or_insert_with(Vec::new)
                .extend(insert.values);
            continue;
        }
        let Some(parts) = pattern.captures(line) else {
            return false;
        };
        let name = parts.get(2).unwrap().as_str();
        if !preview_identifier(name) || (&parts[1] == "UPDATE") != parts.get(3).is_some() {
            return false;
        }
        let fields = writes.entry(name).or_insert_with(Vec::new);
        if let Some(column) = parts.get(3) {
            if !preview_identifier(column.as_str()) {
                return false;
            }
            fields.push((column.as_str(), parts.get(4).unwrap().as_str()));
        }
        if let Some(filter) = parts.get(5)
            && !write_filter(filter.as_str(), mysql, fields)
        {
            return false;
        }
    }
    !writes.is_empty()
        && schemas.iter().all(|raw| {
            let Ok(db) = serde_json::from_str::<Value>(raw) else {
                return false;
            };
            let Some([schema]) = db["schemas"].as_array().map(Vec::as_slice) else {
                return false;
            };
            let Some(tables) = schema["tables"].as_array() else {
                return false;
            };
            let valid_schema = if mysql {
                schema.get("name").is_none_or(|name| name == "")
            } else {
                schema["name"] == "public"
            };
            if !valid_schema
                || tables.len() > 256
                || db.get("eventTriggers").is_some()
                || db.get("event_triggers").is_some()
            {
                return false;
            }
            writes.iter().all(|(relation, columns)| {
                write_table(
                    tables,
                    relation,
                    columns,
                    mysql,
                    keys.get(relation).copied(),
                )
            })
        })
}

fn write_pattern(mysql: bool) -> regex::Regex {
    let id = r"[a-z_][a-z_0-9]{0,62}";
    let text = crate::auth::rollouts::POSTGRES_TEXT;
    // MySQL || is not PostgreSQL concatenation. Do not infer arithmetic
    // types from unsigned values, division or server SQL modes.
    let (schema, boolean) = if mysql {
        ("", "")
    } else {
        (r"public\.", "|TRUE|FALSE")
    };
    let scalar = format!(r"(?:-?[0-9]{{1,9}}{boolean}|{text})");
    let assigned = if mysql {
        scalar.clone()
    } else {
        format!(r"(?:{scalar}|{id} [*+-] [0-9]{{1,9}}|{id} / [1-9][0-9]{{0,8}}|{id} \|\| {text})")
    };
    regex::Regex::new(&format!(
        r"\A(DELETE FROM|UPDATE) {schema}({id})(?: SET ({id}) *= *({assigned}))?(?: WHERE (.+))?;\z"
    ))
    .unwrap()
}

// Validate every referenced column on every sampled target before the worker
// claims the run. Consume complete terms so a quoted separator or BETWEEN's
// internal AND never splits the filter. Finding offsets use the original SQL.
fn write_filter<'a>(mut rest: &'a str, mysql: bool, fields: &mut Vec<(&'a str, &'a str)>) -> bool {
    use std::sync::LazyLock;
    fn pattern(mysql: bool) -> regex::Regex {
        let text = crate::auth::rollouts::POSTGRES_TEXT;
        let integer = r"-?[0-9]{1,9}";
        let (boolean, equality, comma) = if mysql {
            ("", r"(?:<=>|=|<>|!=)", ", *")
        } else {
            ("|TRUE|FALSE", r"(?:=|<>|!=)", ", ")
        };
        let scalar = format!(r"(?:{integer}{boolean}|{text})");
        // List members and both interval bounds are integers. One captured
        // integer is sufficient to check compatibility of the entire term.
        regex::Regex::new(&format!(
            r"\A([a-z_][a-z_0-9]{{0,62}}) (?:IS (?:NOT )?NULL|{equality} ({scalar}|NULL)|(?:<=|>=|<|>) ({integer})|(?:NOT )?BETWEEN ({integer}) AND {integer}|(?:NOT )?IN \(({integer})(?:{comma}{integer}){{0,31}}\))"
        )).unwrap()
    }
    static PG: LazyLock<regex::Regex> = LazyLock::new(|| pattern(false));
    static MY: LazyLock<regex::Regex> = LazyLock::new(|| pattern(true));
    let terms = if mysql { &MY } else { &PG };
    for _ in 0..16 {
        let Some(parts) = terms.captures(rest) else {
            return false;
        };
        let column = parts.get(1).unwrap().as_str();
        if !crate::auth::postgres_types::preview_identifier(column) || fields.len() >= 256 {
            return false;
        }
        let literal = parts
            .iter()
            .skip(2)
            .flatten()
            .next()
            .map_or("NULL", |m| m.as_str());
        fields.push((column, literal));
        rest = &rest[parts.get(0).unwrap().end()..];
        if rest.is_empty() {
            return true;
        }
        let Some(next) = rest
            .strip_prefix(" AND ")
            .or_else(|| rest.strip_prefix(" OR "))
        else {
            return false;
        };
        rest = next;
    }
    false
}

fn write_table(
    tables: &[serde_json::Value],
    relation: &str,
    columns: &[(&str, &str)],
    mysql: bool,
    key: Option<&str>,
) -> bool {
    let mut matches = tables
        .iter()
        .filter(|table| table["name"].as_str() == Some(relation));
    let Some(table) = matches.next() else {
        return false;
    };
    let Some(fields) = table["columns"].as_array() else {
        return false;
    };
    if (mysql && table["engine"] != "InnoDB")
        || matches.next().is_some()
        || fields.is_empty()
        || fields.len() > 128
        || table.as_object().is_none_or(|m| {
            m.keys().any(|k| {
                if mysql && matches!(k.as_str(), "engine" | "charset" | "collation") {
                    return false;
                }
                !matches!(
                    k.as_str(),
                    "name"
                        | "columns"
                        | "owner"
                        | "rowCount"
                        | "dataSize"
                        | "indexSize"
                        | "indexes"
                )
            })
        })
    {
        return false;
    }
    if let Some(key) = key {
        let Some([index]) = table["indexes"].as_array().map(Vec::as_slice) else {
            return false;
        };
        if index["primary"] != true
            || index["unique"] != true
            || index["expressions"]
                .as_array()
                .is_none_or(|cols| cols.len() != 1 || cols[0] != key)
        {
            return false;
        }
    }
    columns.iter().all(|&(name, literal)| {
        let mut found = fields
            .iter()
            .filter(|col| col["name"].as_str() == Some(name));
        let Some(col) = found.next() else {
            return false;
        };
        if found.next().is_some()
            || col.get("generation").is_some()
            || col.get("identityGeneration").is_some()
            || col.get("identity_generation").is_some()
        {
            return false;
        }
        if mysql {
            let Some(ty) = col["type"].as_str() else {
                return false;
            };
            return match ty.to_ascii_lowercase().as_str() {
                "int" | "int(11)" | "bigint" | "bigint(20)" => {
                    literal == "NULL" || literal.parse::<i32>().is_ok()
                }
                "text" => literal == "NULL" || literal.starts_with('\''),
                _ => false,
            };
        }
        // The expression grammar permits one source column. Restrict it
        // to the destination to avoid guessing casts between different types.
        let operation = literal
            .strip_prefix(name)
            .and_then(|rest| rest.strip_prefix(' '));
        match col["type"].as_str() {
            Some("integer" | "bigint") => {
                literal == "NULL"
                    || literal.parse::<i32>().is_ok()
                    || operation.is_some_and(|v| v.starts_with(['+', '-', '*', '/']))
            }
            Some("boolean") => matches!(literal, "TRUE" | "FALSE" | "NULL"),
            Some("text") => {
                literal == "NULL"
                    || literal.starts_with('\'')
                    || operation.is_some_and(|v| v.starts_with("|| "))
            }
            _ => false,
        }
    })
}

fn evaluate_specs(rows: &[tokio_postgres::Row]) -> Option<Vec<serde_json::Value>> {
    if rows.len() != rows.first()?.get::<_, i32>(10) as usize {
        return None;
    }
    let mut specs = std::collections::HashSet::new();
    let mut seen = std::collections::HashMap::new();
    let mut total = 0;
    let mut results = Vec::new();
    for row in rows {
        let sql: &str = row.get(2);
        if rows.len() == 1 && constant_projections(sql) {
            return Some(Vec::new());
        }
        let spec = row.get::<_, Option<&str>>(3).filter(|id| !id.is_empty())?;
        let targets: Vec<String> = row.get(5);
        total += targets.len();
        if !specs.insert(spec)
            || total > 16
            || targets
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len()
                != targets.len()
        {
            return None;
        }
        let shareable = independent(sql);
        for target in &targets {
            if let Some(previous) = seen.insert(target.clone(), shareable)
                && !(previous && shareable)
            {
                return None;
            }
        }
        if constant_projections(sql) {
            continue;
        }
        let engines: Vec<String> = row.get(8);
        let schemas: Option<Vec<String>> = row.get(9);
        let pg_insert = engines.iter().any(|e| e == "POSTGRES")
            && sql.lines().any(|line| line.starts_with("INSERT INTO "));
        if pg_insert || !row.get::<_, bool>(6) {
            let catalogs = schemas.as_deref()?;
            if !row.get::<_, bool>(11)
                || !(fresh_preview(sql, &engines, catalogs)
                    || known_writes(sql, &engines, catalogs))
            {
                return None;
            }
        }
        // GetDefaultReviewRulePolicy enables the eleven standard rules.
        // An explicit empty or syntax-disabled policy is handled by CLAIM.
        let policy = row
            .get::<_, Option<&str>>(7)
            .unwrap_or("[1,2,3,4,5,6,7,8,9,10,11]");
        results.extend(evaluate_units(
            sql,
            spec,
            row.get(4),
            policy,
            targets,
            engines,
            schemas,
        )?);
    }
    Some(results)
}

// Go groups one spec by engine in first-target order. Keep each catalog
// attached to its target and stage every result before claiming the run.
// An unsupported unit must never resolve another engine's open threads.
fn evaluate_units(
    sql: &str,
    spec: &str,
    sha: &str,
    policy: &str,
    targets: Vec<String>,
    engines: Vec<String>,
    schemas: Option<Vec<String>>,
) -> Option<Vec<serde_json::Value>> {
    struct Unit {
        engine: String,
        targets: Vec<String>,
        schemas: Vec<String>,
    }
    if targets.is_empty()
        || targets.len() != engines.len()
        || schemas.as_ref().is_some_and(|s| s.len() != targets.len())
        || targets
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len()
            != targets.len()
    {
        return None;
    }
    let mut catalogs = schemas.map(Vec::into_iter);
    let mut units: Vec<Unit> = Vec::new();
    for (target, engine) in targets.into_iter().zip(engines) {
        let unit = if let Some(index) = units.iter().position(|u| u.engine == engine) {
            &mut units[index]
        } else {
            units.push(Unit {
                engine,
                targets: Vec::new(),
                schemas: Vec::new(),
            });
            units.last_mut()?
        };
        unit.targets.push(target);
        if let Some(iter) = &mut catalogs {
            unit.schemas.push(iter.next()?);
        }
    }
    let mut findings = Vec::new();
    for Unit {
        engine,
        mut targets,
        schemas,
    } in units
    {
        // These targets consume a sampling slot but have no V2 reviewer.
        if crate::auth::engine_checks::without_reviewer().contains(&engine.as_str()) {
            continue;
        }
        let dialect = review_dialect(&engine, sql)?;
        let schemas = catalogs.as_ref().map(|_| schemas.as_slice());
        let mut absent = false;
        if sql.contains("CREATE TABLE ") {
            let eligible = creation_targets(sql, dialect, &targets, schemas?)?;
            absent = eligible.is_empty();
            if !absent {
                targets = eligible;
            }
        }
        let results = super::findings::evaluate(sql, spec, sha, targets, policy, &engine, schemas)?;
        if !absent {
            findings.extend(results);
        }
    }
    // The outer query already yields specs in plan order. Reconcile lines
    // across engine groups before POST assigns issue comment timestamps.
    order_findings(&mut findings);
    Some(findings)
}

fn order_findings(findings: &mut [serde_json::Value]) {
    // Keep the first-target order when both anchor and priority tie.
    findings.sort_by_key(|item| {
        let line = item["statementAnchor"]["startPosition"]["line"]
            .as_u64()
            .unwrap_or_default();
        let priority = match item["reviewMetadata"]["priority"].as_str() {
            Some("P0") => 0,
            Some("P1") => 1,
            Some("P2") => 2,
            _ => 3,
        };
        (line, priority)
    });
}

// The PostgreSQL scan stops at a missing explicit namespace. An existing
// relation or event trigger needs a fuller simulation, so defer that sheet.
fn creation_targets(
    sql: &str,
    engine: &str,
    targets: &[String],
    schemas: &[String],
) -> Option<Vec<String>> {
    use serde_json::Value;
    if targets.len() != schemas.len()
        || targets
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len()
            != targets.len()
    {
        return None;
    }
    let sql = if engine == "POSTGRES" {
        crate::auth::postgres_types::before_comment_reset(sql).unwrap_or(sql)
    } else {
        sql
    };
    let names = if engine == "POSTGRES"
        && let Some(name) = crate::auth::postgres_types::preview_table(sql)
    {
        std::collections::HashSet::from([name])
    } else {
        let created = super::rules::creations(sql, engine)?;
        // PostgreSQL named primary keys also create relations in the table's
        // namespace. Check for collisions on every synchronized target.
        created
            .iter()
            .flat_map(|(name, table)| {
                std::iter::once(name.trim_start_matches("public."))
                    .chain(table.named_keys.iter().copied())
            })
            .collect::<std::collections::HashSet<_>>()
    };
    let mut eligible = Vec::new();
    for (target, raw) in targets.iter().zip(schemas) {
        let db: Value = serde_json::from_str(raw).ok()?;
        let db = db.as_object()?;
        if db.contains_key("eventTriggers") || db.contains_key("event_triggers") {
            return None;
        }
        let mut found = engine == "MYSQL";
        if let Some(namespaces) = db.get("schemas") {
            for schema in namespaces.as_array()? {
                let schema = schema.as_object()?;
                if engine == "POSTGRES" && schema.get("name")?.as_str()? != "public" {
                    continue;
                }
                found = true;
                if schema
                    .keys()
                    .any(|k| !matches!(k.as_str(), "name" | "owner" | "comment" | "tables"))
                {
                    return None;
                }
                if let Some(existing) = schema.get("tables") {
                    for object in existing.as_array()? {
                        if names.contains(object.get("name")?.as_str()?) {
                            return None;
                        }
                        if engine == "POSTGRES"
                            && let Some(indexes) = object.get("indexes")
                        {
                            for index in indexes.as_array()? {
                                if names.contains(index.get("name")?.as_str()?) {
                                    return None;
                                }
                            }
                        }
                    }
                }
            }
        }
        if found {
            eligible.push(target.clone());
        }
    }
    Some(eligible)
}

#[cfg(test)]
mod tests {
    #[test]
    fn compound_write_filters_require_every_term_and_target() {
        let db = r#"{"schemas":[{"name":"public","tables":[{"name":"items","columns":[{"name":"id","type":"integer"},{"name":"label","type":"text"}]}]}]}"#;
        let check = |filter: &str, second: &str| {
            super::known_writes(
                &format!("DELETE FROM public.items WHERE {filter};"),
                &["POSTGRES".into(), "POSTGRES".into()],
                &[db.into(), second.into()],
            )
        };
        let valid = "id BETWEEN -2 AND 7 AND label = 'x AND y''s OR z' OR id NOT IN (1, 3)";
        assert!(check(valid, db));
        assert!(!check(valid, &db.replace("text", "integer")));
        for bad in [
            "id IN (1, NULL)",
            "id < 4 OR missing IS NULL",
            "id BETWEEN 1 AND 3 AND",
            "id > 5 OR 1 = 1",
            "label IN (1, 2)",
            "id >= 7; DELETE FROM public.items",
            "id = 1 AND label = 2",
            "id = 1 OR id = f()",
        ] {
            assert!(!check(bad, db), "{bad}");
        }
        assert!(check(&["id >= 0"; 16].join(" AND "), db));
        assert!(!check(&["id >= 0"; 17].join(" AND "), db));
        assert!(!check(&format!("id IN ({})", ["1"; 33].join(", ")), db));
    }

    #[test]
    fn mysql_default_writes_require_compatible_innodb_targets() {
        let db = r#"{"schemas":[{"tables":[{"name":"items","engine":"InnoDB","columns":[{"name":"id","type":"int"},{"name":"label","type":"text"}]}]}]}"#;
        let stmt = "UPDATE items SET label='value' WHERE id <=> NULL;";
        let check = |sql: &str, second: &str| {
            super::known_writes(
                sql,
                &["MYSQL".into(), "MARIADB".into()],
                &[db.into(), second.into()],
            )
        };
        assert!(check(stmt, &db.replace("int", "int(11)")));
        assert!(!check(stmt, &db.replace("InnoDB", "MyISAM")));
        assert!(!check(stmt, &db.replace("text", "int")));
        assert!(!check("UPDATE items SET label=label || 'x';", db));
        assert!(!check("UPDATE public.items SET id=1;", db));
        assert!(!check("UPDATE items SET id=TRUE;", db));
        let multi = "UPDATE items SET label='x' WHERE id IN (1,2) AND id >= 0 AND label <=> NULL;";
        assert!(check(multi, db));
        assert!(!check(multi, &db.replace("int", "text")));
        assert!(!check(
            "DELETE FROM items WHERE id >= 1 AND id <= 3 OR label = 5;",
            db
        ));
    }

    #[test]
    fn typed_writes_check_all_relations_and_columns() {
        let db = r#"{"schemas":[{"name":"public","tables":[{"name":"items","columns":[{"name":"label","type":"text"}]},{"name":"flags","columns":[{"name":"enabled","type":"boolean"}]}]}]}"#;
        let sheet = "UPDATE public.items SET label='O''Brien' WHERE label IS NULL;\nDELETE FROM public.flags WHERE enabled = FALSE;";
        let valid = |sql: &str, catalog: &str| {
            super::known_writes(
                sql,
                &["POSTGRES".into(), "POSTGRES".into()],
                &[db.into(), catalog.into()],
            )
        };
        assert!(valid(sheet, db));
        assert!(!valid(sheet, &db.replace("boolean", "text")));
        assert!(!valid(sheet, &db.replace("flags", "items")));
        assert!(!valid(&sheet.replace("FALSE", "1"), db));
        assert!(!valid(
            sheet,
            &db.replace(r#""type":"text""#, r#""type":"text","generation":{}"#)
        ));
        assert!(!valid(
            "DELETE FROM public.items;",
            &db.replace("flags", "items")
        ));
        assert!(!valid("UPDATE public.items SET label=FALSE;", db));
        assert!(!valid("UPDATE public.flags SET enabled='TRUE';", db));
        assert!(valid(
            "UPDATE public.items SET label='a; WHERE b = NULL';",
            db
        ));
        assert!(!valid(&sheet.replace("label=", "enabled="), db));
        assert!(!valid(&sheet.replace("O''Brien", "broken'"), db));
    }

    #[test]
    fn conflict_updates_require_a_matching_primary_key_on_all_targets() {
        let db = r#"{"schemas":[{"name":"public","tables":[{"name":"items","columns":[{"name":"id","type":"integer"},{"name":"amount","type":"bigint"}],"indexes":[{"primary":true,"unique":true,"expressions":["id"]}]}]}]}"#;
        let sql = "INSERT INTO public.items (id, amount) VALUES (1, 7) ON CONFLICT (id) DO UPDATE SET amount=excluded.amount;";
        let check = |s: &str, other: &str| {
            super::known_writes(
                s,
                &["POSTGRES".into(), "POSTGRES".into()],
                &[db.into(), other.into()],
            )
        };
        let batch = "INSERT INTO public.items (id, amount) VALUES (1, 7),(2, -9);";
        assert!(check(batch, db));
        assert!(check(&format!("{batch}\n{sql}"), db));
        assert!(!check(batch, &db.replace("bigint", "text")));
        assert!(!check(&batch.replace("-9", "FALSE"), db));
        assert!(check(sql, db));
        assert!(!check(sql, &db.replace("bigint", "text")));
        assert!(!check(sql, &db.replace("true", "false")));
        assert!(!check(sql, &db.replace("[\"id\"]", "[\"amount\"]")));
        for bad in ["excluded.id", "other.amount", "excluded.amount WHERE id=1"] {
            assert!(!check(&sql.replace("excluded.amount", bad), db));
        }
    }

    #[test]
    fn innodb_insert_reviews_validate_all_targets_and_conflict_keys() {
        let db = r#"{"schemas":[{"tables":[{"name":"items","engine":"InnoDB","columns":[{"name":"id","type":"int(11)"},{"name":"amount","type":"bigint"}],"indexes":[{"primary":true,"unique":true,"expressions":["id"]}]}]}]}"#;
        let check = |stmt: &str, other: &str| {
            super::known_writes(
                stmt,
                &["MYSQL".into(), "MARIADB".into()],
                &[db.into(), other.into()],
            )
        };
        let plain = "INSERT INTO items (amount, id) VALUES (1, 7),(-9, 2);";
        let upsert = plain.replace(';', " ON DUPLICATE KEY UPDATE amount=VALUES(amount);");
        assert!(check(plain, db));
        assert!(check(&format!("{plain}\n{upsert}"), db));
        assert!(!check(plain, &db.replace("bigint", "text")));
        assert!(!check(&plain.replace("-9", "DEFAULT"), db));
        assert!(!check(&upsert, &db.replace("[\"id\"]", "[\"amount\"]")));
        assert!(!check(&upsert.replace("VALUES(amount)", "VALUES(id)"), db));
        assert!(!check(&upsert, &db.replace("InnoDB", "MyISAM")));
    }

    #[test]
    fn full_policy_writes_resolve_on_every_target() {
        let db = r#"{"schemas":[{"name":"public","tables":[{"name":"items","columns":[{"name":"id","type":"integer"}]}]}]}"#;
        let sql = "UPDATE public.items SET id=1 WHERE id = NULL;";
        let check = |stmt: &str, raw: &str| {
            super::known_writes(
                stmt,
                &["POSTGRES".into(), "POSTGRES".into()],
                &[db.into(), raw.into()],
            )
        };
        assert!(check("UPDATE public.items SET id=id + 2;", db));
        assert!(check("UPDATE public.items SET id=id / 2;", db));
        assert!(!check("UPDATE public.items SET id=id / 0;", db));
        assert!(!check("UPDATE public.items SET id=id - -1;", db));
        assert!(!check("UPDATE public.items SET id=other + 2;", db));
        assert!(!check("UPDATE public.items SET id=id || 'x';", db));
        assert!(check(sql, db));
        assert!(!check(sql, &db.replace("integer", "text")));
        assert!(!check(sql, &db.replace("items", "other")));
        assert!(!check(sql, "{}"));
        assert!(!check("DELETE FROM public.items WHERE missing = 1;", db));
        assert!(!check(
            "UPDATE public.items SET id=1;\nDROP TABLE public.items;",
            db
        ));
    }

    #[test]
    fn full_policy_needs_a_known_empty_schema_and_complete_preview() {
        let ddl = "CREATE TABLE \"public\".\"entries\" (\n    \"id\" integer NOT NULL\n)";
        let empty = r#"{"schemas":[{"name":"public"}]}"#;
        let check = |sql: &str, engine: &str, raw: &str| {
            super::fresh_preview(sql, &[engine.into()], &[raw.into()])
        };
        assert!(check(ddl, "POSTGRES", empty));
        assert!(!check(ddl, "MYSQL", empty));
        assert!(!check(
            ddl,
            "POSTGRES",
            r#"{"schemas":[{"name":"public","tables":[{}]}]}"#
        ));
        assert!(!check(
            ddl,
            "POSTGRES",
            r#"{"schemas":[{"name":"public"}],"eventTriggers":[]}"#
        ));
        assert!(!check(
            &format!("{ddl}; DELETE FROM public.t;"),
            "POSTGRES",
            empty
        ));
    }

    #[test]
    fn shared_targets_do_not_assume_schema_order() {
        assert!(super::independent(
            "DELETE FROM public.items;\nUPDATE public.items SET x=1;"
        ));
        assert!(!super::independent(
            "DELETE FROM public.items;\nALTER TABLE public.items DROP COLUMN x;"
        ));
        assert!(!super::independent(
            "CREATE TABLE public.items (id integer);"
        ));
    }

    #[test]
    fn order_across_engines_preserves_ties_and_puts_missing_priority_last() {
        let finding = |line: usize, priority: &str, id: usize| {
            serde_json::json!({
                "statementAnchor":{"startPosition":{"line":line}},
                "reviewMetadata":{"priority":priority},"id":id,
            })
        };
        let mut rows = [
            finding(3, "P0", 0),
            finding(2, "P1", 1),
            finding(2, "", 2),
            finding(2, "P0", 3),
            finding(2, "P1", 4),
            finding(2, "P2", 5),
        ];
        super::order_findings(&mut rows);
        assert_eq!(
            rows.map(|item| item["id"].as_u64().unwrap()),
            [3, 1, 4, 5, 2, 0]
        );
    }

    #[test]
    fn mixed_engine_reviews_are_atomic_and_keep_engine_identity() {
        let review = |engines: &[&str], schemas| {
            super::evaluate_units(
                "DELETE FROM accounts;",
                "spec",
                "hash",
                "[1,6]",
                vec!["a".into(), "b".into(), "c".into()],
                engines.iter().map(|e| e.to_string()).collect(),
                schemas,
            )
        };
        assert_eq!(
            review(&["BIGQUERY", "MYSQL", "TRINO"], None).unwrap().len(),
            1
        );
        assert!(
            review(&["DYNAMODB", "TRINO", "REDSHIFT"], None)
                .unwrap()
                .is_empty()
        );
        let ordered = ["MYSQL", "MARIADB", "MYSQL"];
        let findings = review(&ordered, None).unwrap();
        assert_eq!(findings.len(), 2);
        assert_ne!(findings[0], findings[1]);
        assert!(review(&ordered, Some(vec!["{}".into()])).is_none());
        assert!(review(&ordered[..2], None).is_none());
        assert!(review(&["MYSQL", "MARIADB", "POSTGRES"], None).is_none());
    }

    #[test]
    fn maria_review_does_not_claim_dialect_specific_batches() {
        assert_eq!(
            super::review_dialect("MARIADB", "DELETE FROM accounts;"),
            Some("MYSQL")
        );
        for sql in [
            "ANALYZE DELETE FROM accounts;",
            "DROP SEQUENCE seq;",
            "UPDATE t SET v=1;\nALTER TABLE t DROP PERIOD FOR valid_time;",
            "ALTER TABLE t DROP SYSTEM VERSIONING;",
            "ALTER TABLE t DROP CHECK ck;",
        ] {
            assert_eq!(super::review_dialect("MARIADB", sql), None);
        }
    }
    use super::creation_targets;

    #[test]
    fn named_key_must_be_free_on_every_target_even_when_dropped() {
        let sql = "CREATE TABLE public.events (id UUID CONSTRAINT event_key PRIMARY KEY);\nALTER TABLE public.events DROP CONSTRAINT event_key RESTRICT;";
        let targets = vec!["left".into(), "right".into()];
        let empty = r#"{"schemas":[{"name":"public"}]}"#.to_owned();
        let conflict = r#"{"schemas":[{"name":"public","tables":[{"name":"other","indexes":[{"name":"event_key"}]}]}]}"#.to_owned();
        assert_eq!(
            creation_targets(sql, "POSTGRES", &targets, &[empty.clone(), empty.clone()]),
            Some(targets.clone())
        );
        assert!(creation_targets(sql, "POSTGRES", &targets, &[empty, conflict]).is_none());
    }
}
