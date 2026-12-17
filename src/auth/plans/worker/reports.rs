//! Resolve checks whose outcome is known before parsing or opening a driver.
use super::{RequestDb, Review, resource_ids};
use crate::auth::engine_checks;
use serde_json::{Value, json};
use std::collections::HashMap;

const ADVISE: &str = "PLAN_CHECK_TYPE_STATEMENT_ADVISE";
const REPORT: &str = "PLAN_CHECK_TYPE_STATEMENT_SUMMARY_REPORT";
const MAX_SHEET_BYTES: i32 = 2 * 1024 * 1024;

// Load target metadata together. Preserve request order when projecting
// the results and distinguish missing databases from invalid instance scope.
const LOOKUP: &str =
    "SELECT i.resource_id,i.project,i.deleted,i.metadata->>'engine',r.db_name,d.project,
 ds.instance IS NOT NULL,COALESCE(i.metadata->'dataSources',i.metadata->'data_sources','[]'::jsonb)::text,
 COALESCE(p.setting->>'postgresDatabaseTenantMode',p.setting->>'postgres_database_tenant_mode','false')='false'
 FROM unnest($2::text[],$3::text[]) AS r(instance,db_name)
 JOIN instance i ON i.resource_id=r.instance AND i.workspace=$1
 LEFT JOIN db d ON d.instance=i.resource_id AND d.name=r.db_name AND NOT d.deleted
 LEFT JOIN project p ON p.resource_id=d.project AND p.workspace=i.workspace
 LEFT JOIN db_schema ds ON ds.instance=d.instance AND ds.db_name=d.name";

const RULES: &str = "SELECT EXISTS (
    SELECT 1 FROM jsonb_array_elements_text(pol.payload->'rules') rule WHERE rule IN ('SYNTAX','1'))
    FROM policy pol WHERE pol.workspace=$1 AND pol.type='REVIEW_RULE' AND pol.enforce
    AND ((pol.resource_type='PROJECT' AND pol.resource='projects/'||$2)
    OR (pol.resource_type='WORKSPACE' AND pol.resource='workspaces/'||$1))
    ORDER BY pol.resource_type LIMIT 1";

pub(super) fn parts(target: &str) -> Option<(Option<&str>, &str, &str)> {
    if let Ok([i, d]) = resource_ids(target, ["instances", "databases"]) {
        return Some((None, i, d));
    }
    let [p, i, d] = resource_ids(target, ["projects", "instances", "databases"]).ok()?;
    Some((Some(p), i, d))
}

fn resolve<'a>(
    owner: Option<&str>,
    instance: &str,
    database: &str,
    rows: &'a HashMap<(&str, &str), &tokio_postgres::Row>,
) -> Result<&'a str, String> {
    let Some(row) = rows.get(&(instance, database)) else {
        return Err(format!("instance {instance} not found"));
    };
    if row.get::<_, bool>(2) {
        return Err(format!("instance {instance} has been deleted"));
    }
    if owner != row.get::<_, Option<&str>>(1) {
        return Err(match owner {
            None => format!("project instance {instance:?} must be addressed through its project"),
            Some(p) => format!("instance {instance:?} does not belong to project {p:?}"),
        });
    }
    let project = row
        .get::<_, Option<&str>>(5)
        .ok_or_else(|| format!("database not found {database:?}"))?;
    if let Some(p) = owner
        && p != project
    {
        let target = format!("projects/{p}/instances/{instance}/databases/{database}");
        return Err(format!(
            "database {target:?} does not belong to project {p:?}"
        ));
    }
    Ok(row.get::<_, Option<&str>>(3).unwrap_or_default())
}

fn advice(
    engine: &Result<&str, String>,
    kind: &str,
    size: Option<i32>,
    sha: &str,
) -> Option<Value> {
    let error = |msg: &str| json!({"status":"ERROR","title":"Check failed","content":msg,"code":1});
    let Some(bytes) = size else {
        return Some(error(&format!("sheet full {sha} not found")));
    };
    if kind == REPORT && bytes > MAX_SHEET_BYTES {
        return Some(
            json!({"status":"WARNING","code":7,"title":"Report for large SQL is not supported"}),
        );
    }
    let engine = match engine {
        Ok(e) => *e,
        Err(e) => return Some(error(e)),
    };
    // Defer whenever an engine needs a parser or a live database driver.
    // Unknown engines must never acquire a successful check by default.
    if kind == "PLAN_CHECK_TYPE_GHOST_SYNC" {
        if matches!(engine, "MYSQL" | "MARIADB") {
            return None;
        }
        return Some(json!({"status":"ERROR","code":1,
            "title":"gh-ost is not supported for this engine",
            "content":format!("gh-ost requires MySQL or MariaDB, not {engine}.")}));
    }
    let feature = if kind == REPORT { "report" } else { "advise" };
    match engine {
        "BIGQUERY" | "DYNAMODB" | "SNOWFLAKE" if kind == REPORT => {}
        name if engine_checks::NO_STATEMENT_CHECKS.contains(&name) => {}
        _ => return None,
    }
    Some(
        json!({"status":"SUCCESS","title":format!("Statement {feature} is not supported for {engine}")}),
    )
}

pub(in crate::auth) use crate::auth::projections::constant_projections;

use crate::auth::projections::reports::Batch;

// Fetch only the matching statistics. Large synchronized schemas stay in
// the metadata database, including when a plan spans multiple targets.
async fn changed_tables(
    db: &RequestDb,
    instance: &str,
    database: &str,
    schema: &str,
    tables: &[String],
) -> Option<Value> {
    let metadata = db
        .query_static(
            "SELECT t->>'name',COALESCE(t->>'rowCount',t->>'row_count','0')
         FROM db_schema ds, json_array_elements(ds.metadata->'schemas') s,
              json_array_elements(s->'tables') t
         WHERE ds.instance=$1 AND ds.db_name=$2
           AND COALESCE(NULLIF(ds.metadata->>'name',''),$2)=$2
           AND COALESCE(s->>'name','')=$3 AND t->>'name'=ANY($4::text[])",
            vec![
                Box::new(instance.to_owned()),
                Box::new(database.to_owned()),
                Box::new(schema.to_owned()),
                Box::new(tables.to_vec()),
            ],
        )
        .await
        .ok()?;
    let mut stats = HashMap::new();
    for row in &metadata {
        let count = row.get::<_, &str>(1).parse::<i64>().ok()?;
        stats.insert(row.get::<_, &str>(0), count);
    }
    let changed: Vec<_> = tables
        .iter()
        .map(|table| {
            let mut item = json!({"name":table});
            if let Some(count) = stats.get(table.as_str()).filter(|&&n| n != 0) {
                item["tableRows"] = json!(count.to_string());
            }
            item
        })
        .collect();
    let mut group = json!({"tables":changed});
    if !schema.is_empty() {
        group["name"] = json!(schema);
    }
    Some(json!({"databases":[{"name":database,"schemas":[group]}]}))
}

async fn projection_report(
    db: &RequestDb,
    batch: &Batch,
    row: &tokio_postgres::Row,
    secret: &str,
    project: &str,
) -> Option<Value> {
    let instance: &str = row.get(0);
    let database: &str = row.get(4);
    let engine = row.get::<_, Option<&str>>(3)?;
    let rows = batch.affected_rows(engine)?;
    let error =
        |msg: String| json!({"status":"ERROR","title":"Check failed","content":msg,"code":1});
    if !row.get::<_, bool>(6) {
        return Some(error(format!(
            "database schema instances/{instance}/databases/{database} not found"
        )));
    }
    let sources: Vec<Value> = serde_json::from_str(row.get(7)).ok()?;
    if sources.is_empty() {
        return Some(error(format!(
            "admin data source not found for instance {instance:?}"
        )));
    }
    let [source] = sources.as_slice() else {
        return None;
    };
    if row.get::<_, Option<&str>>(5) != Some(project) {
        return None;
    }
    if let Err(message) =
        crate::auth::instances::preview::report_driver(engine, source, secret, database, row.get(8))
            .await?
    {
        return Some(error(message));
    }
    let mut summary = json!({"changedResources":{}});
    if let Batch::Values {
        postgres, tables, ..
    } = batch
    {
        let schema = if *postgres { "public" } else { "" };
        summary["changedResources"] =
            changed_tables(db, instance, database, schema, tables).await?;
        summary["affectedRows"] = json!(rows.to_string());
        summary["statementTypes"] = json!(["INSERT"]);
    } else if matches!(engine, "MYSQL" | "MARIADB") {
        // InnoDB classifiers include one distinct unspecified type for SELECT.
        summary["statementTypes"] = json!(["STATEMENT_TYPE_UNSPECIFIED"]);
    }
    Some(json!({"status":"SUCCESS","title":"OK","sqlSummaryReport":summary}))
}

pub(super) async fn evaluate(
    review: Review,
    db: &RequestDb,
    (ws, project, secret): (&str, &str, &str),
    sha: &str,
    sheet: Option<super::super::directive::Sheet>,
    targets: &[String],
) -> Option<Vec<Value>> {
    let size = sheet.as_ref().map(|s| s.size);
    let ghost = sheet.is_some_and(|s| s.ghost);
    let v2 = match review {
        Review::Legacy => false,
        Review::Cloud => true,
        Review::Development => {
            let policy = db
                .query(
                    RULES.into(),
                    vec![Box::new(ws.to_owned()), Box::new(project.to_owned())],
                )
                .await
                .ok()?;
            policy.first().is_none_or(|row| row.get(0))
        }
    };
    let mut instances = Vec::new();
    let mut names = Vec::new();
    for target in targets {
        let (owner, instance, name) = parts(target)?;
        if owner.is_some_and(|p| p != project) {
            return None;
        }
        instances.push(instance.to_owned());
        names.push(name.to_owned());
    }
    let rows = db
        .query(
            LOOKUP.into(),
            vec![
                Box::new(ws.to_owned()),
                Box::new(instances),
                Box::new(names),
            ],
        )
        .await
        .ok()?;
    let index = rows
        .iter()
        .map(|r| ((r.get::<_, &str>(0), r.get::<_, &str>(4)), r))
        .collect();
    let mut batch = None;
    let mut results = Vec::new();
    for target in targets {
        let (owner, instance, name) = parts(target)?;
        let engine = resolve(owner, instance, name, &index);
        let dialect = engine.as_ref().copied().unwrap_or_default();
        let standard = engine_checks::STANDARD_REVIEWERS.contains(&dialect);
        let legacy = engine_checks::LEGACY_REVIEWERS.contains(&dialect);
        let covered = v2 && standard;
        for kind in [ADVISE, REPORT, "PLAN_CHECK_TYPE_GHOST_SYNC"] {
            if kind == "PLAN_CHECK_TYPE_GHOST_SYNC" && !ghost {
                continue;
            }
            if kind == ADVISE && covered {
                continue;
            }
            let mut result = if let Some(result) = advice(&engine, kind, size, sha) {
                result
            } else if kind == ADVISE && (standard || legacy) {
                // StatementAdviseExecutor loads the schema before applying
                // V1 rules. A synchronized target still needs the advisor.
                let row = index.get(&(instance, name))?;
                if row.get::<_, Option<&str>>(5) != Some(project) || row.get::<_, bool>(6) {
                    return None;
                }
                json!({"status":"ERROR","title":"Check failed","code":1,
                    "content":format!("database schema instances/{instance}/databases/{name} not found")})
            } else if kind == REPORT && (standard || legacy) {
                let row = index.get(&(instance, name))?;

                if batch.is_none() {
                    let sheets=db.query_static("SELECT content FROM sheet_blob WHERE sha256=decode($1,'hex') AND octet_length(content)<=$2",
                        vec![Box::new(sha.to_owned()),Box::new(MAX_SHEET_BYTES)]).await.ok()?;
                    batch = Some(Batch::parse(sheets.first()?.get(0))?);
                }
                projection_report(db, batch.as_ref()?, row, secret, project).await?
            } else {
                return None;
            };
            result["type"] = json!(kind);
            result["target"] = json!(target);
            if !sha.is_empty() {
                result["sheetSha256"] = json!(sha)
            }
            results.push(result);
        }
    }
    Some(results)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_explicit_engine_capabilities_can_skip_checks() {
        for kind in [ADVISE, REPORT] {
            for engine in ["", "FUTURE_ENGINE", "POSTGRES", "MYSQL", "REDSHIFT"] {
                assert!(advice(&Ok(engine), kind, Some(1), "").is_none());
            }
            for engine in ["TRINO", "SPANNER", "CLICKHOUSE"] {
                assert_eq!(
                    advice(&Ok(engine), kind, Some(1), "").unwrap()["status"],
                    "SUCCESS"
                );
                assert_eq!(
                    advice(&Ok(engine), kind, None, "bad").unwrap()["status"],
                    "ERROR"
                );
            }
        }
        for engine in ["BIGQUERY", "DYNAMODB", "SNOWFLAKE"] {
            assert!(advice(&Ok(engine), ADVISE, Some(1), "").is_none());
            assert!(advice(&Ok(engine), REPORT, Some(1), "").is_some());
        }
    }
    #[test]
    fn constant_reports_require_complete_statements() {
        for sql in [
            "SELECT 1",
            "select null, false, -12.50; SELECT 2;",
            "SELECT 'Đà Nẵng, x;y', 'it''s', ''; SELECT 42;",
        ] {
            assert!(constant_projections(sql));
        }
        for sql in [
            "",
            "SELECT (",
            "SELECT 1; SELECT (",
            "SELECT 1;;",
            "SELECT NULL FROM x",
            "SELECT 3,",
            "SELECT 'open;",
            "SELECT 'a' 'b'",
            "SELECT 'x'; DELETE FROM t; SELECT 'y'",
            "SELECT 'a\\b'",
            "SELECT 'a'; -- comment",
            "SELECT 'a' /* hidden */",
            "SELECT 'x' FROM t",
            "SELECT 1;UPDATE t SET x=2",
        ] {
            assert!(!constant_projections(sql));
        }
    }
    #[test]
    fn report_size_precedes_resolution_but_never_skips_advice() {
        assert!(advice(&Ok("POSTGRES"), REPORT, Some(MAX_SHEET_BYTES), "").is_none());
        let missing = Err("gone".to_owned());
        assert_eq!(
            advice(&missing, REPORT, Some(MAX_SHEET_BYTES + 1), "").unwrap()["code"],
            7
        );
        assert_eq!(
            advice(&missing, ADVISE, Some(MAX_SHEET_BYTES + 1), "").unwrap()["code"],
            1
        );
        assert!(advice(&Ok("OTHER"), REPORT, Some(1), "").is_none());
    }
}
