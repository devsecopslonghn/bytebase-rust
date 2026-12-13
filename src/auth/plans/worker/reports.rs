//! Resolve checks whose outcome is known before parsing or opening a driver.
use super::{RequestDb, Review, resource_ids};
use serde_json::{Value, json};
use std::collections::HashMap;

const ADVISE: &str = "PLAN_CHECK_TYPE_STATEMENT_ADVISE";
const REPORT: &str = "PLAN_CHECK_TYPE_STATEMENT_SUMMARY_REPORT";
const MAX_SHEET_BYTES: i32 = 2 * 1024 * 1024;

// Load target metadata together. Preserve request order when projecting
// the results and distinguish missing databases from invalid instance scope.
const LOOKUP: &str =
    "SELECT i.resource_id,i.project,i.deleted,i.metadata->>'engine',r.db_name,d.project
 FROM unnest($2::text[],$3::text[]) AS r(instance,db_name)
 JOIN instance i ON i.resource_id=r.instance AND i.workspace=$1
 LEFT JOIN db d ON d.instance=i.resource_id AND d.name=r.db_name AND NOT d.deleted";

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
        "CLICKHOUSE" | "REDIS" => {}
        _ => return None,
    }
    Some(
        json!({"status":"SUCCESS","title":format!("Statement {feature} is not supported for {engine}")}),
    )
}

pub(super) async fn evaluate(
    review: Review,
    db: &RequestDb,
    ws: &str,
    project: &str,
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
    let mut results = Vec::new();
    for target in targets {
        let (owner, instance, name) = parts(target)?;
        let engine = resolve(owner, instance, name, &index);
        let covered = v2
            && matches!(
                engine,
                Ok("POSTGRES"
                    | "MYSQL"
                    | "MARIADB"
                    | "MSSQL"
                    | "TIDB"
                    | "OCEANBASE"
                    | "ORACLE"
                    | "SNOWFLAKE")
            );
        for kind in [ADVISE, REPORT, "PLAN_CHECK_TYPE_GHOST_SYNC"] {
            if kind == "PLAN_CHECK_TYPE_GHOST_SYNC" && !ghost {
                continue;
            }
            if kind == ADVISE && covered {
                continue;
            }
            let mut result = advice(&engine, kind, size, sha)?;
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
