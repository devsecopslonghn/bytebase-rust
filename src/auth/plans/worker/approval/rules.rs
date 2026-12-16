//! Evaluate workspace approval rules in source order, then project fallback.
use crate::auth::projections::reports::Batch;
use crate::auth::{projects::resource_ids, settings::update::approval_environment};
use crate::store::request::Error;
use bytebase_cel::{MapActivation, Value as Cel};
use serde_json::Value;
use tokio_postgres::Transaction;

const CHANGE: &str = "CHANGE_DATABASE";
const CREATE: &str = "CREATE_DATABASE";
const FALLBACK: &str = "SOURCE_UNSPECIFIED";

fn incomplete() -> Error {
    Error::Other("approval inputs unavailable".into())
}

fn select(rules: &[Value], source: &str, targets: &[MapActivation]) -> Result<Value, Error> {
    if targets.is_empty() {
        return Ok(Value::Null);
    }
    let env = approval_environment(source == FALLBACK);
    for rule in rules {
        if rule["source"].as_str().unwrap_or(FALLBACK) != source {
            continue;
        }
        let expression = rule["condition"]["expression"].as_str().unwrap_or_default();
        if expression.is_empty() {
            continue;
        }
        let matched = if expression == "true" {
            true
        } else {
            let ast = env.compile(expression).map_err(|_| incomplete())?;
            let program = env.program(&ast).map_err(|_| incomplete())?;
            targets
                .iter()
                .any(|vars| matches!(program.eval(vars), Cel::Bool(true)))
        };
        if matched {
            if !rule["template"]["flow"].is_object() {
                return Err(incomplete());
            }
            return Ok(rule["template"].clone());
        }
    }
    Ok(Value::Null)
}

fn base(
    project: &str,
    instance: &str,
    database: &str,
    environment: &str,
    engine: &str,
    statement: Cel,
) -> MapActivation {
    let mut vars = MapActivation::new();
    vars.insert("resource.project_id", project);
    vars.insert("resource.instance_id", instance);
    vars.insert("resource.database_name", database);
    vars.insert("resource.environment_id", environment);
    vars.insert("resource.db_engine", engine);
    vars.insert("statement.text", statement);
    vars
}

async fn create(
    tx: &Transaction<'_>,
    workspace: &str,
    project: &str,
    cfg: &Value,
) -> Result<MapActivation, Error> {
    let target = cfg["target"].as_str().ok_or_else(incomplete)?;
    let (owner, id) = if let Ok([id]) = resource_ids(target, ["instances"]) {
        (None, id)
    } else {
        let [owner, id] =
            resource_ids(target, ["projects", "instances"]).map_err(|_| incomplete())?;
        if owner != project {
            return Err(incomplete());
        }
        (Some(owner), id)
    };
    let sql = "SELECT 1 FROM instance WHERE workspace=$1 AND resource_id=$2
        AND project IS NOT DISTINCT FROM $3 AND NOT deleted";
    if tx
        .query_opt(sql, &[&workspace, &id, &owner])
        .await?
        .is_none()
    {
        return Err(incomplete());
    }
    Ok(base(
        project,
        id,
        cfg["database"].as_str().unwrap_or_default(),
        cfg["environment"].as_str().unwrap_or_default(),
        "ENGINE_UNSPECIFIED",
        Cel::from(""),
    ))
}

// Approval must consume the statistics from the completed generation,
// even when a later sync has already changed the metadata.
fn report_for<'a>(
    reports: &'a [Value],
    instance: &str,
    database: &str,
    sha: &str,
) -> Result<&'a Value, Error> {
    let entry = reports
        .iter()
        .rev()
        .find(|item| {
            item["type"] == "PLAN_CHECK_TYPE_STATEMENT_SUMMARY_REPORT"
                && item["sheetSha256"] == sha
                && item["target"]
                    .as_str()
                    .and_then(super::super::reports::parts)
                    .is_some_and(|(_, i, d)| i == instance && d == database)
        })
        .ok_or_else(incomplete)?;
    if entry["status"] != "SUCCESS" {
        return Err(incomplete());
    }
    entry.get("sqlSummaryReport").ok_or_else(incomplete)
}

fn expand(
    mut vars: MapActivation,
    batch: &Batch,
    engine: &str,
    report: &Value,
    targets: &mut Vec<MapActivation>,
) -> Result<(), Error> {
    let rows = batch.affected_rows(engine).ok_or_else(incomplete)? as i64;
    let count = |value: &Value| match value {
        Value::Null => Ok(0i64),
        Value::String(text) => text.parse::<i64>().map_err(|_| incomplete()),
        _ => value.as_i64().ok_or_else(incomplete),
    };
    if count(&report["affectedRows"])? != rows {
        return Err(incomplete());
    }
    vars.insert("statement.affected_rows", rows);
    let types = &report["statementTypes"];
    match batch {
        Batch::Constants => {
            if matches!(engine, "MYSQL" | "MARIADB")
                && *types == serde_json::json!(["STATEMENT_TYPE_UNSPECIFIED"])
            {
                vars.insert("statement.sql_type", "STATEMENT_TYPE_UNSPECIFIED");
            } else if engine != "POSTGRES" || !types.is_null() {
                return Err(incomplete());
            }
            vars.insert("statement.table_rows", 0i64);
            targets.push(vars);
        }
        Batch::Values { tables, .. } => {
            if *types != serde_json::json!(["INSERT"]) {
                return Err(incomplete());
            }
            let [database] = report["changedResources"]["databases"]
                .as_array()
                .ok_or_else(incomplete)?
                .as_slice()
            else {
                return Err(incomplete());
            };
            let [schema] = database["schemas"]
                .as_array()
                .ok_or_else(incomplete)?
                .as_slice()
            else {
                return Err(incomplete());
            };
            let entries = schema["tables"].as_array().ok_or_else(incomplete)?;
            if entries.len() != tables.len() {
                return Err(incomplete());
            }
            let mut total = 0i64;
            for (item, name) in entries.iter().zip(tables) {
                if item["name"].as_str() != Some(name.as_str()) {
                    return Err(incomplete());
                }
                total = total
                    .checked_add(count(&item["tableRows"])?)
                    .ok_or_else(incomplete)?;
            }
            vars.insert("statement.sql_type", "INSERT");
            vars.insert("statement.table_rows", total);
            for name in tables {
                let mut table_vars = vars.clone();
                table_vars.insert("resource.table_name", name.as_str());
                targets.push(table_vars);
            }
        }
    }
    Ok(())
}

async fn changes(
    tx: &Transaction<'_>,
    workspace: &str,
    project: &str,
    cfg: &Value,
    targets: &mut Vec<MapActivation>,
    reports: &[Value],
) -> Result<(), Error> {
    let sha = cfg["sheetSha256"].as_str().unwrap_or_default();
    let mut statement = String::new();
    if !sha.is_empty() {
        statement = tx
            .query_opt(
                "SELECT content FROM sheet_blob WHERE sha256=decode($1,'hex')",
                &[&sha],
            )
            .await?
            .ok_or_else(incomplete)?
            .get(0);
    }
    let batch = if !statement.is_empty() && statement.len() <= 2 * 1024 * 1024 {
        Some(Batch::parse(&statement).ok_or_else(incomplete)?)
    } else {
        None
    };
    let statement = Cel::from(statement);
    for target in cfg["targets"].as_array().into_iter().flatten() {
        let (owner, instance, db) =
            super::super::reports::parts(target.as_str().ok_or_else(incomplete)?)
                .ok_or_else(incomplete)?;
        if owner.is_some_and(|p| p != project) {
            return Err(incomplete());
        }
        let sql = "SELECT COALESCE(d.environment,i.environment,''),i.metadata->>'engine'
            FROM instance i JOIN db d ON i.resource_id=d.instance WHERE i.workspace=$1
            AND i.project IS NOT DISTINCT FROM $2 AND i.resource_id=$3 AND d.name=$4
            AND d.project=$5 AND NOT d.deleted AND NOT i.deleted";
        let row = tx
            .query_opt(sql, &[&workspace, &owner, &instance, &db, &project])
            .await?
            .ok_or_else(incomplete)?;
        let engine = row.get::<_, Option<&str>>(1).ok_or_else(incomplete)?;
        let vars = base(project, instance, db, row.get(0), engine, statement.clone());
        if let Some(batch) = &batch {
            let report = report_for(reports, instance, db, sha)?;
            expand(vars, batch, engine, report, targets)?;
        } else {
            targets.push(vars);
        }
    }
    Ok(())
}

pub(super) async fn find(
    tx: &Transaction<'_>,
    workspace: &str,
    project: &str,
    config: &Value,
    labels: &[String],
    workflow: &Value,
    reports: &[Value],
) -> Result<Value, Error> {
    let mut targets = vec![];
    let mut source = None;
    for spec in config["specs"].as_array().into_iter().flatten() {
        if let Some(cfg) = spec.get("createDatabaseConfig") {
            source.get_or_insert(CREATE);
            targets.push(create(tx, workspace, project, cfg).await?);
        } else if let Some(cfg) = spec.get("changeDatabaseConfig") {
            source.get_or_insert(CHANGE);
            changes(tx, workspace, project, cfg, &mut targets, reports).await?;
        } else {
            return Err(incomplete());
        }
    }
    let Some(source) = source else {
        return Ok(Value::Null);
    };
    let rules = workflow["rules"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let fallback = !targets.is_empty();
    if !fallback {
        targets.push(MapActivation::new());
    }
    if source == CHANGE {
        let labels = Cel::list(labels.iter().map(String::as_str));
        for target in &mut targets {
            target.insert("issue.labels", labels.clone());
            target.insert("risk.level", "LOW");
        }
    }
    let template = select(rules, source, &targets)?;
    if !template.is_null() || !fallback {
        return Ok(template);
    }
    let mut vars = MapActivation::new();
    vars.insert("resource.project_id", project);
    select(rules, FALLBACK, &[vars])
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn approval_reports_bind_to_target_sheet_and_latest_result() {
        let item = json!({"type":"PLAN_CHECK_TYPE_STATEMENT_SUMMARY_REPORT","status":"SUCCESS",
            "target":"projects/alpha/instances/one/databases/db","sheetSha256":"abc",
            "sqlSummaryReport":{"affectedRows":"1"}});
        let reports = [item.clone()];
        assert!(report_for(&reports, "one", "db", "abc").is_ok());
        assert!(report_for(&reports, "two", "db", "abc").is_err());
        assert!(report_for(&reports, "one", "db", "xyz").is_err());
        let mut error = item.clone();
        error["status"] = json!("ERROR");
        assert!(report_for(&[item, error], "one", "db", "abc").is_err());
    }

    #[test]
    fn missing_or_mismatched_insert_data_never_selects_a_fallback() {
        let batch = Batch::parse("INSERT INTO public.accounts (id) VALUES (1)").unwrap();
        let mut targets = Vec::new();
        for report in [
            json!({}),
            json!({"affectedRows":"1","statementTypes":["INSERT"]}),
            json!({"affectedRows":"1","statementTypes":["INSERT"],
            "changedResources":{"databases":[{"schemas":[{"tables":[{"name":"other"}]}]}]}}),
        ] {
            assert!(
                expand(
                    MapActivation::new(),
                    &batch,
                    "POSTGRES",
                    &report,
                    &mut targets
                )
                .is_err()
            );
            assert!(targets.is_empty());
        }
    }

    #[test]
    fn unsupported_expression_does_not_skip_approval() {
        let rules = [json!({"source":CHANGE,"condition":{"expression":"missing.foo == 1"}})];
        assert!(select(&rules, CHANGE, &[MapActivation::new()]).is_err());
    }

    #[test]
    fn fallback_has_only_project_scope() {
        let mut vars = MapActivation::new();
        vars.insert("resource.project_id", "alpha");
        let rules = [
            json!({"condition":{"expression":"resource.project_id == 'alpha'"},"template":{"flow":{"roles":["roles/a"]}}}),
        ];
        let result = select(&rules, FALLBACK, &[vars]).unwrap();
        assert_eq!(result["flow"]["roles"][0], "roles/a");
    }
}
