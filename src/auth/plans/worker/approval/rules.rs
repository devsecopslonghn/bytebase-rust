//! Evaluate workspace approval rules in source order, then project fallback.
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

async fn changes(
    tx: &Transaction<'_>,
    workspace: &str,
    project: &str,
    cfg: &Value,
    targets: &mut Vec<MapActivation>,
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
        // Smaller nonempty sheets need engine-specific classification.
        // Defer instead of assigning low risk with missing statement types.
        if !statement.is_empty() && statement.len() <= 2 * 1024 * 1024 {
            return Err(incomplete());
        }
    }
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
        targets.push(base(
            project,
            instance,
            db,
            row.get(0),
            engine,
            statement.clone(),
        ));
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
) -> Result<Value, Error> {
    let mut targets = vec![];
    let mut source = None;
    for spec in config["specs"].as_array().into_iter().flatten() {
        if let Some(cfg) = spec.get("createDatabaseConfig") {
            source.get_or_insert(CREATE);
            targets.push(create(tx, workspace, project, cfg).await?);
        } else if let Some(cfg) = spec.get("changeDatabaseConfig") {
            source.get_or_insert(CHANGE);
            changes(tx, workspace, project, cfg, &mut targets).await?;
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
