//! Resolve the current targets before opening the rollout transaction.
use super::{ConnectError, RequestDb, Value, json, resource_ids};
use crate::auth::{database_groups, plans::directive};

pub(in crate::auth::rollouts) mod database;
mod release;

pub(super) struct Task {
    pub kind: &'static str,
    pub instance: String,
    pub database: String,
    pub environment: String,
    pub payload: Value,
}

fn invalid(message: String) -> ConnectError {
    ConnectError::invalid_argument(format!(
        "failed to get pipeline create: failed to get task creates from spec: {message}"
    ))
}

async fn targets(
    db: &RequestDb,
    ws: &str,
    project: &str,
    cfg: &Value,
) -> Result<Vec<String>, ConnectError> {
    let names = cfg["targets"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|v| v.as_str().unwrap_or_default().to_owned())
        .collect::<Vec<_>>();
    if let [name] = names.as_slice()
        && let Ok([_, key]) = resource_ids(name, ["projects", "databaseGroups"])
    {
        let group=database_groups::load_group(db,ws,project,key,true).await.map_err(|e|{
            let reason=if e.code==connectrpc::ErrorCode::NotFound {format!("database group {name:?} not found")}else{format!("failed to get database group: {}",e.message.as_deref().unwrap_or_default())};
            ConnectError::invalid_argument(format!("failed to get pipeline create: failed to apply database group spec transformations: {reason}"))
        })?;
        return Ok(group
            .matched_databases
            .into_iter()
            .map(|d| d.name)
            .collect());
    }
    Ok(names)
}

async fn validate_sheet(db: &RequestDb, project: &str, sha: &str) -> Result<(), ConnectError> {
    if sha.is_empty() {
        return Ok(());
    }
    let sql = "SELECT b.content FROM sheet_blob b JOIN sheet_blob_ref r USING(sha256)
        WHERE r.project=$1 AND b.sha256=decode($2,'hex')";
    let rows = db
        .query(
            sql.into(),
            vec![Box::new(project.to_owned()), Box::new(sha.to_owned())],
        )
        .await
        .map_err(|_| invalid("failed to get sheet content".into()))?;
    let row = rows.first().ok_or_else(|| {
        invalid(format!(
            "failed to get sheet content: sheet not found for sha256: {sha}"
        ))
    })?;
    if let Some(object) = directive::object(row.get(0))
        .map_err(|e| invalid(format!("failed to parse ghost directive: {e}")))?
    {
        super::flags::validate(object).map_err(invalid)?;
    }
    Ok(())
}

async fn resolve(
    db: &RequestDb,
    ws: &str,
    project: &str,
    name: &str,
) -> Result<(String, String, Option<String>), ConnectError> {
    let (scope, instance, database) =
        if let Ok([i, d]) = resource_ids(name, ["instances", "databases"]) {
            (None, i, d)
        } else if let Ok([p, i, d]) = resource_ids(name, ["projects", "instances", "databases"]) {
            (Some(p), i, d)
        } else {
            return Err(invalid(format!("invalid target {name:?}")));
        };
    let sql = "SELECT d.project,i.project,i.deleted,COALESCE(d.environment,i.environment)
        FROM db d JOIN instance i ON i.resource_id=d.instance WHERE i.workspace=$1
        AND d.instance=$2 AND d.name=$3 AND NOT d.deleted";
    let rows = db
        .query(
            sql.into(),
            vec![
                Box::new(ws.to_owned()),
                Box::new(instance.to_owned()),
                Box::new(database.to_owned()),
            ],
        )
        .await
        .map_err(|_| invalid("failed to get database".into()))?;
    let row = rows
        .first()
        .ok_or_else(|| invalid(format!("database {name:?} not found")))?;
    let owner: &str = row.get(0);
    if owner != scope.unwrap_or(project) || owner != project {
        return Err(invalid(format!(
            "database {name:?} does not belong to project {:?}",
            scope.unwrap_or(project)
        )));
    }
    if row.get::<_, Option<&str>>(1) != scope {
        return Err(invalid(format!(
            "database target {name:?} is not canonical for its instance"
        )));
    }
    if row.get::<_, bool>(2) {
        return Err(invalid(format!("instance {instance:?} has been deleted")));
    }
    Ok((instance.to_owned(), database.to_owned(), row.get(3)))
}

// SQL review also covers databases without a rollout environment.
pub(super) async fn review_instances(
    db: &RequestDb,
    ws: &str,
    project: &str,
    specs: &[Value],
) -> Result<Vec<String>, ConnectError> {
    let mut instances = Vec::new();
    for spec in specs {
        let cfg = &spec["changeDatabaseConfig"];
        if cfg["release"].as_str().is_some_and(|r| !r.is_empty()) {
            continue;
        }
        for name in targets(db, ws, project, cfg).await? {
            instances.push(resolve(db, ws, project, &name).await?.0);
        }
        validate_sheet(db, project, cfg["sheetSha256"].as_str().unwrap_or_default()).await?;
    }
    Ok(instances)
}

pub(super) async fn build(
    db: &RequestDb,
    ws: &str,
    project: &str,
    config: &Value,
    target: Option<&str>,
) -> Result<Vec<Task>, ConnectError> {
    let mut result = Vec::new();
    let mut change = false;
    for spec in config["specs"].as_array().into_iter().flatten() {
        if let Some(create) = spec.get("createDatabaseConfig") {
            result.push(database::build(db, ws, project, spec, create).await?);
            continue;
        }
        let Some(cfg) = spec.get("changeDatabaseConfig") else {
            return Err(invalid("invalid spec config type <nil>".into()));
        };
        change = true;
        let id = spec["id"].as_str().unwrap_or_default();
        let sha = cfg["sheetSha256"].as_str().unwrap_or_default();
        let mut payload = match cfg["release"].as_str().filter(|v| !v.is_empty()) {
            Some(name) => json!({"release":name}),
            None => json!({"sheetSha256":sha}),
        };
        if !id.is_empty() {
            payload["specId"] = json!(id);
        }
        if cfg["enablePriorBackup"] == true {
            payload["enablePriorBackup"] = json!(true);
        }
        let start = result.len();
        for name in targets(db, ws, project, cfg).await? {
            if let (instance, database, Some(environment)) = resolve(db, ws, project, &name).await?
            {
                result.push(Task {
                    kind: "DATABASE_MIGRATE",
                    instance,
                    database,
                    environment,
                    payload: payload.clone(),
                });
            }
        }
        validate_sheet(db, project, sha).await?;
        if result.len() == start {
            return Err(invalid(format!(
                "cannot create tasks for spec {id}: all target databases are missing an environment"
            )));
        }
    }
    // The pinned Go handler rebuilds the full pipeline when the filter
    // returns nil for an explicitly empty target. A nonmatching named
    // environment instead leaves a non-nil empty task list.
    if change && let Some(target) = target.filter(|s| !s.is_empty()) {
        let [env]=resource_ids(target,["environments"]).map_err(|e|ConnectError::internal(format!("failed to filter tasks with stage id: failed to get environment id from {target:?}: {}",e.message.as_deref().unwrap_or_default())))?;
        result.retain(|task| task.environment == env);
    }
    release::attach(db, &mut result).await;
    Ok(result)
}
