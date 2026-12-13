use super::{Plan, RequestDb, resource_ids};
use crate::auth::sheets;
use connectrpc::ConnectError;
use serde_json::{Value, json};
use std::collections::HashSet;

fn invalid(msg: impl std::fmt::Display) -> ConnectError {
    ConnectError::invalid_argument(format!("failed to validate plan specs: {msg}"))
}

fn reference(msg: impl std::fmt::Display) -> ConnectError {
    invalid(format!("not_found: {msg}"))
}

fn field<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_default()
}

#[derive(Default)]
struct Resources {
    instances: Vec<String>,
    databases: Vec<String>,
    groups: Vec<String>,
    releases: Vec<String>,
    sheets: Vec<String>,
    checks: bool,
}

fn owner(name: &str, kind: &str, project: &str, actual: &str) -> Result<(), ConnectError> {
    if actual != project {
        return Err(invalid(format!(
            "{kind} {name:?} (project {actual:?}) does not belong to plan project {project:?}"
        )));
    }
    Ok(())
}

impl Resources {
    fn instance(&mut self, project: &str, target: &str) -> Result<(), ConnectError> {
        if target.is_empty() {
            return Ok(());
        }
        if let Ok([p, _]) = resource_ids(target, ["projects", "instances"]) {
            owner(target, "instance", project, p)?;
        } else if resource_ids(target, ["instances"]).is_err() {
            return Err(invalid(format!(
                "invalid_argument: invalid instance name {target:?}: invalid instance name {target:?}"
            )));
        }
        self.instances.push(target.into());
        Ok(())
    }

    fn change(&mut self, project: &str, cfg: &mut Value) -> Result<(), ConnectError> {
        let (mut db, mut group) = (false, false);
        let release = field(cfg, "release");
        for value in cfg["targets"].as_array().into_iter().flatten() {
            let name = value.as_str().unwrap_or_default();
            if let Ok([p, _, _]) = resource_ids(name, ["projects", "instances", "databases"]) {
                owner(name, "database", project, p)?;
                db = true;
                self.databases.push(name.to_owned());
            } else if resource_ids(name, ["instances", "databases"]).is_ok() {
                db = true;
                self.databases.push(name.to_owned());
            } else if resource_ids(name, ["projects", "databaseGroups"]).is_ok() {
                group = true;
                if !self.groups.iter().any(|s| s == name) {
                    self.groups.push(name.to_owned())
                }
            } else {
                return Err(invalid(format!("invalid target {name}")));
            }
        }
        if db && group {
            return Err(invalid(
                "found databaseTarget and databaseGroupTarget, expect only one kind",
            ));
        }
        if !release.is_empty() {
            self.releases.push(release.to_owned())
        } else if db || group {
            self.checks = true
        }
        if let Some(sheet) = cfg.as_object_mut().and_then(|v| v.remove("sheet")) {
            let name = sheet.as_str().unwrap_or_default();
            if !name.is_empty() {
                let [_, hash] = resource_ids(name, ["projects", "sheets"])
                    .map_err(|_| invalid(format!("invalid sheet name {name:?}")))?;
                let sha = hash.to_lowercase();
                cfg["sheetSha256"] = json!(sha);
                self.sheets.push(sha);
            }
        }
        Ok(())
    }

    fn parse(project: &str, specs: &mut [Value]) -> Result<Self, ConnectError> {
        if specs.is_empty() {
            return Err(invalid("the plan has zero spec"));
        }
        let mut ids = HashSet::new();
        let mut refs = Self::default();
        let (mut create, mut change) = (false, false);
        for spec in specs {
            let id = field(spec, "id");
            if id.is_empty() {
                return Err(invalid("spec id cannot be empty"));
            }
            if !ids.insert(id.to_owned()) {
                return Err(invalid(format!("found duplicate spec id {id}")));
            }
            if let Some(cfg) = spec.get("createDatabaseConfig") {
                create = true;
                refs.instance(project, field(cfg, "target"))?;
            } else if let Some(cfg) = spec.get_mut("changeDatabaseConfig") {
                change = true;
                refs.change(project, cfg)?;
            } else {
                return Err(invalid("invalid spec type"));
            }
        }
        if create && change {
            return Err(invalid(
                "plan contains multiple types of spec configurations (2), but each plan must contain only one type",
            ));
        }
        if !refs.releases.is_empty() && !refs.sheets.is_empty() {
            return Err(invalid(
                "plan contains both release and sheet based change database configs, but each plan must use only one approach",
            ));
        }
        if refs.releases.len() > 1 {
            return Err(invalid(
                "plan contains multiple change database configs with release, but only one is allowed",
            ));
        }
        if refs.instances.len() > 1 {
            return Err(invalid(
                "plan contains targets on multiple instances, but only one instance is allowed",
            ));
        }
        if refs.groups.len() > 1 {
            return Err(invalid(
                "plan contains multiple database groups, but only one is allowed",
            ));
        }
        if !refs.groups.is_empty() && !refs.databases.is_empty() {
            return Err(invalid(
                "plan contains both database group and databases, but only one is allowed",
            ));
        }
        Ok(refs)
    }
}

const INSTANCE: &str = "SELECT i.deleted,p.deleted,d.project FROM instance i
 LEFT JOIN project p ON p.resource_id=i.project AND p.workspace=i.workspace
 LEFT JOIN db d ON d.instance=i.resource_id AND d.name=$4
 WHERE i.workspace=$1 AND i.resource_id=$2 AND i.project IS NOT DISTINCT FROM $3::text";

async fn verify_target(
    db: &RequestDb,
    workspace: &str,
    project: &str,
    name: &str,
) -> Result<(), ConnectError> {
    let (path, database) = match name.split_once("/databases/") {
        Some((instance, database)) => (instance, Some(database.to_owned())),
        None => (name, None),
    };
    let (owner, id) = if let Ok([p, id]) = resource_ids(path, ["projects", "instances"]) {
        (Some(p.to_owned()), id)
    } else {
        let [id] = resource_ids(path, ["instances"])?;
        (None, id)
    };
    let rows = db
        .query(
            INSTANCE.into(),
            vec![
                Box::new(workspace.to_owned()),
                Box::new(id.to_owned()),
                Box::new(owner.clone()),
                Box::new(database.clone()),
            ],
        )
        .await
        .map_err(|_| ConnectError::internal("failed to load plan target"))?;
    let target_project = rows.first().and_then(|r| r.get::<_, Option<&str>>(2));
    if database.is_some() && target_project.is_none() {
        return Err(reference(format!("database {name:?} not found")));
    }
    let row = rows
        .first()
        .ok_or_else(|| reference(format!("instance {path:?} not found")))?;
    if let Some(p) = owner
        && row.get::<_, Option<bool>>(1) != Some(false)
    {
        return Err(reference(format!("project {p:?} not found")));
    }
    if row.get::<_, bool>(0) {
        return Err(reference(format!("instance {path:?} has been deleted")));
    }
    if let Some(p) = target_project
        && p != project
    {
        return Err(invalid(format!(
            "invalid_argument: database {name:?} (project {p:?}) does not belong to plan project {project:?}"
        )));
    }
    Ok(())
}

pub(super) async fn validated_config(
    db: &RequestDb,
    ws: &str,
    project: &str,
    input: &Plan,
) -> Result<Value, ConnectError> {
    let mut specs = input.specs.iter().map(|s| json!(s)).collect::<Vec<_>>();
    let refs = Resources::parse(project, &mut specs)?;
    for target in refs.instances.iter().chain(&refs.databases) {
        verify_target(db, ws, project, target).await?;
    }
    if let Some(name) = refs.groups.first() {
        let [p, id] = resource_ids(name, ["projects", "databaseGroups"])?;
        if p != project {
            return Err(invalid(format!(
                "invalid_argument: database group {name:?} (project {p:?}) does not belong to plan project {project:?}"
            )));
        }
        let rows = db
            .query(
                "SELECT 1 FROM db_group WHERE project=$1 AND resource_id=$2".into(),
                vec![Box::new(p.to_owned()), Box::new(id.to_owned())],
            )
            .await
            .map_err(|_| ConnectError::internal("failed to get database group"))?;
        if rows.is_empty() {
            return Err(invalid(format!(
                "internal: failed to get database group {name:?}: not_found: database group {id:?} not found"
            )));
        }
    }
    if let Some(name) = refs.releases.first() {
        let [p, id] = resource_ids(name, ["projects", "releases"])
            .map_err(|_| invalid(format!("invalid release name {name:?}")))?;
        owner(name, "release", project, p)?;
        let rows = db
            .query(
                "SELECT 1 FROM release WHERE project=$1 AND release_id=$2".into(),
                vec![Box::new(p.to_owned()), Box::new(id.to_owned())],
            )
            .await
            .map_err(|_| ConnectError::internal("failed to get release"))?;
        if rows.is_empty() {
            return Err(invalid(format!("release {id} not found")));
        }
    }
    sheets::check_refs(db, project, refs.sheets)
        .await
        .map_err(|e| reference(e.message.unwrap_or_default()))?;
    if refs.checks {
        return Err(ConnectError::unimplemented(
            "SQL plan check scheduling is pending",
        ));
    }
    Ok(json!({"specs":specs}))
}
