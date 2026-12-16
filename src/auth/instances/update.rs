use super::{
    AuthService, BATCH_UPDATE, Instance, READ, SessionPolicy, UPDATE, convert, headers, internal,
    now_seconds, resource_ids,
};
use crate::{
    auth::{
        project_create::{ProjectAudit, validate_label_map},
        session_policy::Subscription,
        wire::bytebase::v1::{
            BatchUpdateInstancesRequest, BatchUpdateInstancesResponse, UpdateInstanceRequest,
        },
    },
    store::request::{Error, RequestDb},
};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::{Value, json};
use std::time::Instant;

pub(super) struct Target {
    pub(super) owner: Option<String>,
    pub(super) id: String,
    pub(super) deleted: bool,
}
const SCOPE: &str =
    "WHERE i.workspace=$1 AND i.resource_id=$2 AND i.project IS NOT DISTINCT FROM $3::text";

pub(super) fn vendor(data: &Value) -> Result<(), ConnectError> {
    match data["vendor"].as_str() {
        Some("NEON") => {
            if data["engine"] != "POSTGRES" {
                return Err(ConnectError::invalid_argument("Neon requires PostgreSQL"));
            }
            for source in data["dataSources"].as_array().into_iter().flatten() {
                if source["useSsl"] != true {
                    return Err(ConnectError::invalid_argument("Neon requires TLS"));
                }
                if source["host"]
                    .as_str()
                    .unwrap_or_default()
                    .split('.')
                    .next()
                    .unwrap_or_default()
                    .contains("-pooler")
                {
                    return Err(ConnectError::invalid_argument(
                        "Neon requires a direct endpoint",
                    ));
                }
            }
        }
        None | Some("VENDOR_UNSPECIFIED") => {}
        _ => return Err(ConnectError::invalid_argument("unsupported vendor")),
    }
    Ok(())
}
impl Target {
    pub(super) async fn resolve(
        db: &RequestDb,
        ws: &str,
        name: &str,
        allow_missing: bool,
    ) -> Result<Option<Self>, ConnectError> {
        let (owner, id) = if let Ok([id]) = resource_ids(name, ["instances"]) {
            (None, id)
        } else if let Ok([p, id]) = resource_ids(name, ["projects", "instances"]) {
            (Some(p.to_owned()), id)
        } else {
            return Ok(None);
        };
        let rows = db
            .query(
                format!("{READ} {SCOPE}"),
                vec![
                    Box::new(ws.to_owned()),
                    Box::new(id.to_owned()),
                    Box::new(owner.clone()),
                ],
            )
            .await
            .map_err(internal)?;
        if rows.is_empty() && allow_missing {
            return Ok(Some(Self {
                owner,
                id: id.to_owned(),
                deleted: false,
            }));
        }
        let row = rows
            .first()
            .ok_or_else(|| ConnectError::not_found(format!("instance {name:?} not found")))?;
        if let Some(p) = &owner
            && row.get::<_, Option<bool>>(5) != Some(false)
        {
            return Err(ConnectError::not_found(format!("project {p:?} not found")));
        }
        Ok(Some(Self {
            owner,
            id: id.to_owned(),
            deleted: row.get(2),
        }))
    }

    // Always recheck the workspace and owner after waiting for concurrent writers.
    pub(super) async fn lock(
        &self,
        tx: &tokio_postgres::Transaction<'_>,
        ws: &str,
    ) -> Result<Option<tokio_postgres::Row>, Error> {
        tx.query_one("SELECT pg_advisory_xact_lock(1009,hashtext($1))", &[&ws])
            .await?;
        let sql = format!("{READ} {SCOPE} FOR NO KEY UPDATE OF i");
        Ok(tx.query_opt(&sql, &[&ws, &self.id, &self.owner]).await?)
    }

    pub(super) fn check_live(
        &self,
        row: &tokio_postgres::Row,
        name: &str,
    ) -> Result<(), ConnectError> {
        if row.get::<_, bool>(2) {
            return Err(ConnectError::not_found(format!(
                "instance {name:?} has been deleted"
            )));
        }
        if let Some(p) = &self.owner
            && row.get::<_, Option<bool>>(5) != Some(false)
        {
            return Err(ConnectError::not_found(format!("project {p:?} not found")));
        }
        Ok(())
    }

    pub(super) async fn persist(
        &self,
        tx: &tokio_postgres::Transaction<'_>,
        ws: &str,
        env: Option<&str>,
        data: &Value,
        plan: &Subscription,
    ) -> Result<Result<Instance, ConnectError>, Error> {
        let id = &self.id;
        let sql = format!("{READ} {SCOPE}");
        tx.execute(
            "UPDATE instance SET metadata=$1::text::jsonb, environment=$2 WHERE workspace=$3 AND resource_id=$4",
            &[&data.to_string(),&env,&ws,id],
        ).await?;
        let row = tx.query_one(&sql, &[&ws, id, &self.owner]).await?;
        Ok(convert(&row, plan.unified_instances()))
    }

    async fn write(
        &self,
        tx: &tokio_postgres::Transaction<'_>,
        ws: &str,
        req: &UpdateInstanceRequest,
        plan: &Subscription,
        secret: &str,
    ) -> Result<Result<(Instance, bool), ConnectError>, Error> {
        let Some(mask) = req.update_mask.as_option() else {
            return Ok(Err(ConnectError::invalid_argument(
                "update_mask must be set",
            )));
        };
        let name = &req.instance.name;
        let id = &self.id;
        let Some(row) = self.lock(tx, ws).await? else {
            if req.allow_missing {
                let create = super::create::Creation {
                    id,
                    owner: self.owner.as_deref(),
                    instance: &req.instance,
                    validate_only: false,
                };
                return Ok(create
                    .insert(tx, ws, plan, secret)
                    .await?
                    .map(|v| (v, true)));
            }
            return Ok(Err(ConnectError::not_found(format!(
                "instance {name:?} not found"
            ))));
        };
        if let Err(e) = self.check_live(&row, name) {
            return Ok(Err(e));
        }
        let mut env: Option<String> = row.get(3);
        let mut data: Value =
            serde_json::from_str(row.get(4)).map_err(|e| Error::Other(e.to_string()))?;
        let active = data["activation"] == true;
        let fields = json!(&req.instance);
        for path in &mask.paths {
            let key = match path.as_str() {
                "title" | "activation" | "vendor" => path.as_str(),
                "external_link" => "externalLink",
                "sync_interval" => "syncInterval",
                "sync_databases" => "syncDatabases",
                "labels" => {
                    if let Err(e) = validate_label_map(&req.instance.labels) {
                        return Ok(Err(e));
                    }
                    "labels"
                }
                "environment" => {
                    let value = req.instance.environment.as_deref().unwrap_or_default();
                    if value.is_empty() {
                        env = None;
                        continue;
                    }
                    let [environment] = match resource_ids(value, ["environments"]) {
                        Ok(ids) => ids,
                        Err(e) => return Ok(Err(e)),
                    };
                    let query = "SELECT 1 FROM setting s, jsonb_array_elements(s.value::jsonb->'environments') e WHERE workspace=$1 AND name='ENVIRONMENT' AND e->>'id'=$2";
                    if tx.query_opt(query, &[&ws, &environment]).await?.is_none() {
                        return Ok(Err(ConnectError::not_found(format!(
                            "environment {environment:?} not found"
                        ))));
                    }
                    env = Some(environment.to_owned());
                    continue;
                }
                "data_sources" => {
                    let sources = fields["dataSources"]
                        .as_array()
                        .map(Vec::as_slice)
                        .unwrap_or_default();
                    if !sources.is_empty()
                        && !matches!(
                            data["engine"].as_str(),
                            Some("POSTGRES" | "MYSQL" | "MARIADB" | "REDIS")
                        )
                    {
                        return Ok(Err(ConnectError::unimplemented(
                            "data sources for this engine are pending",
                        )));
                    }
                    data["dataSources"] = match super::sources::convert(sources, secret) {
                        Ok(v) => v,
                        Err(e) => return Ok(Err(e)),
                    };
                    continue;
                }
                _ => {
                    return Ok(Err(ConnectError::invalid_argument(format!(
                        "unsupported update_mask {path:?}"
                    ))));
                }
            };
            if let Some(value) = fields.get(key) {
                data[key] = value.clone()
            } else if let Some(map) = data.as_object_mut() {
                map.remove(key);
            }
        }
        if let Err(e) = vendor(&data) {
            return Ok(Err(e));
        }
        if !plan.unified_instances() {
            if mask.paths.iter().any(|p| p == "sync_interval")
                && plan.plan != "FREE"
                && data["activation"] != true
            {
                return Ok(Err(ConnectError::permission_denied(format!(
                    "feature \"FEATURE_CUSTOM_INSTANCE_SYNC_TIME\" requires an activated instance under the current license: {id}"
                ))));
            }
            if !active
                && data["activation"] == true
                && let Some(e) = super::check_quota(tx, ws, plan, false, true).await?
            {
                return Ok(Err(e));
            }
        }
        Ok(self
            .persist(tx, ws, env.as_deref(), &data, plan)
            .await?
            .map(|v| (v, false)))
    }
}

impl AuthService {
    async fn instance_updates(
        &self,
        ctx: &RequestContext,
        batch: Option<&BatchUpdateInstancesRequest>,
        requests: &[UpdateInstanceRequest],
        request: Value,
    ) -> Result<Vec<Instance>, ConnectError> {
        let started = Instant::now();
        let method = if batch.is_some() {
            BATCH_UPDATE
        } else {
            UPDATE
        };
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, claims) = self.authenticate_access(&token).await?;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let ws = &claims.workspace_id;
        let mut resources = Vec::new();
        let mut scopes = std::collections::BTreeSet::new();
        let workspace = format!("workspaces/{ws}");
        let resource = if let Some(req) = batch {
            let parent = req.parent.clone().unwrap_or_default();
            scopes.insert(
                req.parent
                    .clone()
                    .filter(|p| p != "projects/-" && resource_ids(p, ["projects"]).is_ok())
                    .unwrap_or_else(|| workspace.clone()),
            );
            resources.push(parent.clone());
            parent
        } else {
            requests[0].instance.name.clone()
        };
        let mut targets = Vec::new();
        for req in requests {
            let name = &req.instance.name;
            let target = Target::resolve(&db, ws, name, req.allow_missing).await?;
            if !(req.allow_missing && batch.is_some()) {
                scopes.insert(
                    target
                        .as_ref()
                        .and_then(|t| t.owner.as_ref())
                        .map(|p| format!("projects/{p}"))
                        .unwrap_or_else(|| workspace.clone()),
                );
                resources.push(name.clone());
            }
            targets.push(target);
        }
        let projects = self
            .authorize_project_principal(
                ctx,
                method,
                "bb.instances.update",
                &resources,
                &user,
                &claims,
            )
            .await?;
        let result = async {
            let parent = batch.and_then(|b| b.parent.as_deref());
            if let Some(p) = parent {
                let Ok([id]) = resource_ids(p, ["projects"]) else {
                    return Err(ConnectError::invalid_argument(format!(
                        "invalid instance parent {p:?}"
                    )));
                };
                if id == "-" {
                    return Err(ConnectError::invalid_argument(format!(
                        "invalid instance parent {p:?}"
                    )));
                }
                if id == "default" || id == format!("default-{ws}") {
                    return Err(ConnectError::invalid_argument(format!(
                        "default project {p:?} cannot own instances"
                    )));
                }
                if !projects
                    .iter()
                    .any(|project| project.id == id && !project.deleted)
                {
                    return Err(ConnectError::not_found(format!("project {p:?} not found")));
                }
            }
            for (req, target) in requests.iter().zip(&targets) {
                let name = &req.instance.name;
                if batch.is_none() && req.instance.as_option().is_none() {
                    return Err(ConnectError::invalid_argument("instance must be set"));
                }
                if batch.is_none() && req.update_mask.as_option().is_none() {
                    return Err(ConnectError::invalid_argument("update_mask must be set"));
                }
                let Some(t) = target else {
                    let prefix = if batch.is_some() {
                        ""
                    } else {
                        "invalid_argument: "
                    };
                    return Err(ConnectError::invalid_argument(format!(
                        "{prefix}invalid instance name {name:?}"
                    )));
                };
                if batch.is_some()
                    && t.owner.as_ref().map(|p| format!("projects/{p}")).as_deref() != parent
                {
                    return Err(ConnectError::invalid_argument(format!(
                        "instance {name:?} is not in its requested collection"
                    )));
                }
            }
            for (req, target) in requests.iter().zip(&targets) {
                if target.as_ref().is_some_and(|t| t.deleted) {
                    return Err(ConnectError::not_found(format!(
                        "instance {:?} has been deleted",
                        req.instance.name
                    )));
                }
            }
            let plan = SessionPolicy::new(self.pool.clone(), self.license.clone())
                .with_deadline(ctx.deadline())
                .effective(ws, now_seconds())
                .await;
            let mut instances = Vec::new();
            // Go checks the entire collection first, then commits each update independently.
            for (req, target) in requests.iter().zip(targets.into_iter().flatten()) {
                let req = req.clone();
                let ws = ws.clone();
                let plan = plan.clone();
                let secret = self.secret.clone();
                let unified = plan.unified_instances();
                let (instance, created, target) = db
                    .run(move |client| {
                        Box::pin(async move {
                            let tx = client.transaction().await?;
                            let result = target.write(&tx, &ws, &req, &plan, &secret).await?;
                            if result.is_ok() {
                                tx.commit().await?
                            }
                            Ok(result.map(|(instance, created)| (instance, created, target)))
                        })
                    })
                    .await
                    .map_err(internal)??;
                instances.push(if created {
                    target
                        .after_creation(self, &db, &claims.workspace_id, unified, instance)
                        .await
                } else {
                    instance
                });
            }
            Ok(instances)
        }
        .await;
        let request = crate::auth::database::redact(request);
        let data = result
            .as_ref()
            .map(|rows| {
                if batch.is_some() {
                    json!(BatchUpdateInstancesResponse {
                        instances: rows.clone(),
                        ..Default::default()
                    })
                } else {
                    json!(rows[0])
                }
            })
            .map_err(Clone::clone);
        for parent in scopes {
            ProjectAudit {
                started,
                method,
                parent,
                resource: resource.clone(),
                request: request.clone(),
            }
            .write(self, ctx, &user, claims.clone(), &data)
            .await;
        }
        result
    }
    pub(in crate::auth) async fn update_instance(
        &self,
        ctx: RequestContext,
        req: UpdateInstanceRequest,
    ) -> ServiceResult<Instance> {
        self.instance_updates(&ctx, None, std::slice::from_ref(&req), json!(req))
            .await?
            .pop()
            .map(Response::new)
            .ok_or_else(|| ConnectError::internal("missing instance"))
    }
    pub(in crate::auth) async fn batch_update_instances(
        &self,
        ctx: RequestContext,
        req: BatchUpdateInstancesRequest,
    ) -> ServiceResult<BatchUpdateInstancesResponse> {
        let instances = self
            .instance_updates(&ctx, Some(&req), &req.requests, json!(req))
            .await?;
        Ok(Response::new(BatchUpdateInstancesResponse {
            instances,
            ..Default::default()
        }))
    }
}
