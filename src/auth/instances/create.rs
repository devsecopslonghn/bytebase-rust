use super::{
    AuthService, CREATE, Instance, READ, SessionPolicy, convert, headers, internal, now_seconds,
    resource_ids, sources, update::vendor,
};
use crate::{
    auth::{
        database::redact,
        project_create::{ProjectAudit, valid_resource_id, validate_label_map},
        session_policy::Subscription,
        wire::bytebase::v1::CreateInstanceRequest,
    },
    store::request::{Error, RequestDb},
};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::json;
use std::time::Instant;

pub(super) struct Creation<'a> {
    pub id: &'a str,
    pub owner: Option<&'a str>,
    pub instance: &'a Instance,
    pub validate_only: bool,
}

impl Creation<'_> {
    pub(super) async fn insert(
        &self,
        tx: &tokio_postgres::Transaction<'_>,
        ws: &str,
        plan: &Subscription,
        secret: &str,
    ) -> Result<Result<Instance, ConnectError>, Error> {
        let id = self.id;
        if !valid_resource_id(id) {
            return Ok(Err(ConnectError::invalid_argument(format!(
                "invalid instance ID {id}"
            ))));
        }
        if let Some(p) = self.owner {
            if p == "default" || p == format!("default-{ws}") {
                return Ok(Err(ConnectError::invalid_argument(format!(
                    "default project \"projects/{p}\" cannot own instances"
                ))));
            }
            if tx.query_opt("SELECT 1 FROM project WHERE workspace=$1 AND resource_id=$2 AND NOT deleted FOR SHARE",&[&ws,&p]).await?.is_none(){
                return Ok(Err(ConnectError::not_found(format!("project \"projects/{p}\" not found"))))
            }
        }
        if let Err(e) = validate_label_map(&self.instance.labels) {
            return Ok(Err(e));
        }
        let instance = json!(self.instance);
        let mut data = json!({});
        for key in [
            "title",
            "engine",
            "vendor",
            "externalLink",
            "activation",
            "syncInterval",
            "syncDatabases",
            "labels",
        ] {
            if let Some(v) = instance.get(key) {
                data[key] = v.clone()
            }
        }
        let env = if let Some(name) = self
            .instance
            .environment
            .as_deref()
            .filter(|s| !s.is_empty())
        {
            let [environment] = match resource_ids(name, ["environments"]) {
                Ok(v) => v,
                Err(e) => return Ok(Err(e)),
            };
            if tx.query_opt("SELECT 1 FROM setting s, jsonb_array_elements(s.value::jsonb->'environments') e WHERE workspace=$1 AND name='ENVIRONMENT' AND e->>'id'=$2",&[&ws,&environment]).await?.is_none(){
                return Ok(Err(ConnectError::not_found(format!("environment {environment:?} not found"))))
            }
            Some(environment)
        } else {
            None
        };
        let raw = instance["dataSources"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default();
        data["dataSources"] = match sources::convert(raw, secret) {
            Ok(v) => v,
            Err(e) => return Ok(Err(e)),
        };
        if let Err(e) = vendor(&data) {
            return Ok(Err(e));
        }
        let supported = matches!(
            data["engine"].as_str(),
            Some("POSTGRES" | "MYSQL" | "MARIADB" | "REDIS")
        );
        if self.validate_only && supported {
            let name = if let Some(p) = self.owner {
                format!("projects/{p}/instances/{id}")
            } else {
                format!("instances/{id}")
            };
            return Ok(super::render(
                &name,
                &data,
                env,
                false,
                plan.unified_instances(),
            ));
        }
        if !supported {
            return Ok(Err(ConnectError::unimplemented(
                "live connection validation and other instance engines are pending",
            )));
        }
        if let Some(e) = super::check_quota(tx, ws, plan, true, data["activation"] == true).await? {
            return Ok(Err(e));
        }
        if tx.execute("INSERT INTO instance(resource_id,workspace,project,environment,metadata) VALUES ($1,$2,$3,$4,$5::text::jsonb) ON CONFLICT DO NOTHING",&[&id,&ws,&self.owner,&env,&data.to_string()]).await?==0{
            return Ok(Err(ConnectError::already_exists(format!("instance ID {id:?} already exists"))))
        }
        let row = tx
            .query_one(
                &format!("{READ} WHERE i.workspace=$1 AND i.resource_id=$2"),
                &[&ws, &id],
            )
            .await?;
        Ok(convert(&row, plan.unified_instances()))
    }
}

impl AuthService {
    pub(in crate::auth) async fn create_instance(
        &self,
        ctx: RequestContext,
        req: CreateInstanceRequest,
    ) -> ServiceResult<Instance> {
        let started = Instant::now();
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, claims) = self.authenticate_access(&token).await?;
        let parent = req.parent.clone().unwrap_or_default();
        let default_parent = parent == "projects/default"
            || parent == format!("projects/default-{}", claims.workspace_id);
        let scope = if default_parent {
            String::new()
        } else {
            parent.clone()
        };
        self.authorize_project_principal(
            &ctx,
            CREATE,
            "bb.instances.create",
            std::slice::from_ref(&scope),
            &user,
            &claims,
        )
        .await?;
        let ws = claims.workspace_id.clone();
        let project = resource_ids(&parent, ["projects"])
            .ok()
            .map(|[p]| p.to_owned());
        let resource = if parent.is_empty() {
            format!("instances/{}", req.instance_id)
        } else if project.is_some() {
            format!("{parent}/instances/{}", req.instance_id)
        } else {
            String::new()
        };
        let audit = ProjectAudit {
            started,
            method: CREATE,
            request: redact(json!(req)),
            resource,
            parent: if !default_parent && project.is_some() && parent != "projects/-" {
                parent.clone()
            } else {
                format!("workspaces/{ws}")
            },
        };
        let validate_only = req.validate_only;
        let result = async {
            if req.instance.as_option().is_none() {
                return Err(ConnectError::invalid_argument("instance must be set"));
            }
            if req.parent.is_some() && (project.is_none() || parent == "projects/-") {
                return Err(ConnectError::invalid_argument(format!(
                    "invalid instance parent {parent:?}"
                )));
            }
            self.create_checked(&ws, ctx.deadline(), project, req, true)
                .await
        }
        .await;
        let data = result.as_ref().map(|i| json!(i)).map_err(Clone::clone);
        if !validate_only || result.is_err() {
            audit.write(self, &ctx, &user, claims, &data).await;
        }
        result.map(Response::new)
    }

    // IAM and destination validation belong to the enclosing RPC. Both paths
    // recheck the owner and quota under the workspace lock at write time.
    pub(super) async fn create_checked(
        &self,
        workspace: &str,
        deadline: Option<Instant>,
        project: Option<String>,
        req: CreateInstanceRequest,
        sync: bool,
    ) -> Result<Instance, ConnectError> {
        let ws = workspace.to_owned();
        let plan = SessionPolicy::new(self.pool.clone(), self.license.clone())
            .with_deadline(deadline)
            .effective(&ws, now_seconds())
            .await;
        let secret = self.secret.clone();
        let preview = req.validate_only.then(|| json!(req.instance));
        let db = RequestDb::new(self.pool.clone(), deadline);
        let target = super::update::Target {
            id: req.instance_id.clone(),
            owner: project.clone(),
            deleted: false,
        };
        let unified = plan.unified_instances();
        let instance = db
            .run(move |client| {
                Box::pin(async move {
                    let tx = client.transaction().await?;
                    tx.query_one("SELECT pg_advisory_xact_lock(1009,hashtext($1))", &[&ws])
                        .await?;
                    let create = Creation {
                        id: &req.instance_id,
                        owner: project.as_deref(),
                        instance: &req.instance,
                        validate_only: req.validate_only,
                    };
                    let result = create.insert(&tx, &ws, &plan, &secret).await?;
                    if result.is_ok() {
                        tx.commit().await?
                    }
                    Ok(result)
                })
            })
            .await
            .map_err(internal)??;
        // Release metadata locks and the connection before contacting the target.
        if let Some(input) = preview {
            for source in input["dataSources"].as_array().into_iter().flatten() {
                let stored = sources::store_source(source, &self.secret)?;
                super::preview::validate(&input["engine"], &stored, &self.secret).await?;
            }
            return Ok(instance);
        }
        if !sync {
            return Ok(instance);
        }
        Ok(target
            .after_creation(self, &db, workspace, unified, instance)
            .await)
    }
}
