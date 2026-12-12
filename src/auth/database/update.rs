use super::{
    AuthService, BATCH_UPDATE, Database, LOOKUP, Parent, RequestDb, SessionPolicy, UPDATE, convert,
    headers, internal, now_seconds, resource_ids,
};
use crate::auth::{
    permissions,
    project_create::ProjectAudit,
    wire::bytebase::v1::{
        BatchUpdateDatabasesRequest, BatchUpdateDatabasesResponse, UpdateDatabaseRequest,
    },
};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::json;
use std::time::Instant;

const PERMISSION: &str = "bb.databases.update";
struct Target {
    owner: Option<String>,
    instance: String,
    name: String,
    project: String,
    deleted: bool,
}

fn parse(name: &str) -> Result<(Option<&str>, &str, &str), ConnectError> {
    if let Ok([i, d]) = resource_ids(name, ["instances", "databases"]) {
        return Ok((None, i, d));
    }
    let [p, i, d] = resource_ids(name, ["projects", "instances", "databases"]).map_err(|e| {
        ConnectError::invalid_argument(format!(
            "failed to parse {name:?}: {}",
            e.message.unwrap_or_default()
        ))
    })?;
    Ok((Some(p), i, d))
}
impl Target {
    async fn resolve(
        db: &RequestDb,
        ws: &str,
        resource: &str,
    ) -> Result<Option<Self>, ConnectError> {
        let Ok((owner, instance, name)) = parse(resource) else {
            return Ok(None);
        };
        let sql = "SELECT d.project,d.deleted OR i.deleted,p.deleted FROM instance i
            LEFT JOIN project p ON p.resource_id=i.project AND p.workspace=i.workspace
            LEFT JOIN db d ON d.instance=i.resource_id AND d.name=$3
            WHERE i.workspace=$1 AND i.resource_id=$2 AND i.project IS NOT DISTINCT FROM $4::text";
        let row = db
            .query(
                sql.into(),
                vec![
                    Box::new(ws.to_owned()),
                    Box::new(instance.to_owned()),
                    Box::new(name.to_owned()),
                    Box::new(owner.map(str::to_owned)),
                ],
            )
            .await
            .map_err(internal)?
            .pop()
            .ok_or_else(|| {
                let key = owner
                    .map(|p| format!("projects/{p}/instances/{instance}"))
                    .unwrap_or_else(|| instance.to_owned());
                ConnectError::not_found(format!("instance {key:?} not found"))
            })?;
        if let Some(p) = owner
            && row.get::<_, Option<bool>>(2) != Some(false)
        {
            return Err(ConnectError::not_found(format!("project {p:?} not found")));
        }
        let project = row
            .get::<_, Option<String>>(0)
            .filter(|p| owner.is_none_or(|v| v == p))
            .ok_or_else(|| ConnectError::not_found(format!("database {resource:?} not found")))?;
        Ok(Some(Self {
            project,
            deleted: row.get(1),
            owner: owner.map(str::to_owned),
            instance: instance.into(),
            name: name.into(),
        }))
    }

    async fn apply(
        self,
        db: &RequestDb,
        ws: &str,
        req: &UpdateDatabaseRequest,
        unified: bool,
    ) -> Result<Database, ConnectError> {
        let resource = &req.database;
        if req.update_mask.paths.is_empty() {
            return Err(ConnectError::invalid_argument("update_mask must be set"));
        }
        if self.deleted {
            return Err(ConnectError::not_found(format!(
                "database {:?} not found",
                resource.name
            )));
        }
        let mut project = None;
        let mut env = None;
        let mut labels = None;
        for path in &req.update_mask.paths {
            match path.as_str() {
                "project" => {
                    let [id] = resource_ids(&resource.project, ["projects"])?;
                    let rows = db
                        .query(
                            "SELECT deleted FROM project WHERE workspace=$1 AND resource_id=$2"
                                .into(),
                            vec![Box::new(ws.to_owned()), Box::new(id.to_owned())],
                        )
                        .await
                        .map_err(internal)?;
                    let row = rows.first().ok_or_else(|| {
                        ConnectError::not_found(format!("project {id:?} not found"))
                    })?;
                    if row.get::<_, bool>(0) {
                        return Err(ConnectError::failed_precondition(format!(
                            "project {id:?} is deleted"
                        )));
                    }
                    if let Some(p) = &self.owner
                        && p != id
                    {
                        return Err(ConnectError::failed_precondition(format!(
                            "database on project instance {:?} cannot move from project {p:?}",
                            self.instance
                        )));
                    }
                    project = Some(id.to_owned());
                }
                "labels" => labels = Some(json!(resource.labels).to_string()),
                "environment" => {
                    let value = resource.environment.as_deref().unwrap_or_default();
                    if value.is_empty() {
                        env = Some(String::new());
                        continue;
                    }
                    let [id] = resource_ids(value, ["environments"])?;
                    let sql = "SELECT 1 FROM setting s, jsonb_array_elements(s.value::jsonb->'environments') e WHERE workspace=$1 AND name='ENVIRONMENT' AND e->>'id'=$2";
                    if db
                        .query(
                            sql.into(),
                            vec![Box::new(ws.to_owned()), Box::new(id.to_owned())],
                        )
                        .await
                        .map_err(internal)?
                        .is_empty()
                    {
                        return Err(ConnectError::not_found(format!(
                            "environment {id:?} not found"
                        )));
                    }
                    env = Some(id.to_owned());
                }
                _ => {
                    return Err(ConnectError::invalid_argument(format!(
                        "unsupported update mask path {path:?}"
                    )));
                }
            }
        }
        // Restrict the update to the authorized ownership even after waiting on another writer.
        let sql="UPDATE db d SET project=COALESCE($6::text,d.project),
            environment=CASE WHEN $7::text IS NULL THEN d.environment ELSE NULLIF($7,'') END,
            metadata=CASE WHEN $8::text IS NULL THEN d.metadata WHEN $8='{}' THEN d.metadata - 'labels'
            ELSE jsonb_set(d.metadata,'{labels}',$8::text::jsonb) END
            FROM instance i WHERE i.workspace=$1 AND i.resource_id=$2 AND d.instance=i.resource_id
            AND d.name=$3 AND i.project IS NOT DISTINCT FROM $4::text AND d.project=$5 AND NOT d.deleted AND NOT i.deleted RETURNING d.project";
        let ws = ws.to_owned();
        let row = db
            .run(move |client| {
                Box::pin(async move {
                    let tx = client.transaction().await?;
                    if tx
                        .query_opt(
                            sql,
                            &[
                                &ws,
                                &self.instance,
                                &self.name,
                                &self.owner,
                                &self.project,
                                &project,
                                &env,
                                &labels,
                            ],
                        )
                        .await?
                        .is_none()
                    {
                        return Ok(None);
                    }
                    let result = tx
                        .query_opt(LOOKUP, &[&ws, &self.instance, &self.name, &self.owner])
                        .await?;
                    tx.commit().await?;
                    Ok(result)
                })
            })
            .await
            .map_err(internal)?
            .ok_or_else(|| {
                ConnectError::not_found(format!("database {:?} not found", resource.name))
            })?;
        convert(&row, unified)
    }
}

impl AuthService {
    async fn database_updates(
        &self,
        ctx: &RequestContext,
        parent: Option<&str>,
        requests: &[UpdateDatabaseRequest],
        request: serde_json::Value,
    ) -> Result<Vec<Database>, ConnectError> {
        let started = Instant::now();
        let method = if parent.is_some() {
            BATCH_UPDATE
        } else {
            UPDATE
        };
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, claims) = self.authenticate_access(&token).await?;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let ws = &claims.workspace_id;
        if requests.is_empty() {
            return Err(ConnectError::internal(format!(
                "failed to check permission for method {method:?}, extra [], err: no resource found for IAM auth method"
            )));
        }
        let mut resources = Vec::new();
        for req in requests {
            if req.update_mask.paths.iter().any(|path| path == "project") {
                let name = &req.database.project;
                let [id] = resource_ids(name, ["projects"]).map_err(|e| {
                    ConnectError::invalid_argument(format!(
                        "failed to get projectID from {name:?}: {}",
                        e.message.unwrap_or_default()
                    ))
                })?;
                if id != "default" && id != format!("default-{ws}") {
                    resources.push(name.clone())
                }
            }
        }
        let mut targets = Vec::new();
        for req in requests {
            let target = Target::resolve(&db, ws, &req.database.name).await?;
            if let Some(t) = &target {
                let resource = format!("projects/{}", t.project);
                if !resources.contains(&resource) {
                    resources.push(resource)
                }
            } else {
                resources.push(String::new());
            }
            targets.push(target);
        }
        if let Err(e) = self
            .authorize_project_principal(ctx, method, PERMISSION, &resources, &user, &claims)
            .await
        {
            if e.code == connectrpc::ErrorCode::PermissionDenied
                && !resources.iter().any(String::is_empty)
            {
                return Err(permissions::denied_resources(
                    method, PERMISSION, &resources,
                ));
            }
            return Err(e);
        }
        let request = redact(request);
        let resource = parent.unwrap_or(&requests[0].database.name).to_owned();
        let result = async {
            let scope = if let Some(p) = parent {
                if resource_ids(p, ["projects"]).is_ok() {
                    return Err(ConnectError::invalid_argument(format!(
                        "invalid parent {p:?}"
                    )));
                }
                Parent::resolve(&db, ws, p).await?
            } else {
                Parent::default()
            };
            // Validate every target before applying the first patch. Each patch commits independently.
            for req in requests {
                let value = req
                    .database
                    .as_option()
                    .ok_or_else(|| ConnectError::invalid_argument("database must be set"))?;
                let (_, i, d) = parse(&value.name)?;
                if scope.instance.is_some_and(|id| id != i) {
                    return Err(ConnectError::invalid_argument(format!(
                        "database {d:?} does not belong to parent instance"
                    )));
                }
            }
            let unified = SessionPolicy::new(self.pool.clone(), self.license.clone())
                .with_deadline(ctx.deadline())
                .effective(ws, now_seconds())
                .await
                .unified_instances();
            let mut output = Vec::new();
            for (req, target) in requests.iter().zip(targets) {
                let target =
                    target.ok_or_else(|| ConnectError::invalid_argument("database must be set"))?;
                output.push(target.apply(&db, ws, req, unified).await?);
            }
            Ok(output)
        }
        .await;
        let data = result
            .as_ref()
            .map(|rows| {
                if parent.is_some() {
                    json!(BatchUpdateDatabasesResponse {
                        databases: rows.clone(),
                        ..Default::default()
                    })
                } else {
                    json!(rows[0])
                }
            })
            .map_err(Clone::clone);
        // Every distinct authorized project gets its own audit row, including failed moves.
        let mut seen = std::collections::HashSet::new();
        for scope in resources {
            let scope = if scope.is_empty() {
                format!("workspaces/{ws}")
            } else {
                scope
            };
            if seen.insert(scope.clone()) {
                ProjectAudit {
                    started,
                    method,
                    parent: scope,
                    resource: resource.clone(),
                    request: request.clone(),
                }
                .write(self, ctx, &user, claims.clone(), &data)
                .await;
            }
        }
        result
    }
    pub(crate) async fn update_database(
        &self,
        ctx: RequestContext,
        req: UpdateDatabaseRequest,
    ) -> ServiceResult<Database> {
        self.database_updates(&ctx, None, std::slice::from_ref(&req), json!(req))
            .await?
            .pop()
            .map(Response::new)
            .ok_or_else(|| ConnectError::internal("missing database"))
    }
    pub(crate) async fn batch_update_databases(
        &self,
        ctx: RequestContext,
        req: BatchUpdateDatabasesRequest,
    ) -> ServiceResult<BatchUpdateDatabasesResponse> {
        let databases = self
            .database_updates(&ctx, Some(&req.parent), &req.requests, json!(req))
            .await?;
        Ok(Response::new(BatchUpdateDatabasesResponse {
            databases,
            ..Default::default()
        }))
    }
}

// Mirror the SENSITIVE annotations on the pinned DataSource and nested messages.
// Restrict traversal to data sources so arbitrary label keys retain their meaning.
fn redact(mut request: serde_json::Value) -> serde_json::Value {
    fn remove(source: &mut serde_json::Value, path: &str, keys: &[&str]) {
        if let Some(fields) = source.pointer_mut(path).and_then(|v| v.as_object_mut()) {
            for key in keys {
                fields.remove(*key);
            }
        }
    }
    fn single(request: &mut serde_json::Value) {
        if let Some(sources) = request
            .pointer_mut("/database/instanceResource/dataSources")
            .and_then(|v| v.as_array_mut())
        {
            for source in sources {
                remove(
                    source,
                    "",
                    &[
                        "password",
                        "sslCa",
                        "sslCert",
                        "sslKey",
                        "sslCaPath",
                        "sslCertPath",
                        "sslKeyPath",
                        "sshPassword",
                        "sshPrivateKey",
                        "authenticationPrivateKey",
                        "authenticationPrivateKeyPassphrase",
                        "masterPassword",
                    ],
                );
                remove(
                    source,
                    "/externalSecret",
                    &["token", "vaultSslCa", "vaultSslCert", "vaultSslKey"],
                );
                remove(source, "/externalSecret/appRole", &["roleId", "secretId"]);
                remove(source, "/azureCredential", &["clientSecret"]);
                remove(
                    source,
                    "/awsCredential",
                    &[
                        "accessKeyId",
                        "secretAccessKey",
                        "sessionToken",
                        "roleArn",
                        "externalId",
                    ],
                );
                remove(source, "/gcpCredential", &["content"]);
                remove(source, "/saslConfig/krbConfig", &["keytab"]);
            }
        }
    }
    if let Some(items) = request.get_mut("requests").and_then(|v| v.as_array_mut()) {
        for item in items {
            single(item)
        }
    } else {
        single(&mut request)
    }
    request
}
