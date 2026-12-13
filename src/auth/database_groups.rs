use super::{
    project_create::{ProjectAudit, valid_resource_id},
    projects::{ResolvedProjects, iam::on_cel_stack, resource_ids},
    service::AuthService,
    session_policy::{SessionPolicy, now_seconds},
    wire::bytebase::v1::{
        CreateDatabaseGroupRequest, DatabaseGroup, DeleteDatabaseGroupRequest,
        GetDatabaseGroupRequest, ListDatabaseGroupsRequest, ListDatabaseGroupsResponse,
        UpdateDatabaseGroupRequest,
    },
};
use crate::store::request::RequestDb;
use buffa_types::google::protobuf::Empty;
use bytebase_cel::{CelType, Env, MapActivation, Value as Cel, ext};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::LazyLock, time::Instant};

pub(super) const GET: &str = "/bytebase.v1.DatabaseGroupService/GetDatabaseGroup";
pub(super) const LIST: &str = "/bytebase.v1.DatabaseGroupService/ListDatabaseGroups";
pub(super) const CREATE: &str = "/bytebase.v1.DatabaseGroupService/CreateDatabaseGroup";
pub(super) const UPDATE: &str = "/bytebase.v1.DatabaseGroupService/UpdateDatabaseGroup";
pub(super) const DELETE: &str = "/bytebase.v1.DatabaseGroupService/DeleteDatabaseGroup";

const PLAN_ERROR: &str =
    "feature FEATURE_DATABASE_GROUPS is a TEAM feature, please upgrade to access it";
const DATABASES: &str = "SELECT i.project,d.instance,d.name,COALESCE(d.environment,i.environment,''),d.metadata->>'labels'
        FROM db d JOIN instance i ON i.resource_id=d.instance
        WHERE i.workspace=$1 AND d.project=$2 AND NOT d.deleted AND NOT i.deleted
        ORDER BY d.instance,d.name";

const REMOVE_GROUP: &str =
    "DELETE FROM db_group WHERE project=$1 AND resource_id=$2 RETURNING resource_id";

const INSERT_GROUP: &str = "INSERT INTO db_group(project,resource_id,name,expression) VALUES($1,$2,$3,$4::text::jsonb) RETURNING resource_id";

const PATCH_GROUP: &str =
    "UPDATE db_group SET name=COALESCE($3,name),expression=COALESCE($4::text::jsonb,expression)
                    WHERE project=$1 AND resource_id=$2 RETURNING name,expression::text";

static ENV: LazyLock<Env> = LazyLock::new(|| {
    Env::with_standard_library()
        .with_extension(ext::string_extension())
        .with_variable("resource.environment_id", CelType::String)
        .with_variable("resource.instance_id", CelType::String)
        .with_variable("resource.database_name", CelType::String)
        .with_variable(
            "resource.database_labels",
            CelType::map(CelType::String, CelType::String),
        )
});

fn internal(e: impl std::fmt::Display) -> ConnectError {
    ConnectError::internal(e.to_string())
}

struct Group {
    id: String,
    title: String,
    expr: Value,
}
struct Database {
    name: String,
    activation: MapActivation,
}

async fn databases(db: &RequestDb, ws: &str, project: &str) -> Result<Vec<Database>, ConnectError> {
    let rows = db
        .query(
            DATABASES.into(),
            vec![Box::new(ws.to_owned()), Box::new(project.to_owned())],
        )
        .await
        .map_err(internal)?;
    rows.into_iter()
        .map(|r| {
            let prefix = r
                .get::<_, Option<&str>>(0)
                .map(|id| format!("projects/{id}/"))
                .unwrap_or_default();
            let instance: String = r.get(1);
            let database: String = r.get(2);
            let name = format!("{prefix}instances/{instance}/databases/{database}");
            let labels: BTreeMap<String, String> =
                serde_json::from_str(r.get::<_, Option<&str>>(4).unwrap_or("{}"))
                    .map_err(internal)?;
            let mut activation = MapActivation::new();
            activation.insert("resource.database_name", Cel::from(database));
            activation.insert("resource.instance_id", Cel::from(instance));
            activation.insert("resource.environment_id", Cel::from(r.get::<_, String>(3)));
            activation.insert("resource.database_labels", Cel::map(labels));
            Ok(Database { name, activation })
        })
        .collect()
}

impl Group {
    async fn load(
        db: &RequestDb,
        project: &str,
        key: Option<&str>,
    ) -> Result<Vec<Self>, ConnectError> {
        let rows = db
            .query(
                "SELECT resource_id,name,expression::text FROM db_group
            WHERE project=$1 AND ($2::text IS NULL OR resource_id=$2) ORDER BY resource_id"
                    .into(),
                vec![
                    Box::new(project.to_owned()),
                    Box::new(key.map(str::to_owned)),
                ],
            )
            .await
            .map_err(internal)?;
        rows.into_iter()
            .map(|r| {
                Ok(Self {
                    id: r.get(0),
                    title: r.get(1),
                    expr: serde_json::from_str(r.get(2)).map_err(internal)?,
                })
            })
            .collect()
    }
    fn render(self, project: &str, databases: &[Database]) -> Result<DatabaseGroup, ConnectError> {
        let name = format!("projects/{project}/databaseGroups/{}", self.id);
        let mut matches = Vec::new();
        if !databases.is_empty() {
            let error = |e: String| {
                internal(format!(
                    "failed to get matched databases for group {name} with error: {e}"
                ))
            };
            let expression = self.expr["expression"].as_str().unwrap_or_default();
            let ast = ENV.compile(expression).map_err(|e| error(e.to_string()))?;
            let program = ENV.program(&ast).map_err(|e| error(e.to_string()))?;
            for database in databases {
                match program.eval(&database.activation) {
                    Cel::Bool(true) => matches.push(json!({"name":database.name})),
                    Cel::Bool(false) => {}
                    Cel::Error(e) => return Err(error(format!("internal: {e}"))),
                    _ => return Err(error("internal: expect bool result".into())),
                }
            }
        }
        serde_json::from_value(json!({"name":name,"title":self.title,"databaseExpr":self.expr,"matchedDatabases":matches})).map_err(internal)
    }
}

fn missing(id: &str) -> ConnectError {
    ConnectError::not_found(format!("database group {id:?} not found"))
}
impl AuthService {
    async fn database_group_access(
        &self,
        ctx: &RequestContext,
        method: &'static str,
        name: &str,
    ) -> Result<ResolvedProjects, ConnectError> {
        let permission = match method {
            LIST => "bb.databaseGroups.list",
            GET => "bb.databaseGroups.get",
            CREATE => "bb.databaseGroups.create",
            UPDATE => "bb.databaseGroups.update",
            DELETE => "bb.databaseGroups.delete",
            _ => return Err(internal("invalid database group method")),
        };
        let resolved = self
            .authorize_projects(ctx, method, permission, &[name.to_owned()])
            .await?;
        if resolved.rows.is_empty() {
            return Err(ConnectError::not_found(r#"project "-" not found"#));
        }
        Ok(resolved)
    }
    pub(super) async fn list_database_groups(
        &self,
        ctx: RequestContext,
        req: ListDatabaseGroupsRequest,
    ) -> ServiceResult<ListDatabaseGroupsResponse> {
        let access = self.database_group_access(&ctx, LIST, &req.parent).await?;
        let [project] = resource_ids(&req.parent, ["projects"])?;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let groups = Group::load(&db, project, None).await?;
        let databases = if req.view
            == buffa::EnumValue::Known(super::wire::bytebase::v1::DatabaseGroupView::Full)
        {
            databases(&db, &access.claims.workspace_id, project).await?
        } else {
            vec![]
        };
        let project = project.to_owned();
        let database_groups = on_cel_stack(move || {
            groups
                .into_iter()
                .map(|group| {
                    let id = group.id.clone();
                    group.render(&project, &databases).map_err(|e| {
                        internal(format!(
                            "failed to convert database group {id:?}: internal: {}",
                            e.message.unwrap_or_default()
                        ))
                    })
                })
                .collect()
        })
        .await?;
        Ok(Response::new(ListDatabaseGroupsResponse {
            database_groups,
            ..Default::default()
        }))
    }
    pub(super) async fn get_database_group(
        &self,
        ctx: RequestContext,
        req: GetDatabaseGroupRequest,
    ) -> ServiceResult<DatabaseGroup> {
        let access = self.database_group_access(&ctx, GET, &req.name).await?;
        let [project, key] = resource_ids(&req.name, ["projects", "databaseGroups"])?;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let full =
            req.view == buffa::EnumValue::Known(super::wire::bytebase::v1::DatabaseGroupView::Full);
        load_group(&db, &access.claims.workspace_id, project, key, full)
            .await
            .map(Response::new)
    }
}

// Callers resolve project scope and permissions before expanding the group.
// The API and plan checks must evaluate the same set of active databases.
pub(super) async fn load_group(
    db: &RequestDb,
    ws: &str,
    project: &str,
    key: &str,
    full: bool,
) -> Result<DatabaseGroup, ConnectError> {
    let group = Group::load(db, project, Some(key))
        .await?
        .pop()
        .ok_or_else(|| missing(key))?;
    let databases = if full {
        databases(db, ws, project).await?
    } else {
        vec![]
    };
    let project = project.to_owned();
    on_cel_stack(move || group.render(&project, &databases)).await
}

async fn validate_expression(expr: &Value, create: bool) -> Result<(), ConnectError> {
    let input = expr["expression"].as_str().unwrap_or_default().to_owned();
    if input.is_empty() {
        return Err(ConnectError::invalid_argument(if create {
            "database group database expression is required"
        } else {
            "database group expr is required"
        }));
    }
    on_cel_stack(move || {
        let invalid = |e: String| {
            ConnectError::invalid_argument(format!("invalid database group expression: {e}"))
        };
        if input.chars().take(1_048_577).count() > 1_048_576 {
            return Err(invalid("expression exceeds source code point limit".into()));
        }
        let ast = ENV.compile(&input).map_err(|e| invalid(e.to_string()))?;
        ENV.program(&ast).map_err(|e| invalid(e.to_string()))?;
        Ok(())
    })
    .await
}
fn title(value: &Value) -> Result<String, ConnectError> {
    value["title"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| {
            ConnectError::invalid_argument("database group database placeholder is required")
        })
}
fn archived(project: &str) -> ConnectError {
    ConnectError::not_found(format!("project {project:?} has been deleted"))
}

impl AuthService {
    pub(super) async fn delete_database_group(
        &self,
        ctx: RequestContext,
        req: DeleteDatabaseGroupRequest,
    ) -> ServiceResult<Empty> {
        let started = Instant::now();
        let access = self.database_group_access(&ctx, DELETE, &req.name).await?;
        let [project, key] = resource_ids(&req.name, ["projects", "databaseGroups"])?;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let result = async {
            if access.rows[0].deleted {
                return Err(archived(project));
            }
            let rows = db
                .query(
                    REMOVE_GROUP.into(),
                    vec![Box::new(project.to_owned()), Box::new(key.to_owned())],
                )
                .await
                .map_err(internal)?;
            if rows.is_empty() {
                return Err(missing(key));
            }
            Ok(Empty::default())
        }
        .await;
        ProjectAudit {
            started,
            method: DELETE,
            parent: format!("projects/{project}"),
            resource: req.name.clone(),
            request: json!(req),
        }
        .write(self, &ctx, &access.user, access.claims, &result)
        .await;
        result.map(Response::new)
    }

    pub(super) async fn create_database_group(
        &self,
        ctx: RequestContext,
        req: CreateDatabaseGroupRequest,
    ) -> ServiceResult<DatabaseGroup> {
        self.write_database_group(ctx, CREATE, req.parent.clone(), json!(req), None)
            .await
    }
    pub(super) async fn update_database_group(
        &self,
        ctx: RequestContext,
        req: UpdateDatabaseGroupRequest,
    ) -> ServiceResult<DatabaseGroup> {
        let request = serde_json::to_value(&req).unwrap_or_else(|_| {
            json!({
                "_bytebase":"payload could not be encoded",
                "databaseGroup":req.database_group.as_option(),
                "allowMissing":req.allow_missing
            })
        });
        self.write_database_group(
            ctx,
            UPDATE,
            req.database_group.name.clone(),
            request,
            req.update_mask.as_option().map(|m| m.paths.as_slice()),
        )
        .await
    }

    async fn write_database_group(
        &self,
        ctx: RequestContext,
        method: &'static str,
        name: String,
        mut request: Value,
        paths: Option<&[String]>,
    ) -> ServiceResult<DatabaseGroup> {
        let started = Instant::now();
        let access = self.database_group_access(&ctx, method, &name).await?;
        let (project, id) = if method == CREATE {
            let [project] = resource_ids(&name, ["projects"])?;
            (
                project,
                request["databaseGroupId"].as_str().unwrap_or_default(),
            )
        } else {
            let [project, id] = resource_ids(&name, ["projects", "databaseGroups"])?;
            if request["allowMissing"] == true {
                self.authorize_project_principal(
                    &ctx,
                    UPDATE,
                    "bb.databaseGroups.create",
                    std::slice::from_ref(&name),
                    &access.user,
                    &access.claims,
                )
                .await?;
            }
            (project, id)
        };
        let parent = format!("projects/{project}");
        let preview = request["validateOnly"] == true;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let ws = &access.claims.workspace_id;
        let result = async {
            let plan = SessionPolicy::new(self.pool.clone(), self.license.clone())
                .with_deadline(ctx.deadline())
                .effective(ws, now_seconds())
                .await;
            if !plan.feature_enabled("FEATURE_DATABASE_GROUPS") {
                return Err(ConnectError::permission_denied(PLAN_ERROR));
            }
            if access.rows[0].deleted {
                return Err(archived(if method == CREATE { &parent } else { project }));
            }
            let mut create = method == CREATE;
            if !create && Group::load(&db, project, Some(id)).await?.is_empty() {
                if request["allowMissing"] != true {
                    return Err(missing(id));
                }
                create = true;
            }
            let input = &request["databaseGroup"];
            let group = if create {
                if !valid_resource_id(id) {
                    return Err(ConnectError::invalid_argument(format!(
                        "invalid database group id {id:?}"
                    )));
                }
                let title = title(input)?;
                let expr = input["databaseExpr"].clone();
                validate_expression(&expr, true).await?;
                if !preview {
                    db.query(
                        INSERT_GROUP.into(),
                        vec![
                            Box::new(project.to_owned()),
                            Box::new(id.to_owned()),
                            Box::new(title.clone()),
                            Box::new(expr.to_string()),
                        ],
                    )
                    .await
                    .map_err(|e| internal(format!("failed to execute: {e}")))?;
                }
                Group {
                    id: id.to_owned(),
                    title,
                    expr,
                }
            } else {
                let paths = paths.ok_or_else(|| internal("internal error"))?;
                if paths.is_empty() {
                    return Err(internal("no fields to update"));
                }
                let mut new_title = None;
                let mut new_expr = None;
                for path in paths {
                    match path.as_str() {
                        "title" => new_title = Some(title(input)?),
                        "database_expr" => {
                            validate_expression(&input["databaseExpr"], false).await?;
                            new_expr = Some(input["databaseExpr"].to_string())
                        }
                        _ => {
                            return Err(ConnectError::invalid_argument(format!(
                                "unsupported path: {path:?}"
                            )));
                        }
                    }
                }
                let rows = db
                    .query(
                        PATCH_GROUP.into(),
                        vec![
                            Box::new(project.to_owned()),
                            Box::new(id.to_owned()),
                            Box::new(new_title),
                            Box::new(new_expr),
                        ],
                    )
                    .await
                    .map_err(internal)?;
                let row = rows.first().ok_or_else(|| missing(id))?;
                Group {
                    id: id.to_owned(),
                    title: row.get(0),
                    expr: serde_json::from_str(row.get(1)).map_err(internal)?,
                }
            };
            let databases = databases(&db, ws, project).await?;
            let project = project.to_owned();
            on_cel_stack(move || group.render(&project, &databases)).await
        }
        .await;
        if !preview
            && !result
                .as_ref()
                .is_err_and(|e| e.message.as_deref() == Some("internal error"))
        {
            if let Some(marker) = request.get("_bytebase") {
                request = json!({"_bytebase":marker})
            }
            ProjectAudit {
                started,
                method,
                parent,
                resource: name,
                request,
            }
            .write(self, &ctx, &access.user, access.claims, &result)
            .await;
        }
        result.map(Response::new)
    }
}
