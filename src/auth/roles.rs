use super::{
    permissions::{self, ROLES},
    principal::PrincipalResolver,
    project_create::{ProjectAudit, valid_resource_id},
    service::AuthService,
    session_policy::{SessionPolicy, now_seconds},
    validation,
    wire::bytebase::v1::{
        CreateRoleRequest, DeleteRoleRequest, GetRoleRequest, ListRolesRequest, ListRolesResponse,
        Role, UpdateRoleRequest, role::Type,
    },
};
use crate::store::{metadata_json, request::RequestDb};
use buffa_types::google::protobuf::Empty;
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::{Value, json};
use std::{collections::HashSet, sync::LazyLock, time::Instant};

pub(super) const LIST: &str = "/bytebase.v1.RoleService/ListRoles";
pub(super) const GET: &str = "/bytebase.v1.RoleService/GetRole";
pub(super) const CREATE: &str = "/bytebase.v1.RoleService/CreateRole";
pub(super) const UPDATE: &str = "/bytebase.v1.RoleService/UpdateRole";
pub(super) const DELETE: &str = "/bytebase.v1.RoleService/DeleteRole";

static PERMISSIONS: LazyLock<HashSet<String>> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../resources/permissions.json"))
        .expect("pinned permissions")
});
#[derive(serde::Deserialize)]
struct Builtin {
    id: String,
    title: String,
    description: String,
}

static BUILTINS: LazyLock<Vec<Role>> = LazyLock::new(|| {
    let catalog: Vec<Builtin> =
        serde_json::from_str(include_str!("../../resources/role-catalog.json"))
            .expect("pinned roles");
    catalog
        .into_iter()
        .map(|item| {
            let mut permissions: Vec<_> = ROLES[&item.id].iter().cloned().collect();
            permissions.sort_unstable();
            Role {
                name: format!("roles/{}", item.id),
                title: item.title,
                description: item.description,
                permissions,
                r#type: Type::BUILT_IN.into(),
                ..Default::default()
            }
        })
        .collect()
});

fn role_id(name: &str) -> Result<&str, ConnectError> {
    if name.split('/').count() != 2 {
        return Err(ConnectError::invalid_argument(format!(
            "invalid request {name:?}"
        )));
    }
    name.strip_prefix("roles/")
        .filter(|id| !id.is_empty())
        .ok_or_else(|| {
            ConnectError::invalid_argument(format!("invalid prefix \"roles/\" in request {name:?}"))
        })
}

fn custom(row: &tokio_postgres::Row) -> Result<Role, ConnectError> {
    let raw = metadata_json::decode("bytebase.store.RolePermissions", row.get(3))
        .and_then(serde_json::to_value)
        .map_err(|e| ConnectError::internal(e.to_string()))?;
    let mut permissions: Vec<_> = raw["permissions"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect();
    permissions.sort_unstable();
    permissions.dedup();
    Ok(Role {
        name: format!("roles/{}", row.get::<_, &str>(0)),
        title: row.get(1),
        description: row.get(2),
        permissions,
        r#type: Type::CUSTOM.into(),
        ..Default::default()
    })
}

async fn fetch(db: &RequestDb, ws: &str, id: Option<&str>) -> Result<Vec<Role>, ConnectError> {
    if let Some(id) = id
        && let Some(role) = BUILTINS
            .iter()
            .find(|r| r.name.strip_prefix("roles/") == Some(id))
    {
        return Ok(vec![role.clone()]);
    }
    let action = if id.is_some() {
        "get role"
    } else {
        "list roles"
    };
    let rows=db.query("SELECT resource_id,name,description,permissions::text FROM role WHERE workspace=$1 AND ($2::text IS NULL OR resource_id=$2)".into(),vec![Box::new(ws.to_owned()),Box::new(id.map(str::to_owned))]).await
        .map_err(|e|ConnectError::internal(format!("failed to {action}: {e}")))?;
    let mut roles = rows.iter().map(custom).collect::<Result<Vec<_>, _>>()?;
    if id.is_none() {
        roles.extend_from_slice(&BUILTINS);
    }
    Ok(roles)
}

fn permission_json(role: &Role) -> Result<String, ConnectError> {
    let invalid: Vec<_> = role
        .permissions
        .iter()
        .filter(|p| !PERMISSIONS.contains(*p))
        .cloned()
        .collect();
    if !invalid.is_empty() {
        return Err(ConnectError::invalid_argument(format!(
            "invalid permissions: [{}]",
            invalid.join(" ")
        )));
    }
    if role.permissions.is_empty() {
        return Ok("{}".into());
    }
    let mut values = role.permissions.clone();
    values.sort_unstable();
    values.dedup();
    Ok(json!({"permissions":values}).to_string())
}

async fn insert(db: &RequestDb, ws: &str, id: &str, role: &Role) -> Result<Role, ConnectError> {
    if ROLES.contains_key(id) {
        return Err(ConnectError::invalid_argument(format!(
            "role {id} is a built-in role"
        )));
    }
    if !valid_resource_id(id) {
        return Err(ConnectError::invalid_argument(format!(
            "invalid resource ID {id:?}"
        )));
    }
    let perms = permission_json(role)?;
    let rows = db
.query(
"INSERT INTO role(workspace,resource_id,name,description,permissions)
        VALUES ($1,$2,$3,$4,$5::text::jsonb) RETURNING resource_id,name,description,permissions::text".into(),
        vec![
            Box::new(ws.to_owned()),Box::new(id.to_owned()),Box::new(role.title.clone()),
            Box::new(role.description.clone()),Box::new(perms)
        ],
        )
        .await
        .map_err(|e|{
            if e.to_string().contains("duplicate key"){ConnectError::already_exists(format!("role ID {id:?} already exists"))}
            else{ConnectError::internal(format!("failed to create role: {e}"))}
        })?;
    custom(&rows[0])
}

async fn patch(db: &RequestDb, ws: &str, req: &UpdateRoleRequest) -> Result<Role, ConnectError> {
    let mask = req
        .update_mask
        .as_option()
        .ok_or_else(|| ConnectError::invalid_argument("update_mask must be set"))?;
    let role = req
        .role
        .as_option()
        .ok_or_else(|| ConnectError::invalid_argument("role is required"))?;
    let id = role_id(&role.name)?;
    if ROLES.contains_key(id) {
        return Err(ConnectError::invalid_argument(format!(
            "cannot change the build-in role {}",
            role.name
        )));
    }
    if fetch(db, ws, Some(id)).await?.is_empty() {
        if req.allow_missing {
            return insert(db, ws, id, role).await;
        }
        return Err(ConnectError::not_found(format!("role not found: {id}")));
    }
    let (mut title, mut description, mut permissions) = (None, None, None);
    for path in &mask.paths {
        match path.as_str() {
            "title" => title = Some(role.title.clone()),
            "description" => description = Some(role.description.clone()),
            "permissions" => permissions = Some(permission_json(role)?),
            _ => {
                return Err(ConnectError::invalid_argument(format!(
                    "invalid update mask path: {path}"
                )));
            }
        }
    }
    if mask.paths.is_empty() {
        return Err(ConnectError::internal(
            "failed to update role: no fields to update",
        ));
    }
    let rows = db
        .query(
            "UPDATE role SET name=COALESCE($3,name),description=COALESCE($4,description),
        permissions=COALESCE($5::text::jsonb,permissions) WHERE workspace=$1 AND resource_id=$2
        RETURNING resource_id,name,description,permissions::text"
                .into(),
            vec![
                Box::new(ws.to_owned()),
                Box::new(id.to_owned()),
                Box::new(title),
                Box::new(description),
                Box::new(permissions),
            ],
        )
        .await
        .map_err(|e| ConnectError::internal(format!("failed to update role: {e}")))?;
    custom(rows.first().ok_or_else(|| {
        ConnectError::internal("failed to update role: sql: no rows in result set")
    })?)
}

async fn remove(db: &RequestDb, ws: &str, name: &str) -> Result<Empty, ConnectError> {
    let id = role_id(name)?;
    if ROLES.contains_key(id) {
        return Err(ConnectError::invalid_argument(format!(
            "cannot delete the build-in role {name}"
        )));
    }
    if fetch(db, ws, Some(id)).await?.is_empty() {
        return Err(ConnectError::not_found(format!("role not found: {id}")));
    }
    let uses = db
.query(
"SELECT resource,resource_type FROM policy CROSS JOIN LATERAL jsonb_array_elements(payload->'bindings') AS binding
        WHERE type='IAM' AND workspace=$1 AND COALESCE(jsonb_array_length(binding->'members'),0)>0 AND binding->>'role'=$2 GROUP BY resource,resource_type LIMIT 10".into(),
        vec![Box::new(ws.to_owned()),Box::new(name.to_owned())],
)
.await
.map_err(|e|ConnectError::internal(format!("failed to check if the role is used: {e}")))?;
    if !uses.is_empty() {
        let names: Vec<_> = uses
            .iter()
            .filter_map(|r| {
                let name = r.get::<_, &str>(0);
                if !name.is_empty() {
                    Some(name)
                } else {
                    (r.get::<_, &str>(1) == "WORKSPACE").then_some("workspace")
                }
            })
            .collect();
        return Err(ConnectError::failed_precondition(format!(
            "cannot delete because role {name} is used by resources: {}",
            names.join(",")
        )));
    }
    db.query(
        "DELETE FROM role WHERE workspace=$1 AND resource_id=$2".into(),
        vec![Box::new(ws.to_owned()), Box::new(id.to_owned())],
    )
    .await
    .map_err(|e| ConnectError::internal(format!("failed to delete role: {e}")))?;
    Ok(Empty::default())
}

impl AuthService {
    pub(super) async fn list_roles(
        &self,
        ctx: RequestContext,
        _: ListRolesRequest,
    ) -> ServiceResult<ListRolesResponse> {
        let access = self
            .authorize_projects(&ctx, LIST, "bb.roles.list", &[])
            .await?;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let roles = fetch(&db, &access.claims.workspace_id, None).await?;
        Ok(Response::new(ListRolesResponse {
            roles,
            ..Default::default()
        }))
    }

    pub(super) async fn get_role(
        &self,
        ctx: RequestContext,
        req: GetRoleRequest,
    ) -> ServiceResult<Role> {
        let access = self
            .authorize_projects(&ctx, GET, "bb.roles.get", &[])
            .await?;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let id = role_id(&req.name)?;
        fetch(&db, &access.claims.workspace_id, Some(id))
            .await?
            .pop()
            .map(Response::new)
            .ok_or_else(|| ConnectError::not_found(format!("role not found: {id}")))
    }

    async fn custom_roles_enabled(
        &self,
        ws: &str,
        ctx: &RequestContext,
    ) -> Result<(), ConnectError> {
        let plan = SessionPolicy::new(self.pool.clone(), self.license.clone())
            .with_deadline(ctx.deadline())
            .effective(ws, now_seconds())
            .await;
        if !plan.feature_enabled("FEATURE_CUSTOM_ROLES") {
            return Err(ConnectError::permission_denied(
                "feature FEATURE_CUSTOM_ROLES is a ENTERPRISE feature, please upgrade to access it",
            ));
        }
        Ok(())
    }

    pub(super) async fn create_role(
        &self,
        ctx: RequestContext,
        req: CreateRoleRequest,
    ) -> ServiceResult<Role> {
        validation::role("bytebase.v1.CreateRoleRequest", req.role.as_option())?;
        let started = Instant::now();
        let access = self
            .authorize_projects(&ctx, CREATE, "bb.roles.create", &[])
            .await?;
        let ws = &access.claims.workspace_id;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let outcome = async {
            self.custom_roles_enabled(ws, &ctx).await?;
            let role = req
                .role
                .as_option()
                .ok_or_else(|| ConnectError::invalid_argument("role is required"))?;
            insert(&db, ws, &req.role_id, role).await
        }
        .await;
        ProjectAudit {
            started,
            method: CREATE,
            parent: format!("workspaces/{ws}"),
            resource: String::new(),
            request: json!(req),
        }
        .write(self, &ctx, &access.user, access.claims, &outcome)
        .await;
        outcome.map(Response::new)
    }

    pub(super) async fn update_role(
        &self,
        ctx: RequestContext,
        req: UpdateRoleRequest,
    ) -> ServiceResult<Role> {
        validation::role("bytebase.v1.UpdateRoleRequest", req.role.as_option())?;
        let started = Instant::now();
        let access = self
            .authorize_projects(&ctx, UPDATE, "bb.roles.update", &[])
            .await?;
        let ws = &access.claims.workspace_id;
        if req.allow_missing
            && !PrincipalResolver::new(self.pool.clone())
                .check_workspace_permission(ws, &access.user, self.saas, "bb.roles.create")
                .await
                .map_err(|e| {
                    ConnectError::internal(format!(
                        "failed to check create permission \"bb.roles.create\", extra [], err: {e}"
                    ))
                })?
        {
            return Err(permissions::denied_detail(
                ConnectError::permission_denied(
                    "permission denied: allow_missing=true requires both bb.roles.update and bb.roles.create, extra []",
                ),
                UPDATE,
                &["bb.roles.update", "bb.roles.create"],
                &[],
            ));
        }
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let outcome = async {
            self.custom_roles_enabled(ws, &ctx).await?;
            patch(&db, ws, &req).await
        }
        .await;
        ProjectAudit {
            started,
            method: UPDATE,
            parent: format!("workspaces/{ws}"),
            resource: req
                .role
                .as_option()
                .map(|r| r.name.clone())
                .unwrap_or_default(),
            request: json!(req),
        }
        .write(self, &ctx, &access.user, access.claims, &outcome)
        .await;
        outcome.map(Response::new)
    }

    pub(super) async fn delete_role(
        &self,
        ctx: RequestContext,
        req: DeleteRoleRequest,
    ) -> ServiceResult<Empty> {
        let started = Instant::now();
        let access = self
            .authorize_projects(&ctx, DELETE, "bb.roles.delete", &[])
            .await?;
        let ws = &access.claims.workspace_id;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let outcome = remove(&db, ws, &req.name).await;
        ProjectAudit {
            started,
            method: DELETE,
            parent: format!("workspaces/{ws}"),
            resource: req.name.clone(),
            request: json!(req),
        }
        .write(self, &ctx, &access.user, access.claims, &outcome)
        .await;
        outcome.map(Response::new)
    }
}
