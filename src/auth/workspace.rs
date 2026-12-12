use super::{
    headers,
    service::AuthService,
    wire::bytebase::v1::{
        GetWorkspaceRequest, ListWorkspacesRequest, ListWorkspacesResponse, Workspace,
    },
};
use crate::store::workspaces::{Workspace as Row, WorkspaceStore};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};

pub(super) const GET: &str = "/bytebase.v1.WorkspaceService/GetWorkspace";
pub(super) const LIST: &str = "/bytebase.v1.WorkspaceService/ListWorkspaces";

fn public(row: Row) -> Workspace {
    let field = |name: &str| {
        row.payload
            .get_field_by_name(name)
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default()
    };
    Workspace {
        name: format!("workspaces/{}", row.resource_id),
        title: field("title"),
        logo: field("logo"),
        ..Default::default()
    }
}

fn workspace_id(name: &str) -> Result<&str, ConnectError> {
    parse_workspace_name(name)
        .map_err(|e| ConnectError::invalid_argument(format!("invalid workspace name: {e}")))
}
fn parse_workspace_name(name: &str) -> Result<&str, String> {
    if name.split('/').count() != 2 {
        return Err(format!("invalid request {name:?}"));
    }
    name.strip_prefix("workspaces/")
        .filter(|id| !id.is_empty())
        .ok_or_else(|| format!(r#"invalid prefix "workspaces/" in request {name:?}"#))
}

mod billing;
mod delete;
mod invite;
mod leave;
pub(super) const DELETE: &str = "/bytebase.v1.WorkspaceService/DeleteWorkspace";
pub(super) const LEAVE: &str = "/bytebase.v1.WorkspaceService/LeaveWorkspace";
mod rotate;
pub(super) const ROTATE: &str = "/bytebase.v1.WorkspaceService/RotateDirectorySyncToken";

impl AuthService {
    pub(super) async fn get_workspace(
        &self,
        ctx: RequestContext,
        req: GetWorkspaceRequest,
    ) -> ServiceResult<Workspace> {
        let caller = self.optional_caller(ctx.headers()).await?;
        let store = WorkspaceStore::new(self.pool.clone());
        let current = req.name == "workspaces/-";
        let id = if current {
            caller
                .as_ref()
                .map(|c| c.workspace.as_str())
                .unwrap_or_default()
        } else {
            workspace_id(&req.name)?
        };
        if self.saas {
            if current && id.is_empty() {
                return Ok(Response::new(Workspace::default()));
            }
            if !current {
                let caller = caller
                    .as_ref()
                    .ok_or_else(|| ConnectError::unauthenticated("authentication required"))?;
                let rows = store
                    .list_until(Some(id), &caller.email, false, ctx.deadline())
                    .await
                    .map_err(|e| {
                        ConnectError::internal(format!(
                            "failed to verify workspace membership: {e}"
                        ))
                    })?;
                if rows.is_empty() {
                    return Err(ConnectError::unauthenticated(
                        "failed to verify workspace membership",
                    ));
                }
            }
        }
        let requested = (!id.is_empty()).then_some(id);
        let row = store
            .active_until(requested, ctx.deadline())
            .await
            .map_err(|e| {
                ConnectError::internal(if requested.is_none() {
                    e
                } else {
                    format!("failed to get workspace: {e}")
                })
            })?;
        match row {
            Some(row) => Ok(Response::new(public(row))),
            None if requested.is_none() => Ok(Response::new(Workspace::default())),
            None => Err(ConnectError::not_found(format!(
                "workspace {:?} not found",
                req.name
            ))),
        }
    }
    pub(super) async fn list_workspaces(
        &self,
        ctx: RequestContext,
        _: ListWorkspacesRequest,
    ) -> ServiceResult<ListWorkspacesResponse> {
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, _) = self.authenticate_access(&token).await?;
        let rows = WorkspaceStore::new(self.pool.clone())
            .list_until(None, &user.email, !self.saas, ctx.deadline())
            .await
            .map_err(|e| ConnectError::internal(format!("failed to find workspaces: {e}")))?;
        Ok(Response::new(ListWorkspacesResponse {
            workspaces: rows.into_iter().map(public).collect(),
            ..Default::default()
        }))
    }
}

use super::{
    project_create::ProjectAudit,
    session_policy::{SessionPolicy, now_seconds},
    wire::bytebase::v1::{GetIamPolicyRequest, IamPolicy, UpdateWorkspaceRequest},
};
use crate::store::request::RequestDb;
use serde_json::json;

pub(super) const SET_IAM: &str = "/bytebase.v1.WorkspaceService/SetIamPolicy";
pub(super) const IAM: &str = "/bytebase.v1.WorkspaceService/GetIamPolicy";
pub(super) const UPDATE: &str = "/bytebase.v1.WorkspaceService/UpdateWorkspace";

impl AuthService {
    pub(super) async fn workspace_iam(
        &self,
        ctx: RequestContext,
        req: GetIamPolicyRequest,
    ) -> ServiceResult<IamPolicy> {
        let access = self
            .authorize_projects(&ctx, IAM, "bb.workspaces.getIamPolicy", &[req.resource])
            .await?;
        let ws = access.claims.workspace_id;
        let resource = format!("workspaces/{ws}");
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        self.read_iam(&db, ws, resource, "WORKSPACE").await
    }
    pub(super) async fn update_workspace(
        &self,
        ctx: RequestContext,
        req: UpdateWorkspaceRequest,
    ) -> ServiceResult<Workspace> {
        let started = std::time::Instant::now();
        let access = self
            .authorize_projects(&ctx, UPDATE, "bb.workspaces.update", &[])
            .await?;
        let ws = &access.claims.workspace_id;
        let outcome = self.apply_workspace(&ctx, ws, &req).await;
        let request = serde_json::to_value(req)
            .unwrap_or_else(|_| json!({"_bytebase":"payload could not be encoded"}));
        ProjectAudit {
            started,
            method: UPDATE,
            parent: format!("workspaces/{ws}"),
            resource: String::new(),
            request,
        }
        .write(self, &ctx, &access.user, access.claims, &outcome)
        .await;
        outcome.map(Response::new)
    }

    async fn apply_workspace(
        &self,
        ctx: &RequestContext,
        ws: &str,
        req: &UpdateWorkspaceRequest,
    ) -> Result<Workspace, ConnectError> {
        let workspace = req
            .workspace
            .as_option()
            .ok_or_else(|| ConnectError::invalid_argument("workspace is required"))?;
        let mask = req
            .update_mask
            .as_option()
            .ok_or_else(|| ConnectError::invalid_argument("update_mask must be set"))?;
        if mask.paths.is_empty() {
            return Err(ConnectError::invalid_argument("update_mask is required"));
        }
        let mut patch = json!({});
        for path in &mask.paths {
            match path.as_str() {
                "title" => {
                    if workspace.title.is_empty() {
                        return Err(ConnectError::invalid_argument("title cannot be empty"));
                    }
                    patch["title"] = json!(workspace.title);
                }
                "logo" => {
                    let plan = SessionPolicy::new(self.pool.clone(), self.license.clone())
                        .with_deadline(ctx.deadline())
                        .effective(ws, now_seconds())
                        .await;
                    if !plan.feature_enabled("FEATURE_CUSTOM_LOGO") {
                        return Err(ConnectError::permission_denied(
                            "feature FEATURE_CUSTOM_LOGO is a ENTERPRISE feature, please upgrade to access it",
                        ));
                    }
                    patch["logo"] = json!(workspace.logo);
                }
                _ => {
                    return Err(ConnectError::invalid_argument(format!(
                        "unsupported field: {path:?}"
                    )));
                }
            }
        }
        // The caller's authenticated workspace is the only write target.
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        db.query("UPDATE workspace SET payload=payload || $1::text::jsonb WHERE resource_id=$2 AND deleted=FALSE".into(),
 vec![Box::new(patch.to_string()),Box::new(ws.to_string())]).await.map_err(|e|ConnectError::internal(format!("failed to update workspace: failed to update workspace: {e}")))?;
        let row = WorkspaceStore::new(self.pool.clone())
            .active_until(Some(ws), ctx.deadline())
            .await
            .map_err(|e| ConnectError::internal(format!("failed to get updated workspace: {e}")))?
            .ok_or_else(|| ConnectError::not_found(format!("workspace {ws:?} not found")))?;
        let mut response = public(row);
        response.name = workspace.name.clone();
        Ok(response)
    }
}
