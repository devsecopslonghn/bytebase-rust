use super::{AuthService, LEAVE, ProjectAudit, WorkspaceStore, headers, parse_workspace_name};
use crate::auth::{
    login::audit_response,
    login_session::LoginSession,
    principal::{Principal, PrincipalResolver},
    projects::iam::has_admin,
    tokens,
    wire::bytebase::v1::{LeaveWorkspaceRequest, LoginResponse},
};
use crate::store::web_refresh_tokens::WebRefreshTokens;
use connectrpc::{ConnectError, RequestContext, ServiceResult};
use serde_json::json;

pub(super) struct WorkspaceSession(pub(super) LoginSession);

impl serde::Serialize for WorkspaceSession {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        audit_response(&self.0.response).serialize(serializer)
    }
}

impl AuthService {
    pub(in crate::auth) async fn leave(
        &self,
        ctx: RequestContext,
        req: LeaveWorkspaceRequest,
    ) -> ServiceResult<LoginResponse> {
        let started = std::time::Instant::now();
        let access = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, claims) = self.authenticate_access(&access).await?;
        let ws = &claims.workspace_id;
        let outcome = self
            .leave_workspace(&ctx, &user, ws, &req.name)
            .await
            .map(WorkspaceSession);
        ProjectAudit {
            started,
            method: LEAVE,
            parent: format!("workspaces/{ws}"),
            resource: String::new(),
            request: json!(req),
        }
        .write(self, &ctx, &user, claims, &outcome)
        .await;
        Self::session_response(outcome?.0)
    }

    async fn leave_workspace(
        &self,
        ctx: &RequestContext,
        user: &Principal,
        current: &str,
        name: &str,
    ) -> Result<LoginSession, ConnectError> {
        let ws = parse_workspace_name(name).map_err(ConnectError::invalid_argument)?;
        let store = WorkspaceStore::new(self.pool.clone());
        let found = store
            .list_until(Some(ws), &user.email, false, ctx.deadline())
            .await
            .map_err(|e| {
                ConnectError::internal(format!("failed to verify workspace membership: {e}"))
            })?;
        if found.is_empty() {
            return Err(ConnectError::not_found(format!(
                "not a member of workspace {ws:?}"
            )));
        }
        let resolver = PrincipalResolver::new(self.pool.clone());
        let policy = resolver.iam_policy(ws).await.map_err(|e| {
            ConnectError::internal(format!("failed to get workspace IAM policy: {e}"))
        })?;
        if !has_admin(&resolver, ws, self.saas, &policy, Some(&user.email)).await? {
            return Err(ConnectError::failed_precondition(
                "cannot leave workspace: you are the last admin",
            ));
        }
        store
            .remove_member(ws, &user.email, ctx.deadline())
            .await
            .map_err(ConnectError::internal)?;
        if current != ws {
            return Ok(LoginSession {
                response: json!({}),
                cookies: vec![],
            });
        }
        self.next_workspace(ctx, user, current).await
    }

    pub(super) async fn next_workspace(
        &self,
        ctx: &RequestContext,
        user: &Principal,
        current: &str,
    ) -> Result<LoginSession, ConnectError> {
        let rows = WorkspaceStore::new(self.pool.clone())
            .list_until(None, &user.email, false, ctx.deadline())
            .await
            .map_err(|e| ConnectError::internal(format!("failed to find next workspace: {e}")))?;
        let refresh = headers::refresh_token(ctx.headers());
        if let Some(next) = rows.first() {
            return self
                .switch_session(ctx, user, current, &next.resource_id, !refresh.is_empty())
                .await;
        }
        if !refresh.is_empty() {
            let _ = WebRefreshTokens::new(self.pool.clone())
                .delete(&tokens::hash_token(&refresh))
                .await;
        }
        Ok(LoginSession {
            response: json!({}),
            cookies: vec![headers::CLEAR_ACCESS.into(), headers::CLEAR_REFRESH.into()],
        })
    }
}
