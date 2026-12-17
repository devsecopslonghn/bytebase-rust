use super::{
    AuthService, DELETE, ProjectAudit, RequestDb, billing, leave::WorkspaceSession,
    parse_workspace_name,
};
use crate::auth::{
    login_session::LoginSession,
    principal::Principal,
    wire::bytebase::v1::{DeleteWorkspaceRequest, LoginResponse},
};
use crate::store::metadata_json;
use connectrpc::{ConnectError, RequestContext, ServiceResult};
use serde_json::json;

impl AuthService {
    pub(in crate::auth) async fn delete_workspace(
        &self,
        ctx: RequestContext,
        req: DeleteWorkspaceRequest,
    ) -> ServiceResult<LoginResponse> {
        let started = std::time::Instant::now();
        let access = self
            .authorize_projects(&ctx, DELETE, "bb.workspaces.delete", &[])
            .await?;
        let ws = &access.claims.workspace_id;
        let outcome = self
            .delete_and_switch(&ctx, &access.user, ws, &req.name)
            .await
            .map(WorkspaceSession);
        ProjectAudit {
            started,
            method: DELETE,
            parent: format!("workspaces/{ws}"),
            resource: String::new(),
            request: json!(req),
        }
        .write(self, &ctx, &access.user, access.claims, &outcome)
        .await;
        Self::session_response(outcome?.0)
    }

    async fn delete_and_switch(
        &self,
        ctx: &RequestContext,
        user: &Principal,
        current: &str,
        name: &str,
    ) -> Result<LoginSession, ConnectError> {
        if !self.saas {
            return Err(ConnectError::failed_precondition(
                "workspace deletion is only supported in SaaS mode",
            ));
        }
        let ws = parse_workspace_name(name).map_err(ConnectError::invalid_argument)?;
        if current != ws {
            return Err(ConnectError::permission_denied(format!(
                "cannot delete workspace {ws:?} from workspace {current:?}"
            )));
        }
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let rows = db
            .query(
                "SELECT payload::text FROM subscription WHERE workspace=$1".into(),
                vec![Box::new(ws.to_owned())],
            )
            .await
            .map_err(|e| {
                ConnectError::internal(format!(
                    "failed to check subscription: failed to get subscription: {e}"
                ))
            })?;
        if let Some(row) = rows.first() {
            let sub = metadata_json::decode("bytebase.store.SubscriptionPayload", row.get(0))
                .map_err(|e| {
                    ConnectError::internal(format!(
                        "failed to check subscription: failed to unmarshal payload: {e}"
                    ))
                })?;
            let field = sub.get_field_by_name("stripe_subscription_id").unwrap();
            if let Some(id) = field.as_str().filter(|s| !s.is_empty())
                && billing::cancel(ws, id).await.is_err()
            {
                eprintln!("workspace deletion: Stripe cancellation or refund failed");
            }
        }
        let rows=db.query("UPDATE workspace SET deleted=TRUE WHERE resource_id=$1 AND deleted=FALSE RETURNING resource_id".into(),vec![Box::new(ws.to_owned())]).await
            .map_err(|e|ConnectError::internal(format!("failed to delete workspace: failed to delete workspace: {e}")))?;
        if rows.is_empty() {
            return Err(ConnectError::internal(format!(
                "failed to delete workspace: workspace {ws:?} not found or already deleted"
            )));
        }
        self.next_workspace(ctx, user, current).await
    }
}
