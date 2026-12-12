//! Self-hosted account state changes. SaaS membership is managed by workspace IAM.
use super::{AuthService, Empty, Principal, RequestDb, User, email, headers};
use crate::auth::{
    principal::PrincipalResolver,
    project_create::ProjectAudit,
    projects::iam::has_admin,
    wire::bytebase::v1::{DeleteUserRequest, UndeleteUserRequest},
};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::{Value, json};

pub(in crate::auth) const DELETE: &str = "/bytebase.v1.UserService/DeleteUser";
pub(in crate::auth) const RESTORE: &str = "/bytebase.v1.UserService/UndeleteUser";

impl AuthService {
    pub(in crate::auth) async fn delete_user(
        &self,
        ctx: RequestContext,
        req: DeleteUserRequest,
    ) -> ServiceResult<Empty> {
        self.change_user_state(ctx, req.name, true).await?;
        Ok(Response::new(Empty::default()))
    }
    pub(in crate::auth) async fn undelete_user(
        &self,
        ctx: RequestContext,
        req: UndeleteUserRequest,
    ) -> ServiceResult<User> {
        self.change_user_state(ctx, req.name, false)
            .await?
            .map(Response::new)
            .ok_or_else(|| ConnectError::internal("missing restored user"))
    }
    async fn change_user_state(
        &self,
        ctx: RequestContext,
        name: String,
        deleting: bool,
    ) -> Result<Option<User>, ConnectError> {
        let started = std::time::Instant::now();
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (caller, claims) = self.authenticate_access(&token).await?;
        let ws = &claims.workspace_id;
        let outcome = self
            .apply_user_state(&ctx, &caller, ws, &name, deleting)
            .await;
        let audit = outcome
            .as_ref()
            .map(|user| {
                let Some(user) = user else { return json!({}) };
                let mut data = json!(user);
                if let Some(fields) = data.as_object_mut() {
                    fields.retain(|k, _| {
                        matches!(
                            k.as_str(),
                            "name" | "state" | "email" | "title" | "workspace" | "mfaEnabled"
                        )
                    });
                }
                data
            })
            .map_err(Clone::clone);
        ProjectAudit {
            started,
            method: if deleting { DELETE } else { RESTORE },
            parent: format!("workspaces/{ws}"),
            resource: name.clone(),
            request: if name.is_empty() {
                json!({})
            } else {
                json!({"name":name})
            },
        }
        .write(self, &ctx, &caller, claims, &audit)
        .await;
        outcome
    }
    async fn apply_user_state(
        &self,
        ctx: &RequestContext,
        caller: &Principal,
        ws: &str,
        name: &str,
        deleting: bool,
    ) -> Result<Option<User>, ConnectError> {
        if self.saas {
            return Err(ConnectError::unimplemented(if deleting {
                "DeleteUser is not available in SaaS mode, remove users from the workspace IAM policy instead"
            } else {
                "UndeleteUser is not available in SaaS mode, add users back to the workspace IAM policy instead"
            }));
        }
        let resolver = PrincipalResolver::new(self.pool.clone());
        let permission = if deleting {
            "bb.users.delete"
        } else {
            "bb.users.undelete"
        };
        if !resolver
            .check_workspace_permission(ws, caller, false, permission)
            .await
            .map_err(|e| {
                ConnectError::internal(format!("failed to check permission with error: {e}"))
            })?
        {
            return Err(ConnectError::permission_denied(format!(
                "user does not have permission {permission:?}"
            )));
        }
        let address = email(name)?;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let rows = db
            .query(
                "SELECT id,deleted FROM principal WHERE email=$1".into(),
                vec![Box::new(address.to_string())],
            )
            .await
            .map_err(|e| ConnectError::internal(format!("failed to get user: {e}")))?;
        let row = rows
            .first()
            .ok_or_else(|| ConnectError::not_found(format!("user {address:?} not found")))?;
        if row.get::<_, bool>(1) == deleting {
            return Err(if deleting {
                ConnectError::not_found(format!("user {address:?} has been deleted"))
            } else {
                ConnectError::invalid_argument(format!("user {address:?} is already active"))
            });
        }
        let id: i32 = row.get(0);
        let mut policy = resolver.iam_policy(ws).await.map_err(|e| {
            ConnectError::internal(format!("failed to get workspace IAM policy: {e}"))
        })?;
        if deleting {
            // Go hasExtraWorkspaceAdmin counts admin bindings regardless of expiry.
            for binding in policy["bindings"].as_array_mut().into_iter().flatten() {
                binding["condition"] = Value::Null;
            }
            if !has_admin(&resolver, ws, false, &policy, Some(address)).await? {
                return Err(ConnectError::invalid_argument(
                    "workspace must have at least one admin",
                ));
            }
        } else if resolver.has_active_binding(ws, name, &policy).await {
            self.guard_seats(ws).await?;
        }
        let update = "UPDATE principal SET deleted=$1 WHERE id=$2
            RETURNING id,email,name,phone,deleted,profile::text,mfa_config::text,created_at";
        let user = db
            .run(move |client| {
                Box::pin(async move {
                    let tx = client.transaction().await?;
                    let row = tx.query_one(update, &[&deleting, &id]).await?;
                    // The Go store scans all returned metadata before committing either transition.
                    let user = super::principal(&row)
                        .map_err(|e| crate::store::request::Error::Other(e.to_string()))?;
                    tx.commit().await?;
                    Ok(user)
                })
            })
            .await
            .map_err(|e| ConnectError::internal(e.to_string()))?;
        if deleting {
            return Ok(None);
        }
        Ok(self.render_users(ctx, ws, vec![&user]).await?.pop())
    }
}
