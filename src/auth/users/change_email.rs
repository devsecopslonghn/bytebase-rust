use super::{AuthService, RequestDb, SessionPolicy, User, audit_user};
use crate::auth::{
    login_policy::LoginPolicy, principal::PrincipalResolver, project_create::ProjectAudit,
    validation, wire::bytebase::v1::UpdateEmailRequest,
};
use crate::store::request::Error;
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::json;

pub(in crate::auth) const EMAIL: &str = "/bytebase.v1.UserService/UpdateEmail";

impl AuthService {
    pub(in crate::auth) async fn update_email(
        &self,
        ctx: RequestContext,
        req: UpdateEmailRequest,
    ) -> ServiceResult<User> {
        validation::update_email(&req)?;
        let started = std::time::Instant::now();
        let access = self
            .authorize_projects(&ctx, EMAIL, "bb.users.updateEmail", &[])
            .await?;
        let ws = &access.claims.workspace_id;
        let outcome = self.rename_account(&ctx, ws, &req).await;
        let audit = outcome.as_ref().map(audit_user).map_err(Clone::clone);
        ProjectAudit {
            started,
            method: EMAIL,
            parent: format!("workspaces/{ws}"),
            resource: req.name.clone(),
            request: json!(req),
        }
        .write(self, &ctx, &access.user, access.claims, &audit)
        .await;
        outcome.map(Response::new)
    }
    async fn rename_account(
        &self,
        ctx: &RequestContext,
        ws: &str,
        req: &UpdateEmailRequest,
    ) -> Result<User, ConnectError> {
        if self.saas {
            // The pinned handler uses CreateUser wording on this route.
            return Err(ConnectError::unimplemented(
                "CreateUser is not available in SaaS mode, add users via workspace IAM policy instead",
            ));
        }
        let old = super::user_address(&req.name)?;
        let resolver = PrincipalResolver::new(self.pool.clone());
        let user = resolver
            .user(old)
            .await
            .map_err(|e| ConnectError::internal(format!("failed to get user: {e}")))?
            .ok_or_else(|| ConnectError::not_found("user not found"))?;
        if user.deleted {
            return Err(ConnectError::not_found("user has been deleted"));
        }
        if user.email == req.email {
            return Err(ConnectError::invalid_argument(
                "new email is the same as current email",
            ));
        }
        let policy = LoginPolicy::new(
            SessionPolicy::new(self.pool.clone(), self.license.clone()),
            false,
        );
        policy.validate_email(&req.email, ws).await?;
        if resolver
            .user(&req.email)
            .await
            .map_err(|e| ConnectError::internal(format!("failed to find user by email: {e}")))?
            .is_some()
        {
            return Err(ConnectError::already_exists(format!(
                "email {} already exists",
                req.email
            )));
        }
        let new = req.email.clone();
        let id = user.id;
        let old = user.email;
        let update = "UPDATE principal SET email=$1 WHERE id=$2
            RETURNING id,email,name,phone,deleted,profile::text,mfa_config::text,created_at";
        let account = RequestDb::new(self.pool.clone(), ctx.deadline())
            .run(move |client| {
                Box::pin(async move {
                    let tx = client.transaction().await?;
                    let row = tx.query_one(update, &[&new, &id]).await.map_err(|e| {
                        Error::Other(format!(
                            "failed to update principal email: {}",
                            Error::Database(e)
                        ))
                    })?;
                    let account = super::principal(&row).map_err(|e| {
                        Error::Other(format!("failed to update principal email: {e}"))
                    })?;
                    crate::store::email_references::rewrite(&tx, &old, &new).await?;
                    tx.commit().await?;
                    Ok(account)
                })
            })
            .await
            .map_err(|e| ConnectError::internal(format!("failed to update user email: {e}")))?;
        self.render_users(ctx, ws, vec![&account])
            .await?
            .pop()
            .ok_or_else(|| ConnectError::internal("missing updated user"))
    }
}
