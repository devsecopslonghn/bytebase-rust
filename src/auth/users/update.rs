use super::{AuthService, Principal, RequestDb, SessionPolicy, User, audit_user, email, headers};
use crate::auth::{
    login_policy::LoginPolicy,
    login_session::timestamp_now,
    login_workspace::ProvisionSettings,
    password_credentials::{Onboarding, onboarding_hash, password_matches},
    principal::PrincipalResolver,
    project_create::ProjectAudit,
    signup::validate_password,
    validation,
    wire::bytebase::v1::UpdateUserRequest,
};
use crate::store::web_refresh_tokens::WebRefreshTokens;
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::json;

pub(in crate::auth) const UPDATE: &str = "/bytebase.v1.UserService/UpdateUser";

pub(in crate::auth) const SAAS_SELF_ONLY: &str = "updating other users is not allowed in SaaS mode";

impl AuthService {
    pub(in crate::auth) async fn update_user(
        &self,
        ctx: RequestContext,
        req: UpdateUserRequest,
    ) -> ServiceResult<User> {
        validation::update_user(&req)?;
        let started = std::time::Instant::now();
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (caller, claims) = self.authenticate_access(&token).await?;
        let ws = &claims.workspace_id;
        let mut request = json!({});
        if let Some(mask) = req.update_mask.as_option() {
            request["updateMask"] = json!(mask);
        }
        if req.allow_missing {
            request["allowMissing"] = json!(true);
        }
        let mut resource = String::new();
        if let Some(input) = req.user.as_option() {
            resource = input.name.clone();
            request["user"] = audit_user(input);
        }
        let outcome = self.update_account(&ctx, &caller, ws, &req).await;
        let audit = outcome.as_ref().map(audit_user).map_err(Clone::clone);
        ProjectAudit {
            started,
            method: UPDATE,
            parent: format!("workspaces/{ws}"),
            resource,
            request,
        }
        .write(self, &ctx, &caller, claims, &audit)
        .await;
        outcome.map(Response::new)
    }
    async fn update_account(
        &self,
        ctx: &RequestContext,
        caller: &Principal,
        ws: &str,
        req: &UpdateUserRequest,
    ) -> Result<User, ConnectError> {
        let input = req
            .user
            .as_option()
            .ok_or_else(|| ConnectError::invalid_argument("user must be set"))?;
        let mask = req
            .update_mask
            .as_option()
            .ok_or_else(|| ConnectError::invalid_argument("update_mask must be set"))?;
        let address = email(&input.name)?;
        let resolver = PrincipalResolver::new(self.pool.clone());
        let require = |permission: &'static str| async move {
            let allowed = PrincipalResolver::new(self.pool.clone())
                .check_workspace_permission(ws, caller, self.saas, permission)
                .await
                .map_err(|e| {
                    ConnectError::internal(format!("failed to check permission with error: {e}"))
                })?;
            if !allowed {
                return Err(ConnectError::permission_denied(format!(
                    "user does not have permission {permission:?}"
                )));
            }
            Ok(())
        };
        let Some(mut user) = resolver
            .user(address)
            .await
            .map_err(|e| ConnectError::internal(format!("failed to get user: {e}")))?
        else {
            if req.allow_missing {
                require("bb.users.create").await?;
                return self.create_account(ctx, ws, Some(input)).await;
            }
            return Err(ConnectError::not_found(format!(
                "user {address:?} not found"
            )));
        };
        if user.deleted {
            return Err(ConnectError::not_found(format!(
                "user {address:?} has been deleted"
            )));
        }
        let own = caller.kind == super::PrincipalKind::EndUser && caller.id == user.id;
        if !own {
            if self.saas {
                return Err(ConnectError::permission_denied(SAAS_SELF_ONLY));
            }
            require("bb.users.update").await?;
        }
        let mut title = None;
        let mut phone = None;
        let mut password = false;
        for path in &mask.paths {
            match path.as_str() {
                "email" => {
                    return Err(ConnectError::invalid_argument(
                        "email updates are not supported through UpdateUser, use UpdateEmail API instead",
                    ));
                }
                "title" => title = Some(input.title.clone()),
                "password" => {
                    if own {
                        return Err(ConnectError::invalid_argument(
                            "use ChangePassword to change your own password",
                        ));
                    }
                    let policy = LoginPolicy::new(
                        SessionPolicy::new(self.pool.clone(), self.license.clone()),
                        self.saas,
                    );
                    let restriction = policy
                        .restriction(ws, &ProvisionSettings::from_env().email_config)
                        .await?;
                    validate_password(&input.password, restriction.password_restriction.as_ref())?;
                    password = true;
                }
                "mfa_enabled" => {
                    return Err(ConnectError::invalid_argument(
                        "mfa_enabled is output only, use EnableMFA or DisableMFA instead",
                    ));
                }
                "phone" => {
                    super::create::validate_phone(&input.phone, "phone number")?;
                    phone = Some(input.phone.clone());
                }
                _ => {}
            }
        }
        let mut hash = None;
        let mut profile = None;
        if password {
            if password_matches(input.password.as_bytes(), &user.password_hash).await? {
                return Err(ConnectError::invalid_argument(
                    "password cannot be the same",
                ));
            }
            hash = Some(onboarding_hash(Onboarding::Signup(input.password.clone())).await?);
            // The Go administrator reset revokes sessions before the principal transaction.
            if let Err(e) = WebRefreshTokens::new(self.pool.clone())
                .delete_by_user(&user.email)
                .await
            {
                eprintln!("failed to revoke refresh tokens on password change: {e}");
            }
            user.profile.set_field_by_name(
                "last_change_password_time",
                prost_reflect::Value::Message(timestamp_now()),
            );
            profile = Some(serde_json::to_string(&user.profile).map_err(super::conversion)?);
        }
        if title.is_some() || phone.is_some() || password {
            let id = user.id;
            // Match the field mask in SQL so UPDATE OF triggers only see selected fields.
            let mut assignments = Vec::new();
            let mut values: Vec<String> = Vec::new();
            for (column, value, cast) in [
                ("name", title, ""),
                ("phone", phone, ""),
                ("password_hash", hash, ""),
                ("profile", profile, "::text::jsonb"),
            ] {
                if let Some(value) = value {
                    values.push(value);
                    assignments.push(format!("{column}=${}{cast}", values.len() + 1));
                }
            }
            let update = format!(
                "UPDATE principal SET {} WHERE id=$1
                RETURNING id,email,name,phone,deleted,profile::text,mfa_config::text,created_at",
                assignments.join(",")
            );
            user = RequestDb::new(self.pool.clone(), ctx.deadline())
                .run(move |client| {
                    Box::pin(async move {
                        let tx = client.transaction().await?;
                        use tokio_postgres::types::ToSql;
                        let mut params: Vec<&(dyn ToSql + Sync)> = vec![&id];
                        for value in &values {
                            params.push(value);
                        }
                        let row = tx.query_one(&update, &params).await?;
                        let user = super::principal(&row)
                            .map_err(|e| crate::store::request::Error::Other(e.to_string()))?;
                        tx.commit().await?;
                        Ok(user)
                    })
                })
                .await
                .map_err(|e| ConnectError::internal(format!("failed to update user: {e}")))?;
        }
        self.render_users(ctx, ws, vec![&user])
            .await?
            .pop()
            .ok_or_else(|| ConnectError::internal("missing updated user"))
    }
}
