//! Password reset resolves an audit workspace only after proof of mailbox control.
use super::{
    login_policy::LoginPolicy,
    login_session::timestamp_now,
    login_workspace::{LoginWorkspaceResolver, ProvisionSettings},
    password_credentials::{Onboarding, normalize_email, onboarding_hash},
    principal::PrincipalResolver,
    service::{AuthService, caller_ip},
    session_policy::SessionPolicy,
    signup::validate_password,
    wire::bytebase::v1::ResetPasswordRequest,
};
use crate::store::{
    login_attempts::{AttemptKind, LoginAttempts},
    web_refresh_tokens::WebRefreshTokens,
};
use buffa_types::google::protobuf::Empty;
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::json;
use std::time::Instant;

pub(super) const PATH: &str = "/bytebase.v1.AuthService/ResetPassword";

impl AuthService {
    pub(super) async fn reset_password(
        &self,
        ctx: RequestContext,
        input: ResetPasswordRequest,
    ) -> ServiceResult<Empty> {
        super::validation::reset(&input)?;
        let caller = self.optional_caller(ctx.headers()).await?;
        let email = normalize_email(&input.email);
        for (key, value) in [
            ("email", &email),
            ("code", &input.code),
            ("new_password", &input.new_password),
        ] {
            if value.is_empty() {
                return Err(ConnectError::invalid_argument(format!("{key} is required")));
            }
        }
        let start = Instant::now();
        self.verify_email_code(&email, &input.code, "PASSWORD_RESET")
            .await?;
        let resolver = PrincipalResolver::new(self.pool.clone());
        let user = resolver
            .user(&email)
            .await
            .map_err(|e| ConnectError::internal(format!("failed to find user: {e}")))?
            .ok_or_else(|| ConnectError::not_found("user not found"))?;
        let workspace = LoginWorkspaceResolver::new(self.pool.clone(), self.saas)
            .resolve(&user, "")
            .await
            .map_err(|e| ConnectError::internal(format!("failed to resolve workspace: {e}")))?;
        let result: Result<(), ConnectError> = async {
            let policy = LoginPolicy::new(
                SessionPolicy::new(self.pool.clone(), self.license.clone()),
                self.saas,
            );
            let restriction = policy
                .restriction(&workspace, &ProvisionSettings::from_env().email_config)
                .await?;
            validate_password(
                &input.new_password,
                restriction.password_restriction.as_ref(),
            )?;
            let hash = onboarding_hash(Onboarding::Signup(input.new_password)).await?;
            let mut profile = user.profile.clone();
            profile.set_field_by_name(
                "last_change_password_time",
                prost_reflect::Value::Message(timestamp_now()),
            );
            resolver
                .update_password(&user, &profile, hash)
                .await
                .map_err(|e| ConnectError::internal(format!("failed to update password: {e}")))?;
            if let Err(e) = WebRefreshTokens::new(self.pool.clone())
                .delete_by_user(&user.email)
                .await
            {
                eprintln!("failed to revoke refresh tokens after password reset: {e}");
            }
            let attempts = LoginAttempts::new(self.pool.clone(), None);
            if let Err(first) = attempts.clear(&email, AttemptKind::PASSWORD).await
                && let Err(second) = attempts.clear(&email, AttemptKind::PASSWORD).await
            {
                eprintln!("password attempt clear failed: {first}, retry: {second}");
            }
            Ok(())
        }
        .await;
        EmailAudit {
            start,
            caller,
            email: &input.email,
            hint: None,
            method: PATH,
        }
        .write(self, &ctx, workspace, &result)
        .await;
        result?;
        Ok(Response::new(Empty::default()))
    }
}

pub(super) struct EmailAudit<'a> {
    pub start: Instant,
    pub caller: Option<super::service::Caller>,
    pub email: &'a str,
    pub hint: Option<&'a str>,
    pub method: &'static str,
}
impl EmailAudit<'_> {
    pub async fn write(
        self,
        service: &AuthService,
        ctx: &RequestContext,
        workspace: String,
        result: &Result<(), ConnectError>,
    ) {
        if !workspace.is_empty() {
            let elapsed = self.start.elapsed();
            let mut request = json!({"email":self.email});
            if let Some(name) = self.hint {
                request["workspace"] = json!(name);
            }
            let mut payload = json!({"parent":format!("workspaces/{workspace}"),"method":self.method,"resource":normalize_email(self.email),
            "severity":"INFO","request":request.to_string(),"latency":format!("{}.{:09}s",elapsed.as_secs(),elapsed.subsec_nanos()),
            "requestMetadata":{"callerIp":caller_ip(ctx),"callerSuppliedUserAgent":ctx.header("user-agent").and_then(|h|h.to_str().ok()).unwrap_or_default()}});
            if let Some(caller) = self.caller {
                payload["user"] = json!(caller.name);
                if let Some(actor) = caller.actor {
                    payload["federatedIdentity"] = json!({"issuer":actor.iss,"subject":actor.sub});
                }
            }
            match result {
                Ok(()) => payload["response"] = json!("{}"),
                Err(e) => {
                    payload["status"] = json!({"code":e.code.grpc_code(),"message":e.message})
                }
            }
            service.write_audit(workspace, payload).await;
        }
    }
}
