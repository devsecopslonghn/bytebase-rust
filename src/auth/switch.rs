//! SwitchWorkspace requires a live caller and membership in both workspaces.
use super::{
    headers,
    login_policy::{LoginFactors, LoginPolicy},
    login_session::LoginSession,
    mfa_credentials::MfaCredentials,
    principal::{PrincipalKind, PrincipalResolver},
    service::AuthService,
    session_policy::{SessionPolicy, now_seconds},
    tokens,
    wire::bytebase::v1::{LoginResponse, SwitchWorkspaceRequest},
};
use crate::store::workspaces::WorkspaceStore;
use connectrpc::{ConnectError, RequestContext, ServiceResult};
use serde_json::json;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(super) const SWITCH_PATH: &str = "/bytebase.v1.AuthService/SwitchWorkspace";

fn target(name: &str) -> Result<&str, ConnectError> {
    if name.is_empty() {
        return Err(ConnectError::invalid_argument("workspace is required"));
    }
    let mut parts = name.split('/');
    let (Some(prefix), Some(id), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(ConnectError::invalid_argument(format!(
            "invalid workspace name: invalid request {name:?}"
        )));
    };
    if prefix != "workspaces" || id.is_empty() {
        return Err(ConnectError::invalid_argument(format!(
            "invalid workspace name: invalid prefix \"workspaces/\" in request {name:?}"
        )));
    }
    Ok(id)
}

impl AuthService {
    pub(super) async fn switch_workspace(
        &self,
        ctx: RequestContext,
        input: SwitchWorkspaceRequest,
    ) -> ServiceResult<LoginResponse> {
        super::validation::switch(&input)?;
        let access = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        // General API admission rejects MCP credentials before any mutation.
        let (mut user, claims) = self.authenticate_access(&access).await?;
        let workspace = target(&input.workspace)?;
        if user.kind != PrincipalKind::EndUser {
            return Err(ConnectError::invalid_argument(
                "only end users can switch workspaces",
            ));
        }
        let found = WorkspaceStore::new(self.pool.clone())
            .find(Some(workspace), &user.email, !self.saas)
            .await
            .map_err(|e| ConnectError::internal(format!("failed to find workspace: {e}")))?;
        if found.is_none() {
            return Err(ConnectError::permission_denied(format!(
                "not a member of workspace {workspace:?}"
            )));
        }
        if user.deleted {
            return Err(ConnectError::unauthenticated("user has been deactivated"));
        }
        let session = SessionPolicy::new(self.pool.clone(), self.license.clone());
        let policy = LoginPolicy::new(session, self.saas);
        policy.validate_email(&user.email, workspace).await?;
        let secret = self.secret.as_bytes();
        if let Some(temp) = input.mfa_temp_token.as_deref().filter(|v| !v.is_empty()) {
            let (email, _) = tokens::verify_mfa(temp, secret, now_seconds())
                .map_err(|_| ConnectError::unauthenticated("invalid MFA temp token"))?;
            if email != user.email {
                return Err(ConnectError::unauthenticated(
                    "MFA token does not match user",
                ));
            }
            if input.otp_code.is_none() && input.recovery_code.is_none() {
                return Err(ConnectError::invalid_argument(
                    "OTP or recovery code required",
                ));
            }
            let mfa = MfaCredentials::new(self.pool.clone());
            let attempts = mfa.claim(&email).await?;
            mfa.verify_claimed(
                attempts,
                &email,
                &mut user,
                input.otp_code.as_deref(),
                input.recovery_code.as_deref(),
            )
            .await?;
        } else {
            let factors = LoginFactors {
                has_password: true,
                has_email_code: false,
                has_idp: false,
                mfa_completion: false,
            };
            if let Some(token) = policy.challenge(&user, workspace, &factors, secret).await? {
                return Self::session_response(LoginSession {
                    response: json!({"mfaTempToken":token}),
                    cookies: vec![],
                });
            }
        }
        let session = self
            .switch_session(&ctx, &user, &claims.workspace_id, workspace, input.web)
            .await?;
        Self::session_response(session)
    }

    pub(super) async fn switch_session(
        &self,
        ctx: &RequestContext,
        user: &super::principal::Principal,
        current: &str,
        workspace: &str,
        web: bool,
    ) -> Result<LoginSession, ConnectError> {
        let session = SessionPolicy::new(self.pool.clone(), self.license.clone());
        let policy = LoginPolicy::new(session.clone(), self.saas);
        let secret = self.secret.as_bytes();
        let token = policy
            .generate_login_token(user, workspace, secret)
            .await
            .map_err(|e| ConnectError::internal(format!("failed to generate token: {e}")))?;
        let mut profile = user.profile.clone();
        profile.set_field_by_name(
            "last_login_workspace",
            prost_reflect::Value::String(workspace.to_owned()),
        );
        if let Err(e) = PrincipalResolver::new(self.pool.clone())
            .update_login_profile(user, &profile)
            .await
        {
            eprintln!("failed to update user profile: {e}");
        }
        let mut response = json!({});
        let cookies = if web {
            let old = headers::refresh_token(ctx.headers());
            if old.is_empty() {
                return Err(ConnectError::invalid_argument(
                    "refresh token cookie required for web workspace switch",
                ));
            }
            let (owner, mut expires) = self
                .consume_session(&old, ctx.deadline())
                .await
                .map_err(|e| {
                    ConnectError::internal(format!("failed to consume refresh token: {e}"))
                })?
                .ok_or_else(|| ConnectError::unauthenticated("invalid or expired refresh token"))?;
            if owner != user.email {
                return Err(ConnectError::unauthenticated(
                    "refresh token does not belong to current user",
                ));
            }
            // Go's zero time is 0001-01-01. All other absolute expirations survive rotation.
            if expires == UNIX_EPOCH - Duration::from_secs(62135596800) {
                let ns = session.durations(workspace, now_seconds()).await.refresh_ns;
                expires = SystemTime::now() + Duration::from_nanos(ns as u64);
            }
            let origin = ctx
                .header("origin")
                .and_then(|h| h.to_str().ok())
                .unwrap_or_default();
            session
                .issue_session_cookies(origin, &user.email, workspace, &token, expires)
                .await?
                .into()
        } else {
            response["token"] = json!(token);
            vec![]
        };
        response["user"] = session
            .login_user(user, current, workspace)
            .await
            .map_err(|e| ConnectError::internal(format!("failed to convert user: {e}")))?;
        Ok(LoginSession { response, cookies })
    }
}
