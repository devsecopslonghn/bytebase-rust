//! Proof of account ownership before changing credentials.
use super::{
    AuthService, Principal, RequestDb, SessionPolicy, User, audit_user, headers, require_self,
};
use crate::auth::{
    email_login::code_hash,
    login_policy::LoginPolicy,
    login_session::timestamp_now,
    login_workspace::ProvisionSettings,
    mfa_credentials::verify_otp,
    password_credentials::{Onboarding, onboarding_hash, password_matches},
    principal::PrincipalResolver,
    project_create::ProjectAudit,
    session_policy::now_seconds,
    signup::validate_password,
    validation,
    wire::bytebase::v1::{ChangePasswordRequest, CredentialProof, credential_proof::Proof},
};
use crate::store::{
    login_attempts::{AttemptKind, LoginAttempts},
    web_refresh_tokens::WebRefreshTokens,
};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::{Value, json};

pub(in crate::auth) const CHANGE: &str = "/bytebase.v1.UserService/ChangePassword";

pub(super) fn proof(value: Option<&CredentialProof>) -> Result<&Proof, ConnectError> {
    value
        .and_then(|c| c.proof.as_ref())
        .ok_or_else(|| ConnectError::invalid_argument("credential must set exactly one proof"))
}
pub(super) fn redacted(credential: &CredentialProof) -> Value {
    match credential.proof.as_ref() {
        Some(Proof::CurrentPassword(_)) => json!({"currentPassword":""}),
        Some(Proof::OtpCode(_)) => json!({"otpCode":""}),
        Some(Proof::RecoveryCode(_)) => json!({"recoveryCode":""}),
        Some(Proof::EmailCode(_)) => json!({"emailCode":""}),
        None => json!({}),
    }
}

pub(super) struct Claim<'a> {
    attempts: LoginAttempts,
    email: &'a str,
    kind: AttemptKind,
}
impl<'a> Claim<'a> {
    pub(super) async fn new(
        db: LoginAttempts,
        email: &'a str,
        credential: Option<&Proof>,
    ) -> Result<Self, ConnectError> {
        let (kind, message) = match credential {
            Some(Proof::CurrentPassword(_)) => (
                AttemptKind::PASSWORD,
                "too many failed login attempts, please try again later",
            ),
            Some(Proof::EmailCode(_)) => (
                AttemptKind::EMAIL_CODE,
                "too many attempts, please try again later",
            ),
            _ => (
                AttemptKind::MFA,
                "too many failed MFA attempts, please try again later",
            ),
        };
        if !db
            .claim(email, kind, 5, 600_000_000_000)
            .await
            .map_err(|e| ConnectError::internal(e.to_string()))?
        {
            return Err(ConnectError::resource_exhausted(message));
        }
        Ok(Self {
            attempts: db,
            email,
            kind,
        })
    }
    pub(super) async fn clear(self) {
        if self.attempts.clear(self.email, self.kind).await.is_err()
            && let Err(e) = self.attempts.clear(self.email, self.kind).await
        {
            eprintln!("login attempt clear failed: {e}");
        }
    }
}

impl AuthService {
    pub(super) async fn verify_proof(
        &self,
        ctx: &RequestContext,
        user: &Principal,
        proof: &Proof,
        touches_factor: bool,
    ) -> Result<(), ConnectError> {
        let value = user.mfa.get_field_by_name("otp_secret").unwrap();
        let secret = value.as_str().unwrap_or_default();
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        match proof {
            Proof::CurrentPassword(password) => {
                if touches_factor && !secret.is_empty() {
                    return Err(ConnectError::invalid_argument(
                        "changing the MFA factor requires an OTP or recovery code, not the password",
                    ));
                }
                if !password_matches(password.as_bytes(), &user.password_hash).await? {
                    return Err(ConnectError::unauthenticated("invalid password"));
                }
            }
            Proof::OtpCode(_) | Proof::RecoveryCode(_) if secret.is_empty() => {
                return Err(ConnectError::invalid_argument("MFA is not enabled"));
            }
            Proof::OtpCode(code) => {
                if !verify_otp(code, secret, now_seconds() as i64) {
                    return Err(ConnectError::unauthenticated("invalid MFA code"));
                }
            }
            Proof::RecoveryCode(code) => {
                let sql="UPDATE principal SET mfa_config=jsonb_set(mfa_config,'{recoveryCodes}',COALESCE((
                    SELECT jsonb_agg(item) FROM jsonb_array_elements(mfa_config->'recoveryCodes') item
                    WHERE item<>to_jsonb($2::text)),'[]'::jsonb))
                    WHERE id=$1 AND mfa_config->'recoveryCodes' @> to_jsonb($2::text) RETURNING id";
                let rows = db
                    .query(sql.into(), vec![Box::new(user.id), Box::new(code.clone())])
                    .await
                    .map_err(|e| {
                        ConnectError::internal(format!(
                            "failed to verify recovery code: failed to consume recovery code: {e}"
                        ))
                    })?;
                if rows.is_empty() {
                    return Err(ConnectError::unauthenticated("invalid recovery code"));
                }
            }
            Proof::EmailCode(code) => {
                self.check_email_code_eligible(user)?;
                let hash = code_hash(self.secret.as_bytes(), code);
                let sql = "DELETE FROM email_verification_code WHERE email=$1 AND purpose='REAUTH'
                    AND code_hash=$2 AND expires_at>NOW() RETURNING email";
                let rows = db
                    .query(
                        sql.into(),
                        vec![Box::new(user.email.clone()), Box::new(hash)],
                    )
                    .await
                    .map_err(|e| ConnectError::internal(format!("failed to verify code: {e}")))?;
                if rows.is_empty() {
                    return Err(ConnectError::unauthenticated("invalid or expired code"));
                }
            }
        }
        Ok(())
    }

    pub(in crate::auth) async fn change_password(
        &self,
        ctx: RequestContext,
        req: ChangePasswordRequest,
    ) -> ServiceResult<User> {
        validation::change_password(&req)?;
        let started = std::time::Instant::now();
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (mut caller, claims) = self.authenticate_access(&token).await?;
        let ws = &claims.workspace_id;
        let mut request = json!({});
        if !req.name.is_empty() {
            request["name"] = json!(req.name);
        }
        if let Some(c) = req.credential.as_option() {
            request["credential"] = redacted(c);
        }
        let outcome = self.change_own_password(&ctx, &mut caller, ws, &req).await;
        let audit = outcome.as_ref().map(audit_user).map_err(Clone::clone);
        ProjectAudit {
            started,
            method: CHANGE,
            parent: format!("workspaces/{ws}"),
            resource: req.name.clone(),
            request,
        }
        .write(self, &ctx, &caller, claims, &audit)
        .await;
        outcome.map(Response::new)
    }

    async fn change_own_password(
        &self,
        ctx: &RequestContext,
        user: &mut Principal,
        ws: &str,
        req: &ChangePasswordRequest,
    ) -> Result<User, ConnectError> {
        require_self(user, &req.name)?;
        let policy = LoginPolicy::new(
            SessionPolicy::new(self.pool.clone(), self.license.clone()),
            self.saas,
        );
        let restriction = policy
            .restriction(ws, &ProvisionSettings::from_env().email_config)
            .await?;
        if restriction.disallow_password_signin {
            return Err(ConnectError::failed_precondition(
                "password sign-in is disabled for this workspace",
            ));
        }
        validate_password(&req.new_password, restriction.password_restriction.as_ref())?;
        let hash = onboarding_hash(Onboarding::Signup(req.new_password.clone())).await?;
        let credential = proof(req.credential.as_option())?;
        let claim = Claim::new(
            LoginAttempts::new(self.pool.clone(), ctx.deadline()),
            &user.email,
            Some(credential),
        )
        .await?;
        self.verify_proof(ctx, user, credential, false).await?;
        claim.clear().await;
        if password_matches(req.new_password.as_bytes(), &user.password_hash).await? {
            return Err(ConnectError::invalid_argument(
                "password cannot be the same",
            ));
        }
        user.profile.set_field_by_name(
            "last_change_password_time",
            prost_reflect::Value::Message(timestamp_now()),
        );
        PrincipalResolver::new(self.pool.clone())
            .update_password(user, &user.profile, hash)
            .await
            .map_err(|e| ConnectError::internal(format!("failed to update user: {e}")))?;
        if let Err(e) = WebRefreshTokens::new(self.pool.clone())
            .delete_by_user(&user.email)
            .await
        {
            eprintln!("failed to revoke refresh tokens on password change: {e}");
        }
        self.render_users(ctx, ws, vec![user])
            .await?
            .pop()
            .ok_or_else(|| ConnectError::internal("missing updated user"))
    }
}
