//! Post-authentication Login checks. Credential verification must precede this stage.
use super::{
    mfa_credentials::LoginMethod,
    password_credentials::valid_email,
    principal::{Principal, PrincipalKind},
    session_policy::{PASSWORD_FEATURE, SessionPolicy, now_seconds},
    tokens::{self, TokenKind},
};
use crate::store::metadata_json;
use connectrpc::ConnectError;
use serde::Serialize;
use serde_json::{Value, json};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Restriction {
    pub disallow_signup: bool,
    pub disallow_password_signin: bool,
    pub allow_email_code_signin: bool,
    pub password_reset_enabled: bool,
    pub password_restriction: Option<Value>,
}

pub struct LoginFactors {
    pub has_password: bool,
    pub has_email_code: bool,
    pub has_idp: bool,
    pub mfa_completion: bool,
}

impl LoginFactors {
    fn method(&self) -> LoginMethod {
        if self.has_idp {
            LoginMethod::Idp
        } else if self.has_email_code {
            LoginMethod::EmailCode
        } else {
            LoginMethod::Password
        }
    }
}

pub struct LoginPolicy {
    session: SessionPolicy,
    saas: bool,
}

impl LoginPolicy {
    pub fn new(session: SessionPolicy, saas: bool) -> Self {
        Self { session, saas }
    }

    async fn profile(&self, workspace: &str) -> Result<Value, String> {
        let profile = self
            .session
            .optional_setting(
                workspace,
                "WORKSPACE_PROFILE",
                "bytebase.store.WorkspaceProfileSetting",
            )
            .await
            .map_err(|e| format!("failed to get setting WORKSPACE_PROFILE: {e}"))?
            .ok_or("cannot find setting WORKSPACE_PROFILE")?;
        serde_json::to_value(profile).map_err(|e| e.to_string())
    }

    pub async fn restriction(
        &self,
        workspace: &str,
        email_config: &str,
    ) -> Result<Restriction, ConnectError> {
        let email = if workspace.is_empty() {
            if email_config.is_empty() {
                false
            } else {
                metadata_json::decode("bytebase.store.EmailSetting", email_config).map_err(
                    |e| ConnectError::unknown(format!("failed to parse EMAIL_CONFIG: {e}")),
                )?;
                true
            }
        } else {
            self.session
                .optional_setting(workspace, "EMAIL", "bytebase.store.EmailSetting")
                .await
                .map_err(|e| ConnectError::unknown(format!("failed to load email setting: {e}")))?
                .is_some()
        };
        let mut result = Restriction {
            disallow_signup: false,
            disallow_password_signin: false,
            allow_email_code_signin: false,
            password_reset_enabled: false,
            password_restriction: Some(json!({"minLength":8})),
        };
        if !workspace.is_empty() {
            let profile = self.profile(workspace).await.map_err(|e| {
                ConnectError::internal(format!(
                    "failed to find profile setting for workspace {workspace}: {e}"
                ))
            })?;
            let plan = self.session.effective(workspace, now_seconds()).await;
            result.disallow_signup = profile["disallowSignup"] == true
                && plan.feature_enabled("FEATURE_DISALLOW_SELF_SERVICE_SIGNUP");
            result.disallow_password_signin = profile["disallowPasswordSignin"] == true
                && plan.feature_enabled("FEATURE_DISALLOW_PASSWORD_SIGNIN");
            result.allow_email_code_signin = profile["allowEmailCodeSignin"] == true;
            if plan.feature_enabled(PASSWORD_FEATURE) {
                result.password_restriction = profile.get("passwordRestriction").cloned();
            }
        }
        if self.saas {
            result.disallow_signup = true;
            result.disallow_password_signin = true;
            result.allow_email_code_signin = true;
        }
        result.password_reset_enabled = email && !result.disallow_password_signin;
        result.allow_email_code_signin &= email;
        Ok(result)
    }

    pub async fn validate(
        &self,
        user: &Principal,
        workspace: &str,
        factors: &LoginFactors,
        email_config: &str,
    ) -> Result<Option<Restriction>, ConnectError> {
        if user.deleted {
            return Err(ConnectError::unauthenticated(
                "user has been deactivated by administrators",
            ));
        }
        if user.kind != PrincipalKind::EndUser || factors.mfa_completion {
            return Ok(None);
        }
        let restriction = self.restriction(workspace, email_config).await?;
        if !factors.has_idp {
            if factors.has_password && restriction.disallow_password_signin {
                return Err(ConnectError::permission_denied(
                    "password signin is disallowed",
                ));
            }
            if factors.has_email_code && !restriction.allow_email_code_signin {
                return Err(ConnectError::failed_precondition(
                    "email code login is not enabled for this workspace",
                ));
            }
        }
        let email = &user.email;
        for suffix in ["service.bytebase.com", "workload.bytebase.com"] {
            if email.ends_with(&format!("@{suffix}"))
                || email.split_once('@').is_some_and(|(_, domain)| {
                    !domain.contains('@') && domain.ends_with(&format!(".{suffix}"))
                })
            {
                return Err(ConnectError::invalid_argument(format!(
                    "email for end users cannot end with {suffix}"
                )));
            }
        }
        if !valid_email(email) {
            return Err(ConnectError::invalid_argument(
                "invalid email: invalid email address",
            ));
        }
        if self
            .session
            .effective(workspace, now_seconds())
            .await
            .feature_enabled("FEATURE_USER_EMAIL_DOMAIN_RESTRICTION")
        {
            let profile = self.profile(workspace).await.map_err(|e| {
                ConnectError::internal(format!("failed to find workspace setting: {e}"))
            })?;
            if profile["enforceIdentityDomain"] == true
                && let Some(domains) = profile["domains"].as_array()
                && !domains.is_empty()
                && !domains.iter().any(|d| {
                    d.as_str()
                        .is_some_and(|s| email.ends_with(&format!("@{s}")))
                })
            {
                return Err(ConnectError::invalid_argument(format!(
                    "email {email:?} does not belong to allowed domains"
                )));
            }
        }
        Ok(Some(restriction))
    }

    pub async fn challenge(
        &self,
        user: &Principal,
        workspace: &str,
        factors: &LoginFactors,
        secret: &[u8],
    ) -> Result<Option<String>, ConnectError> {
        if factors.mfa_completion {
            return Ok(None);
        }
        let enabled = self
            .session
            .effective(workspace, now_seconds())
            .await
            .feature_enabled("FEATURE_TWO_FA");
        if !enabled
            || user
                .mfa
                .get_field_by_name("otp_secret")
                .unwrap()
                .as_str()
                .unwrap()
                .is_empty()
        {
            return Ok(None);
        }
        tokens::mint(
            &user.email,
            "",
            secret,
            now_seconds() as i64,
            300,
            TokenKind::Mfa {
                login_method: factors.method().name(),
            },
        )
        .map(Some)
        .map_err(|_| ConnectError::internal("failed to generate MFA temp token"))
    }
}
