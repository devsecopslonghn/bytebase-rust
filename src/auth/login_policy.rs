//! Post-authentication Login checks. Credential verification must precede this stage.
use super::{
    mfa_credentials::LoginMethod,
    password_credentials::valid_email,
    principal::{Principal, PrincipalKind, PrincipalResolver, machine_email},
    session_policy::{PASSWORD_FEATURE, SessionPolicy, now_seconds},
    tokens::{self, TokenKind},
};
use crate::store::metadata_json;
use connectrpc::ConnectError;
use prost_reflect::DynamicMessage;
use serde::Serialize;
use serde_json::Value;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Restriction {
    pub disallow_signup: bool,
    pub disallow_password_signin: bool,
    pub allow_email_code_signin: bool,
    pub password_reset_enabled: bool,
    pub password_restriction: Option<DynamicMessage>,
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

    pub(crate) async fn profile(&self, workspace: &str) -> Result<DynamicMessage, String> {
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
        Ok(profile)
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
            password_restriction: Some(
                metadata_json::decode(
                    "bytebase.store.WorkspaceProfileSetting.PasswordRestriction",
                    r#"{"minLength":8}"#,
                )
                .expect("pinned password restriction"),
            ),
        };
        if !workspace.is_empty() {
            let profile = self.profile(workspace).await.map_err(|e| {
                ConnectError::internal(format!(
                    "failed to find profile setting for workspace {workspace}: {e}"
                ))
            })?;
            let plan = self.session.effective(workspace, now_seconds()).await;
            let flag = |name: &str| profile.get_field_by_name(name).unwrap().as_bool().unwrap();
            result.disallow_signup = flag("disallow_signup")
                && plan.feature_enabled("FEATURE_DISALLOW_SELF_SERVICE_SIGNUP");
            result.disallow_password_signin = flag("disallow_password_signin")
                && plan.feature_enabled("FEATURE_DISALLOW_PASSWORD_SIGNIN");
            result.allow_email_code_signin = flag("allow_email_code_signin");
            if plan.feature_enabled(PASSWORD_FEATURE) {
                result.password_restriction =
                    profile.has_field_by_name("password_restriction").then(|| {
                        profile
                            .get_field_by_name("password_restriction")
                            .unwrap()
                            .as_message()
                            .unwrap()
                            .clone()
                    });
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
        self.validate_email(&user.email, workspace).await?;
        Ok(Some(restriction))
    }

    pub(super) async fn validate_email(
        &self,
        email: &str,
        workspace: &str,
    ) -> Result<(), ConnectError> {
        self.validate_email_domains(email, workspace, false).await
    }

    pub(super) async fn validate_email_domains(
        &self,
        email: &str,
        workspace: &str,
        always_check: bool,
    ) -> Result<(), ConnectError> {
        validate_end_user_email(email)?;
        if self
            .session
            .effective(workspace, now_seconds())
            .await
            .feature_enabled("FEATURE_USER_EMAIL_DOMAIN_RESTRICTION")
        {
            let profile = self.profile(workspace).await.map_err(|e| {
                ConnectError::internal(format!("failed to find workspace setting: {e}"))
            })?;
            let profile: Value =
                serde_json::to_value(profile).map_err(|e| ConnectError::internal(e.to_string()))?;
            if (always_check || profile["enforceIdentityDomain"] == true)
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
        Ok(())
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

fn unix_nanos(time: SystemTime) -> i128 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_nanos() as i128,
        Err(e) => -(e.duration().as_nanos() as i128),
    }
}

impl LoginPolicy {
    /// MFA completion must pass the original, signed method even when the request has no password.
    pub async fn needs_password_reset(
        &self,
        user: &Principal,
        workspace: &str,
        method: LoginMethod,
        restriction: Option<&Restriction>,
        email_config: &str,
    ) -> bool {
        if user.kind != PrincipalKind::EndUser || method != LoginMethod::Password {
            return false;
        }
        let loaded;
        let restriction = match restriction {
            Some(r) => r,
            None => {
                loaded = match self.restriction(workspace, email_config).await {
                    Ok(r) => r,
                    Err(_) => {
                        eprintln!("failed to get workspace restriction for password reset");
                        return false;
                    }
                };
                &loaded
            }
        };
        if restriction.disallow_password_signin {
            return false;
        }
        let Some(password) = &restriction.password_restriction else {
            return false;
        };
        if !user.profile.has_field_by_name("last_login_time") {
            if !password
                .get_field_by_name("require_reset_password_for_first_login")
                .unwrap()
                .as_bool()
                .unwrap()
            {
                return false;
            }
            return match PrincipalResolver::new(self.session.pool.clone())
                .count_iam_users(workspace, self.saas)
                .await
            {
                Ok(count) => count > 1,
                Err(_) => {
                    eprintln!("failed to count workspace IAM users for password reset");
                    false
                }
            };
        }
        if !password.has_field_by_name("password_rotation") {
            return false;
        }
        let changed = if user.profile.has_field_by_name("last_change_password_time") {
            let field = user
                .profile
                .get_field_by_name("last_change_password_time")
                .unwrap();
            let timestamp = field.as_message().unwrap();
            i128::from(
                timestamp
                    .get_field_by_name("seconds")
                    .unwrap()
                    .as_i64()
                    .unwrap(),
            ) * 1_000_000_000
                + i128::from(
                    timestamp
                        .get_field_by_name("nanos")
                        .unwrap()
                        .as_i32()
                        .unwrap(),
                )
        } else {
            unix_nanos(user.created_at)
        };
        let (_, rotation) = super::session_policy::duration(password, "password_rotation");
        changed + i128::from(rotation) < unix_nanos(SystemTime::now())
    }
}

impl LoginPolicy {
    pub async fn generate_login_token(
        &self,
        user: &Principal,
        workspace: &str,
        secret: &[u8],
    ) -> Result<String, ConnectError> {
        let durations = self.session.durations(workspace, now_seconds()).await;
        let kind = match user.kind {
            PrincipalKind::EndUser => TokenKind::Web,
            PrincipalKind::ServiceAccount => TokenKind::Api,
            PrincipalKind::WorkloadIdentity => {
                return Err(ConnectError::unauthenticated(
                    "user type WORKLOAD_IDENTITY cannot login",
                ));
            }
        };
        let now = unix_nanos(SystemTime::now());
        let issued = (now / 1_000_000_000) as i64;
        let expires = ((now + i128::from(durations.access_ns)) / 1_000_000_000) as i64;
        tokens::mint(
            &user.email,
            workspace,
            secret,
            issued,
            expires - issued,
            kind,
        )
        .map_err(|e| ConnectError::internal(format!("failed to generate access token: {e}")))
    }
}

pub(super) fn validate_end_user_email(email: &str) -> Result<(), ConnectError> {
    for suffix in ["service.bytebase.com", "workload.bytebase.com"] {
        if machine_email(email, suffix) {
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
    Ok(())
}
