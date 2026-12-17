//! Password Signup gates account lookup on the deployment and workspace policy.
use super::{
    login::LoginContext,
    login_policy::{LoginPolicy, validate_end_user_email},
    login_session::{FinalizeLogin, LoginSession},
    login_workspace::{LoginWorkspaceResolver, ProvisionSettings},
    password_credentials::{Onboarding, normalize_email},
    principal::PrincipalResolver,
    service::AuthService,
    session_policy::SessionPolicy,
    wire::bytebase::v1::SignupRequest,
};
use crate::store::workspaces::WorkspaceStore;
use connectrpc::ConnectError;
use prost_reflect::DynamicMessage;

pub(super) const SIGNUP_PATH: &str = "/bytebase.v1.AuthService/Signup";

pub(super) fn validate_password(
    password: &str,
    restriction: Option<&DynamicMessage>,
) -> Result<(), ConnectError> {
    let Some(policy) = restriction else {
        return Ok(());
    };
    let min = policy
        .get_field_by_name("min_length")
        .unwrap()
        .as_i32()
        .unwrap();
    // common.ValidatePassword uses Go len(string), which counts UTF-8 bytes.
    if password.len() < min.max(0) as usize {
        return Err(ConnectError::invalid_argument(format!(
            "password must be at least {min} characters long"
        )));
    }
    for (key, description, found) in [
        (
            "require_number",
            "number",
            password.bytes().any(|b| b.is_ascii_digit()),
        ),
        (
            "require_letter",
            "letter",
            password.bytes().any(|b| b.is_ascii_alphabetic()),
        ),
        (
            "require_uppercase_letter",
            "uppercase letter",
            password.bytes().any(|b| b.is_ascii_uppercase()),
        ),
        (
            "require_special_character",
            "special character",
            password
                .bytes()
                .any(|b| b.is_ascii_punctuation() && !matches!(b, b'`' | b'~')),
        ),
    ] {
        if !found && policy.get_field_by_name(key).unwrap().as_bool().unwrap() {
            return Err(ConnectError::invalid_argument(format!(
                "password must contain at least one {description}"
            )));
        }
    }
    Ok(())
}

impl AuthService {
    pub(super) async fn signup_inner(
        &self,
        ctx: &LoginContext<'_>,
        input: &SignupRequest,
        audit: &mut String,
    ) -> Result<LoginSession, ConnectError> {
        let email = normalize_email(&input.email);
        for (field, value) in [
            ("email", &email),
            ("title", &input.title),
            ("password", &input.password),
        ] {
            if value.is_empty() {
                return Err(ConnectError::invalid_argument(format!(
                    "{field} must be set"
                )));
            }
        }
        validate_end_user_email(&email)?;
        let denied = || ConnectError::permission_denied("sign up is disallowed for this workspace");
        if self.saas {
            return Err(denied());
        }
        *audit = WorkspaceStore::new(self.pool.clone())
            .singleton_id()
            .await
            .map_err(|e| ConnectError::internal(format!("failed to resolve workspace: {e}")))?;
        let settings = ProvisionSettings::from_env();
        let session = SessionPolicy::new(self.pool.clone(), self.license.clone());
        let policy = LoginPolicy::new(session.clone(), self.saas);
        let restriction = policy.restriction(audit, &settings.email_config).await?;
        if restriction.disallow_signup {
            return Err(denied());
        }
        let workspaces = LoginWorkspaceResolver::new(self.pool.clone(), self.saas);
        let (target, member) = workspaces.target(&email, "").await.map_err(|e| {
            ConnectError::internal(format!("failed to resolve target workspace: {e}"))
        })?;
        if PrincipalResolver::new(self.pool.clone())
            .user(&email)
            .await
            .map_err(|e| ConnectError::internal(format!("failed to find user by email: {e}")))?
            .is_some()
        {
            return Err(ConnectError::already_exists(format!(
                "email {} is already registered",
                input.email
            )));
        }
        validate_password(&input.password, restriction.password_restriction.as_ref())?;
        let workspace = workspaces
            .provision(&email, target, member, &settings)
            .await
            .map_err(|e| ConnectError::internal(format!("failed to provision workspace: {e}")))?;
        let user = self
            .create_login_user(
                email,
                input.title.clone(),
                String::new(),
                Onboarding::Signup(input.password.clone()),
            )
            .await?;
        let token = policy
            .generate_login_token(&user, &workspace, self.secret.as_bytes())
            .await
            .map_err(|e| ConnectError::internal(format!("failed to generate access token: {e}")))?;
        session
            .finalize_login(FinalizeLogin {
                user: &user,
                workspace: &workspace,
                context_workspace: ctx.caller.as_ref().map_or("", |c| c.workspace.as_str()),
                origin: ctx.origin,
                web: true,
                token,
                require_reset_password: false,
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::metadata_json;
    #[test]
    fn password_rules_in_source_order() {
        let rules=metadata_json::decode("bytebase.store.WorkspaceProfileSetting.PasswordRestriction",
            r#"{"minLength":8,"requireNumber":true,"requireLetter":true,"requireUppercaseLetter":true,"requireSpecialCharacter":true}"#).unwrap();
        for (value, expected) in [
            ("1", "8 characters"),
            ("ABCDEFGH", "number"),
            ("12345678", "letter"),
            ("abcdefg1", "uppercase letter"),
            ("A123456~", "special character"),
        ] {
            assert!(
                validate_password(value, Some(&rules))
                    .unwrap_err()
                    .message
                    .expect("password validation message")
                    .contains(expected)
            );
        }
        assert!(validate_password("éééA1!", Some(&rules)).is_ok());
    }
}
