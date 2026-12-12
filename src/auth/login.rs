//! Handler core for the password, email-code and MFA-completion branches of Login.
use super::{
    login_policy::{LoginFactors, LoginPolicy},
    login_session::{FinalizeLogin, LoginSession},
    login_workspace::{LoginWorkspaceResolver, ProvisionSettings},
    mfa_credentials::{LoginMethod, MfaCredentials},
    password_credentials::{PasswordCredentials, normalize_email},
    service::AuthService,
    session_policy::{SessionPolicy, now_seconds},
    tokens,
};
use crate::store::workspaces::WorkspaceStore;
use connectrpc::ConnectError;
use serde::Deserialize;
use serde_json::{Value, json};
use std::time::Instant;

pub const LOGIN_PATH: &str = "/bytebase.v1.AuthService/Login";

/// Credential material must never be logged. External methods have separate authentication flows.
#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct LocalLoginRequest {
    pub email: String,
    pub password: String,
    pub web: bool,
    pub workspace: Option<String>,
    pub email_code: Option<String>,
    pub otp_code: Option<String>,
    pub recovery_code: Option<String>,
    pub mfa_temp_token: Option<String>,
}

#[derive(Default)]
pub struct LoginContext<'a> {
    pub workspace: &'a str,
    pub caller_ip: &'a str,
    pub user_agent: &'a str,
    pub origin: &'a str,
}

impl LocalLoginRequest {
    fn audit_request(&self) -> Value {
        let mut request = json!({});
        if !self.email.is_empty() {
            request["email"] = json!(self.email);
        }
        if self.web {
            request["web"] = json!(true);
        }
        if let Some(name) = &self.workspace {
            request["workspace"] = json!(name);
        }
        for (key, present) in [
            ("emailCode", self.email_code.is_some()),
            ("otpCode", self.otp_code.is_some()),
            ("recoveryCode", self.recovery_code.is_some()),
            ("mfaTempToken", self.mfa_temp_token.is_some()),
        ] {
            if present {
                request[key] = json!("");
            }
        }
        request
    }
}

fn audit_response(response: &Value) -> Value {
    let mut result = json!({});
    if response.get("mfaTempToken").is_some() {
        result["mfaTempToken"] = json!("");
    }
    if response["requireResetPassword"] == true {
        result["requireResetPassword"] = json!(true);
    }
    if let Some(user) = response.get("user") {
        let mut fields = json!({});
        for key in ["name", "state", "email", "title", "workspace", "mfaEnabled"] {
            if let Some(value) = user.get(key) {
                fields[key] = value.clone();
            }
        }
        result["user"] = fields;
    }
    result
}

impl AuthService {
    /// Return the explicit hint and the independently resolved pre-auth audit workspace.
    pub async fn authentication_workspace<'a>(
        &self,
        name: Option<&'a str>,
    ) -> Result<(&'a str, String), ConnectError> {
        let workspaces = WorkspaceStore::new(self.pool.clone());
        let name = name.unwrap_or_default();
        let internal = |e: String| ConnectError::internal(format!("failed to get workspace: {e}"));
        if name.is_empty() {
            let id = if self.saas {
                String::new()
            } else {
                workspaces.singleton_id().await.map_err(internal)?
            };
            return Ok(("", id));
        }
        let mut parts = name.split('/');
        let (Some(prefix), Some(id), None) = (parts.next(), parts.next(), parts.next()) else {
            return Err(ConnectError::invalid_argument(format!(
                "invalid request {name:?}"
            )));
        };
        if prefix != "workspaces" || id.is_empty() {
            return Err(ConnectError::invalid_argument(format!(
                "invalid prefix \"workspaces/\" in request {name:?}"
            )));
        }
        let workspace = workspaces
            .active_id(Some(id))
            .await
            .map_err(internal)?
            .ok_or_else(|| {
                ConnectError::invalid_argument(format!("workspace {name:?} not found"))
            })?;
        Ok((id, workspace))
    }

    pub async fn local_login(
        &self,
        ctx: LoginContext<'_>,
        input: LocalLoginRequest,
    ) -> Result<LoginSession, ConnectError> {
        let start = Instant::now();
        let (preferred, mut workspace) = self
            .authentication_workspace(input.workspace.as_deref())
            .await?;
        let result = self
            .login_inner(&ctx, &input, preferred, &mut workspace)
            .await;
        if !workspace.is_empty() {
            let elapsed = start.elapsed();
            let mut resource = normalize_email(&input.email);
            if resource.is_empty()
                && let Some(token) = &input.mfa_temp_token
                && let Ok((email, _)) =
                    tokens::verify_mfa(token, self.secret.as_bytes(), now_seconds())
            {
                resource = email;
            }
            let mut payload = json!({"parent":format!("workspaces/{workspace}"),"resource":resource,"method":LOGIN_PATH,
            "severity":"INFO","request":input.audit_request().to_string(),"latency":format!("{}.{:09}s",elapsed.as_secs(),elapsed.subsec_nanos()),
            "requestMetadata":{"callerIp":ctx.caller_ip,"callerSuppliedUserAgent":ctx.user_agent}});
            match &result {
                Ok(session) => {
                    if let Some(user) = session.response["user"]["name"].as_str() {
                        payload["user"] = json!(user);
                    }
                    payload["response"] = json!(audit_response(&session.response).to_string());
                }
                Err(e) => {
                    payload["status"] = json!({"code":e.code.grpc_code(),"message":e.message})
                }
            }
            self.write_audit(workspace, payload).await;
        }
        result
    }

    async fn login_inner(
        &self,
        ctx: &LoginContext<'_>,
        input: &LocalLoginRequest,
        preferred: &str,
        audit_workspace: &mut String,
    ) -> Result<LoginSession, ConnectError> {
        let mfa = input.mfa_temp_token.as_deref().filter(|v| !v.is_empty());
        let code = input.email_code.as_deref().filter(|v| !v.is_empty());
        let settings = ProvisionSettings::from_env();
        let (user, method) = if let Some(token) = mfa {
            MfaCredentials::new(self.pool.clone())
                .complete(
                    token,
                    self.secret.as_bytes(),
                    input.otp_code.as_deref(),
                    input.recovery_code.as_deref(),
                )
                .await?
        } else if let Some(code) = code {
            if !input.password.is_empty() {
                return Err(ConnectError::invalid_argument(
                    "email_code is mutually exclusive with password and idp_name",
                ));
            }
            (
                self.authenticate_email_code(&input.email, code, preferred, &settings)
                    .await?,
                LoginMethod::EmailCode,
            )
        } else {
            (
                PasswordCredentials::new(self.pool.clone())
                    .verify(&input.email, input.password.as_bytes())
                    .await?,
                LoginMethod::Password,
            )
        };
        let workspace = LoginWorkspaceResolver::new(self.pool.clone(), self.saas)
            .for_login(&user, preferred, input.web, &settings)
            .await?;
        audit_workspace.clone_from(&workspace);
        let session = SessionPolicy::new(self.pool.clone(), self.license.clone());
        let policy = LoginPolicy::new(session.clone(), self.saas);
        let factors = LoginFactors {
            has_password: !input.password.is_empty(),
            has_email_code: code.is_some(),
            has_idp: false,
            mfa_completion: mfa.is_some(),
        };
        let restriction = policy
            .validate(&user, &workspace, &factors, &settings.email_config)
            .await?;
        if let Some(token) = policy
            .challenge(&user, &workspace, &factors, self.secret.as_bytes())
            .await?
        {
            return Ok(LoginSession {
                response: json!({"mfaTempToken":token}),
                cookies: Vec::new(),
            });
        }
        let token = policy
            .generate_login_token(&user, &workspace, self.secret.as_bytes())
            .await?;
        let require_reset_password = policy
            .needs_password_reset(
                &user,
                &workspace,
                method,
                restriction.as_ref(),
                &settings.email_config,
            )
            .await;
        session
            .finalize_login(FinalizeLogin {
                user: &user,
                workspace: &workspace,
                context_workspace: ctx.workspace,
                origin: ctx.origin,
                web: input.web,
                token,
                require_reset_password,
            })
            .await
    }
}
