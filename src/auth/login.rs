//! Handler core for the password, email-code and MFA-completion branches of Login.
use super::wire::bytebase::v1::{LoginRequest, LoginResponse, identity_provider_context::Context};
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
use connectrpc::{RequestContext, Response, ServiceResult};
use serde_json::{Value, json};
use std::time::Instant;

pub const LOGIN_PATH: &str = "/bytebase.v1.AuthService/Login";

#[derive(Default)]
struct LoginContext<'a> {
    caller: Option<super::service::Caller>,
    pub caller_ip: &'a str,
    pub user_agent: &'a str,
    pub origin: &'a str,
}

impl LoginRequest {
    fn audit_request(&self) -> Value {
        let mut request = json!({});
        if !self.email.is_empty() {
            request["email"] = json!(self.email);
        }
        if !self.idp_name.is_empty() {
            request["idpName"] = json!(self.idp_name);
        }
        if let Some(context) = self.idp_context.as_option() {
            request["idpContext"] = match &context.context {
                Some(Context::Oauth2Context(_)) => json!({"oauth2Context":{}}),
                Some(Context::OidcContext(_)) => json!({"oidcContext":{}}),
                None => json!({}),
            };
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

    pub(super) async fn login(
        &self,
        ctx: RequestContext,
        request: LoginRequest,
    ) -> ServiceResult<LoginResponse> {
        super::validation::login(&request)?;
        let caller = self.optional_caller(ctx.headers()).await?;
        let caller_ip = super::service::caller_ip(&ctx);
        let context = LoginContext {
            caller_ip: &caller_ip,
            user_agent: ctx
                .header("user-agent")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default(),
            origin: ctx
                .header("origin")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default(),
            caller,
        };
        let session = self.local_login(context, request).await?;
        let body = serde_json::from_value(session.response)
            .map_err(|_| ConnectError::internal("failed to encode login response"))?;
        let mut response = Response::new(body);
        for cookie in session.cookies {
            response = response
                .try_with_header("set-cookie", cookie)
                .map_err(|_| ConnectError::internal("invalid session cookie"))?;
        }
        Ok(response)
    }

    async fn local_login(
        &self,
        ctx: LoginContext<'_>,
        input: LoginRequest,
    ) -> Result<LoginSession, ConnectError> {
        let start = Instant::now();
        let mut workspace = String::new();
        let result = match self
            .authentication_workspace(input.workspace.as_deref())
            .await
        {
            Ok((preferred, resolved)) => {
                workspace = resolved;
                self.login_inner(&ctx, &input, preferred, &mut workspace)
                    .await
            }
            Err(error) => Err(error),
        };
        if workspace.is_empty()
            && let Some(caller) = &ctx.caller
        {
            workspace.clone_from(&caller.workspace);
        }
        if !workspace.is_empty() {
            let elapsed = start.elapsed();
            let mut resource = normalize_email(&input.email);
            if resource.is_empty()
                && let Some(caller) = &ctx.caller
            {
                resource.clone_from(&caller.email);
            }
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
            if let Some(caller) = ctx.caller {
                payload["user"] = json!(caller.name);
                if let Some(actor) = caller.actor {
                    payload["federatedIdentity"] = json!({"issuer":actor.iss,"subject":actor.sub});
                }
            }
            self.write_audit(workspace, payload).await;
        }
        result
    }

    async fn login_inner(
        &self,
        ctx: &LoginContext<'_>,
        input: &LoginRequest,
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
        } else if !input.idp_name.is_empty() {
            // Never use local credentials for a provider request, even with a password.
            let name = &input.idp_name;
            let mut parts = name.split('/');
            let (Some(prefix), Some(id), None) = (parts.next(), parts.next(), parts.next()) else {
                return Err(ConnectError::invalid_argument(format!(
                    "failed to get identity provider ID: invalid request {name:?}"
                )));
            };
            if prefix != "idps" || id.is_empty() {
                return Err(ConnectError::invalid_argument(format!(
                    "failed to get identity provider ID: invalid prefix \"idps/\" in request {name:?}"
                )));
            }
            let provider =
                crate::store::identity_provider::IdentityProviders::new(self.pool.clone())
                    .by_id(id)
                    .await
                    .map_err(|e| {
                        ConnectError::internal(format!("failed to get identity provider: {e}"))
                    })?
                    .ok_or_else(|| ConnectError::not_found("identity provider not found"))?;
            let session = SessionPolicy::new(self.pool.clone(), self.license.clone());
            let profile = LoginPolicy::new(session, self.saas)
                .profile(&provider.workspace)
                .await
                .map_err(|e| {
                    ConnectError::internal(format!("failed to get workspace setting: {e}"))
                })?;
            if profile.get_field_by_name("external_url").unwrap().as_str() == Some("") {
                return Err(ConnectError::failed_precondition(
                    "external URL isn't setup yet, see https://docs.bytebase.com/get-started/self-host/external-url",
                ));
            }
            match (provider.kind.as_str(), input.idp_context.context.as_ref()) {
                ("OAUTH2", Some(Context::Oauth2Context(_)))
                | ("OIDC", Some(Context::OidcContext(_)))
                | ("LDAP", _) => {
                    return Err(ConnectError::unimplemented(
                        "external identity provider login is unavailable",
                    ));
                }
                ("OAUTH2", _) => {
                    return Err(ConnectError::invalid_argument("missing OAuth2 context"));
                }
                ("OIDC", _) => return Err(ConnectError::invalid_argument("missing OIDC context")),
                (kind, _) => {
                    return Err(ConnectError::invalid_argument(format!(
                        "identity provider type {kind} not supported"
                    )));
                }
            }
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
            has_idp: !input.idp_name.is_empty(),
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
                context_workspace: ctx.caller.as_ref().map_or("", |c| c.workspace.as_str()),
                origin: ctx.origin,
                web: input.web,
                token,
                require_reset_password,
            })
            .await
    }
}
