//! Login and Signup share session responses and audit metadata.
use super::wire::bytebase::v1::{
    LoginRequest, LoginResponse, SignupRequest, identity_provider_context::Context,
};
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
pub(super) struct LoginContext<'a> {
    pub caller: Option<super::service::Caller>,
    pub caller_ip: &'a str,
    pub user_agent: &'a str,
    pub origin: &'a str,
}

enum SessionRequest<'a> {
    Login(&'a LoginRequest),
    Signup(&'a SignupRequest),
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

pub(super) fn audit_response(response: &Value) -> Value {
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
        let id = workspace_id(name)?;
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
        self.session_request(ctx, SessionRequest::Login(&request))
            .await
    }

    pub(super) async fn signup(
        &self,
        ctx: RequestContext,
        request: SignupRequest,
    ) -> ServiceResult<LoginResponse> {
        super::validation::signup(&request)?;
        self.session_request(ctx, SessionRequest::Signup(&request))
            .await
    }

    async fn session_request(
        &self,
        ctx: RequestContext,
        request: SessionRequest<'_>,
    ) -> ServiceResult<LoginResponse> {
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
        Self::session_response(session)
    }

    pub(super) fn session_response(session: LoginSession) -> ServiceResult<LoginResponse> {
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
        input: SessionRequest<'_>,
    ) -> Result<LoginSession, ConnectError> {
        let start = Instant::now();
        let mut workspace = String::new();
        let result = match input {
            SessionRequest::Login(input) => match self
                .authentication_workspace(input.workspace.as_deref())
                .await
            {
                Ok((preferred, resolved)) => {
                    workspace = resolved;
                    self.login_inner(&ctx, input, preferred, &mut workspace)
                        .await
                }
                Err(error) => Err(error),
            },
            SessionRequest::Signup(input) => self.signup_inner(&ctx, input, &mut workspace).await,
        };
        // First Signup can create the workspace after the initial audit lookup.
        if workspace.is_empty()
            && let Ok(session) = &result
            && let Some(id) = session.response["user"]["workspace"]
                .as_str()
                .and_then(|name| name.strip_prefix("workspaces/"))
                .filter(|id| !id.is_empty() && !id.contains('/'))
        {
            workspace = id.to_owned();
        }
        if workspace.is_empty()
            && let Some(caller) = &ctx.caller
        {
            workspace.clone_from(&caller.workspace);
        }
        if !workspace.is_empty() {
            let elapsed = start.elapsed();
            let (method, request, mut resource, mfa) = match input {
                SessionRequest::Login(input) => (
                    LOGIN_PATH,
                    input.audit_request(),
                    normalize_email(&input.email),
                    input.mfa_temp_token.as_ref(),
                ),
                SessionRequest::Signup(input) => {
                    let mut request = json!({});
                    if !input.email.is_empty() {
                        request["email"] = json!(input.email);
                    }
                    if !input.title.is_empty() {
                        request["title"] = json!(input.title);
                    }
                    (
                        super::signup::SIGNUP_PATH,
                        request,
                        input.email.clone(),
                        None,
                    )
                }
            };
            if resource.is_empty()
                && let Some(caller) = &ctx.caller
            {
                resource.clone_from(&caller.email);
            }
            if resource.is_empty()
                && let Some(token) = mfa
                && let Ok((email, _)) =
                    tokens::verify_mfa(token, self.secret.as_bytes(), now_seconds())
            {
                resource = email;
            }
            let mut payload = json!({"parent":format!("workspaces/{workspace}"),"resource":resource,"method":method,
            "severity":"INFO","request":request.to_string(),"latency":format!("{}.{:09}s",elapsed.as_secs(),elapsed.subsec_nanos()),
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
            (
                self.authenticate_provider(input, &settings).await?,
                LoginMethod::Idp,
            )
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

pub(super) fn workspace_id(name: &str) -> Result<&str, ConnectError> {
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
    Ok(id)
}
