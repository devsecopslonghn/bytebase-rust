//! Unauthenticated workload identity exchange. Never persist either token in audit.
use super::{
    password_credentials::valid_email,
    principal::machine_email,
    service::{AuthService, caller_ip},
    session_policy::now_seconds,
    tokens::{self, Actor, TokenKind},
    wif::WorkloadToken,
    wire::bytebase::v1::{ExchangeTokenRequest, ExchangeTokenResponse},
};
use crate::store::metadata_json;
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::json;
use std::time::Instant;

pub(super) const PATH: &str = "/bytebase.v1.AuthService/ExchangeToken";

impl AuthService {
    pub(super) async fn exchange(
        &self,
        ctx: RequestContext,
        input: ExchangeTokenRequest,
    ) -> ServiceResult<ExchangeTokenResponse> {
        super::validation::exchange(&input)?;
        let caller = self.optional_caller(ctx.headers()).await?;
        let start = Instant::now();
        let mut workspace = String::new();
        let result = self.exchange_inner(&input, &mut workspace).await;
        if workspace.is_empty()
            && let Some(identity) = &caller
        {
            workspace.clone_from(&identity.workspace);
        }
        if !workspace.is_empty() {
            let elapsed = start.elapsed();
            let mut request = json!({});
            if !input.email.is_empty() {
                request["email"] = json!(input.email);
            }
            let mut payload = json!({"parent":format!("workspaces/{workspace}"),"method":PATH,
                "severity":"INFO","request":request.to_string(),"latency":format!("{}.{:09}s",elapsed.as_secs(),elapsed.subsec_nanos()),
                "requestMetadata":{"callerIp":caller_ip(&ctx),"callerSuppliedUserAgent":ctx.header("user-agent").and_then(|h|h.to_str().ok()).unwrap_or_default()}});
            if !input.email.is_empty() {
                payload["resource"] = json!(input.email);
            }
            let actor = match &result {
                Ok((_, actor)) => {
                    payload["user"] =
                        json!(format!("workloadIdentities/{}", input.email.to_lowercase()));
                    payload["response"] = json!("{}");
                    Some(actor)
                }
                Err(error) => {
                    payload["status"] =
                        json!({"code":error.code.grpc_code(),"message":error.message});
                    if let Some(identity) = &caller {
                        payload["user"] = json!(identity.name);
                    }
                    caller.as_ref().and_then(|c| c.actor.as_ref())
                }
            };
            if let Some(actor) = actor {
                payload["federatedIdentity"] = json!({"issuer":actor.iss,"subject":actor.sub});
            }
            self.write_audit(workspace, payload).await;
        }
        let (access_token, _) = result?;
        Ok(Response::new(ExchangeTokenResponse {
            access_token,
            ..Default::default()
        }))
    }

    async fn exchange_inner(
        &self,
        input: &ExchangeTokenRequest,
        workspace: &mut String,
    ) -> Result<(String, Actor), ConnectError> {
        if input.token.is_empty() {
            return Err(ConnectError::invalid_argument("token is required"));
        }
        let email = &input.email;
        if email.is_empty() {
            return Err(ConnectError::invalid_argument("email is required"));
        }
        let invalid = |reason: &str| {
            ConnectError::invalid_argument(format!(
                "invalid workload identity email {email:?}: {reason}"
            ))
        };
        if !valid_email(email) {
            return Err(invalid("invalid email address"));
        }
        if !machine_email(email, "workload.bytebase.com") {
            return Err(invalid("email must end with workload.bytebase.com"));
        }
        let internal = |err: String| {
            ConnectError::internal(format!("failed to find workload identity: {err}"))
        };
        let row = self
            .pool
            .get()
            .await
            .map_err(|e| internal(e.to_string()))?
            .query_opt(
                "SELECT email,workspace,deleted,config::text FROM workload_identity WHERE email=$1",
                &[&email.to_lowercase()],
            )
            .await
            .map_err(|e| internal(e.to_string()))?
            .ok_or_else(|| {
                ConnectError::not_found(format!("workload identity {email:?} not found"))
            })?;
        let config = metadata_json::decode("bytebase.store.WorkloadIdentityConfig", row.get(3))
            .map_err(|e| internal(e.to_string()))?;
        *workspace = row.get(1);
        if row.get::<_, bool>(2) {
            return Err(ConnectError::unauthenticated(
                "workload identity has been deactivated",
            ));
        }
        let field = |name: &str| {
            config
                .get_field_by_name(name)
                .unwrap()
                .as_str()
                .unwrap()
                .to_owned()
        };
        let issuer = field("issuer_url");
        let allowed: Vec<_> = config
            .get_field_by_name("allowed_audiences")
            .unwrap()
            .as_list()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().to_owned())
            .collect();
        let denied =
            |err: String| ConnectError::unauthenticated(format!("token validation failed: {err}"));
        let token = WorkloadToken::parse(&input.token).map_err(denied)?;
        let keys = self
            .keys
            .fetch(&issuer, &field("jwks_url"))
            .await
            .map_err(|err| denied(format!("failed to fetch JWKS: {err}")))?;
        let now = now_seconds() as i64;
        let actor = token
            .verify(&keys, &issuer, &allowed, &field("subject_pattern"), now)
            .map_err(denied)?;
        let access = tokens::mint(
            row.get(0),
            workspace,
            self.secret.as_bytes(),
            now,
            0,
            TokenKind::Workload { actor: &actor },
        )
        .map_err(|_| ConnectError::internal("failed to generate access token"))?;
        Ok((access, actor))
    }
}
