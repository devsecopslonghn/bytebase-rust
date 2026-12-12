use super::{
    headers,
    principal::{PrincipalKind, PrincipalResolver},
    tokens,
};
use crate::store::{metadata_json, web_refresh_tokens::WebRefreshTokens};
use axum::{
    extract::{ConnectInfo, Request},
    http::{Method, StatusCode},
    middleware::Next,
    response::Response as HttpResponse,
};
use buffa_types::google::protobuf::Empty;
use connectrpc::{ConnectError, RequestContext, Response, Router, ServiceResult, handler_fn};
use deadpool_postgres::Pool;
use serde_json::json;
use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

pub const LOGOUT_PATH: &str = "/bytebase.v1.AuthService/Logout";
#[derive(Clone)]
pub struct AuthService {
    pub(super) pool: Pool,
    pub(super) secret: Arc<str>,
    pub(super) saas: bool,
    pub(super) license: super::session_policy::LicenseVerifier,
}
impl AuthService {
    pub async fn load(
        pool: Pool,
        saas: bool,
        mode: super::session_policy::LicenseMode,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let payload: String = pool
            .get()
            .await?
            .query_one("SELECT payload::text FROM server_config LIMIT 1", &[])
            .await?
            .try_get(0)?;
        let config = metadata_json::decode("bytebase.store.ServerConfigPayload", &payload)?;
        let secret = config
            .get_field_by_name("auth_secret")
            .unwrap()
            .as_str()
            .unwrap()
            .to_owned();
        Ok(Self {
            pool,
            secret: secret.into(),
            saas,
            license: super::session_policy::LicenseVerifier::source(mode),
        })
    }
    async fn logout(&self, ctx: RequestContext, _: Empty) -> ServiceResult<Empty> {
        let access = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs_f64();
        let identity = if let Ok(claims) =
            tokens::verify_for_general_api(&access, self.secret.as_bytes(), now)
        {
            PrincipalResolver::new(self.pool.clone())
                .resolve(&claims.subject, &claims.workspace_id, self.saas)
                .await
                .ok()
                .map(|principal| (principal, claims))
        } else {
            None
        };
        let start = Instant::now();
        let token = headers::refresh_token(ctx.headers());
        if !token.is_empty()
            && let Err(error) = WebRefreshTokens::new(self.pool.clone())
                .delete(&tokens::hash_token(&token))
                .await
        {
            eprintln!("failed to delete refresh token: {error}");
        }
        let response = Response::new(Empty::default())
            .with_header("set-cookie", headers::CLEAR_ACCESS)
            .with_header("set-cookie", headers::CLEAR_REFRESH);
        if let Some((principal, claims)) = identity {
            let prefix = match principal.kind {
                PrincipalKind::EndUser => "users/",
                PrincipalKind::ServiceAccount => "serviceAccounts/",
                PrincipalKind::WorkloadIdentity => "workloadIdentities/",
            };
            let caller = ctx
                .header("x-real-ip")
                .and_then(|v| v.to_str().ok())
                .filter(|v| !v.is_empty())
                .or_else(|| {
                    ctx.header("x-forwarded-for")
                        .and_then(|v| v.to_str().ok())
                        .filter(|v| !v.is_empty())
                })
                .map(str::to_owned)
                .unwrap_or_else(|| {
                    ctx.extensions()
                        .get::<ConnectInfo<SocketAddr>>()
                        .map(|v| v.0.ip().to_string())
                        .unwrap_or_default()
                });
            let elapsed = start.elapsed();
            let mut payload = json!({"parent":format!("workspaces/{}",claims.workspace_id),"method":LOGOUT_PATH,"user":format!("{prefix}{}",principal.email),"severity":"INFO","request":"{}","response":"{}","latency":format!("{}.{:09}s",elapsed.as_secs(),elapsed.subsec_nanos()),"requestMetadata":{"callerIp":caller,"callerSuppliedUserAgent":ctx.header("user-agent").and_then(|v|v.to_str().ok()).unwrap_or("")}});
            if let Some(actor) = claims.actor {
                payload["federatedIdentity"] = json!({"issuer":actor.iss,"subject":actor.sub});
            }
            self.write_audit(claims.workspace_id, payload).await;
        }
        Ok(response)
    }
    pub(super) async fn write_audit(&self, workspace: String, payload: serde_json::Value) {
        // Unary source auditing is best effort and outlives request cancellation.
        let pool = self.pool.clone();
        let write = tokio::spawn(async move {
            let parsed = metadata_json::decode("bytebase.store.AuditLog", &payload.to_string())
                .map_err(|e| e.to_string())?;
            let canonical = serde_json::to_string(&parsed).map_err(|e| e.to_string())?;
            pool.get()
                .await
                .map_err(|e| e.to_string())?
                .execute(
                    "INSERT INTO audit_log (workspace,payload) VALUES ($1,$2::text::jsonb)",
                    &[&workspace, &canonical],
                )
                .await
                .map_err(|e| e.to_string())?;
            Ok::<_, String>(())
        });
        if let Err(error) = write.await.unwrap_or_else(|e| Err(e.to_string())) {
            eprintln!("audit interceptor: failed to create audit log: {error}");
        }
    }
    pub fn routes(self) -> axum::Router {
        use super::wire::bytebase::v1::{AuthenticationInfo, GetAuthenticationInfoRequest};
        let info = self.clone();
        let gateway = super::gateway::routes(self.clone());
        let logout = self.clone();
        let connect = Router::new()
            .route::<_, GetAuthenticationInfoRequest, AuthenticationInfo>(
                "bytebase.v1.AuthService",
                "GetAuthenticationInfo",
                handler_fn(move |_, request: GetAuthenticationInfoRequest| {
                    let service = info.clone();
                    async move {
                        service
                            .authentication_info(&request.workspace)
                            .await
                            .map(Response::new)
                    }
                }),
            )
            .route::<_, Empty, Empty>(
                "bytebase.v1.AuthService",
                "Logout",
                handler_fn(move |ctx, request| {
                    let service = logout.clone();
                    async move { service.logout(ctx, request).await }
                }),
            )
            .route::<_, Empty, Empty>(
                "bytebase.v1.AuthService",
                "Refresh",
                handler_fn(move |ctx, request| {
                    let service = self.clone();
                    async move { service.refresh(ctx, request).await }
                }),
            );
        let service = connect
            .into_axum_service()
            .with_limits(connectrpc::Limits::unlimited())
            .with_compression_policy(
                connectrpc::compression::CompressionPolicy::default().with_min_size(0),
            );
        axum::Router::new()
            .route_service(super::authentication_info::INFO_PATH, service.clone())
            .route_service(LOGOUT_PATH, service.clone())
            .route_service(super::refresh::REFRESH_PATH, service)
            .layer(axum::middleware::from_fn(compat))
            .merge(gateway)
    }
}
async fn compat(mut request: Request, next: Next) -> HttpResponse {
    if request.method() == Method::GET {
        return HttpResponse::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .header("allow", "POST")
            .body(axum::body::Body::empty())
            .unwrap();
    }
    if request
        .headers()
        .get("content-encoding")
        .is_some_and(|v| v == "gzip")
        && request
            .headers()
            .get("accept-encoding")
            .is_none_or(|v| v == "identity" || v.is_empty())
    {
        request.headers_mut().insert(
            "accept-encoding",
            axum::http::HeaderValue::from_static("gzip"),
        );
    }
    if request.uri().path() == super::refresh::REFRESH_PATH
        && let Some(value) = request
            .headers()
            .get("connect-timeout-ms")
            .and_then(|v| v.to_str().ok())
        && value.len() <= 10
        && !value.is_empty()
        && value.bytes().all(|b| b.is_ascii_digit())
        && let Ok(millis) = value.parse::<u64>()
        && let Some(deadline) = Instant::now().checked_add(std::time::Duration::from_millis(millis))
    {
        request
            .extensions_mut()
            .insert(super::refresh::RefreshDeadline(deadline));
        request.headers_mut().remove("connect-timeout-ms");
    }
    let content_type = request.headers().get("content-type").cloned();
    let mut response = next.run(request).await;
    if response.status().is_success()
        && let Some(content_type) = content_type
        && content_type
            .to_str()
            .is_ok_and(|v| v.starts_with("application/json;"))
    {
        response.headers_mut().insert("content-type", content_type);
    }
    response
}
