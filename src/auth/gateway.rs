//! REST bindings from the v1 authentication and actuator HTTP annotations.
use super::{
    gateway_json,
    service::AuthService,
    wire::bytebase::v1::{
        ExchangeTokenRequest, LoginRequest, RequestPasswordResetRequest, ResetPasswordRequest,
        SendEmailLoginCodeRequest, SignupRequest, SwitchWorkspaceRequest,
    },
};
use axum::{
    Json, Router,
    extract::{Path, Request, State},
    http::{HeaderMap, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::any,
};
use buffa_types::google::protobuf::Empty;
use connectrpc::{ConnectError, RequestContext, ServiceResult};
use serde_json::json;

pub(super) fn routes(service: AuthService) -> Router {
    Router::new()
        .route("/v1/auth:switchWorkspace", any(session))
        .route("/v1/auth:requestPasswordReset", any(session))
        .route("/v1/auth:sendEmailLoginCode", any(session))
        .route("/v1/auth:resetPassword", any(session))
        .route("/v1/auth:exchangeToken", any(session))
        .route("/v1/auth/signup", any(session))
        .route("/v1/auth/login", any(session))
        .route("/v1/auth/refresh", any(session))
        .route("/v1/auth/logout", any(session))
        .route("/v1/actuator/info", any(actuator))
        .route("/v1/auth/info", any(info))
        .route("/v1/workspaces/{workspace}/auth/info", any(scoped_info))
        .with_state(service)
}

fn gateway_error(error: ConnectError) -> Response {
    let mut body = json!({"code":error.code.grpc_code(),"message":error.message});
    if !error.details.is_empty() {
        let mut details = Vec::new();
        for detail in error.details {
            if let Some(mut value) = detail.debug {
                value["@type"] = json!(format!("type.googleapis.com/{}", detail.type_url));
                details.push(value);
            }
        }
        if !details.is_empty() {
            body["details"] = json!(details);
        }
    }
    (error.code.http_status(), Json(body)).into_response()
}

fn gateway_response<T: serde::Serialize>(result: ServiceResult<T>) -> Response {
    match result {
        Err(error) => gateway_error(error),
        Ok(data) => {
            let mut response = Json(data.body).into_response();
            for cookie in data.headers.get_all("set-cookie") {
                response.headers_mut().append("set-cookie", cookie.clone());
            }
            response
        }
    }
}

async fn session(State(service): State<AuthService>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    if parts.method != Method::POST {
        return method_error(parts.method, parts.uri);
    }
    let Ok(body) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    match parts.uri.path() {
        "/v1/auth:switchWorkspace" => {
            match gateway_json::decode::<SwitchWorkspaceRequest>(
                "bytebase.v1.SwitchWorkspaceRequest",
                &body,
            ) {
                Ok(input) => gateway_response(service.switch_workspace(ctx, input).await),
                Err(error) => gateway_error(error),
            }
        }
        "/v1/auth:requestPasswordReset" => {
            match gateway_json::decode::<RequestPasswordResetRequest>(
                "bytebase.v1.RequestPasswordResetRequest",
                &body,
            ) {
                Ok(input) => gateway_response(
                    service
                        .send_code(
                            ctx,
                            input.email,
                            input.workspace,
                            super::send_code::Purpose::Reset,
                        )
                        .await,
                ),
                Err(error) => gateway_error(error),
            }
        }
        "/v1/auth:sendEmailLoginCode" => {
            match gateway_json::decode::<SendEmailLoginCodeRequest>(
                "bytebase.v1.SendEmailLoginCodeRequest",
                &body,
            ) {
                Ok(input) => gateway_response(
                    service
                        .send_code(
                            ctx,
                            input.email,
                            input.workspace,
                            super::send_code::Purpose::Login,
                        )
                        .await,
                ),
                Err(error) => gateway_error(error),
            }
        }
        "/v1/auth:resetPassword" => {
            match gateway_json::decode::<ResetPasswordRequest>(
                "bytebase.v1.ResetPasswordRequest",
                &body,
            ) {
                Ok(input) => gateway_response(service.reset_password(ctx, input).await),
                Err(error) => gateway_error(error),
            }
        }
        "/v1/auth:exchangeToken" => {
            match gateway_json::decode::<ExchangeTokenRequest>(
                "bytebase.v1.ExchangeTokenRequest",
                &body,
            ) {
                Ok(input) => gateway_response(service.exchange(ctx, input).await),
                Err(error) => gateway_error(error),
            }
        }
        "/v1/auth/signup" => {
            match gateway_json::decode::<SignupRequest>("bytebase.v1.SignupRequest", &body) {
                Ok(input) => gateway_response(service.signup(ctx, input).await),
                Err(error) => gateway_error(error),
            }
        }
        "/v1/auth/login" => {
            match gateway_json::decode::<LoginRequest>("bytebase.v1.LoginRequest", &body) {
                Ok(input) => gateway_response(service.login(ctx, input).await),
                Err(error) => gateway_error(error),
            }
        }
        "/v1/auth/logout" => {
            match gateway_json::decode::<Empty>("bytebase.v1.LogoutRequest", &body) {
                Ok(input) => gateway_response(service.logout(ctx, input).await),
                Err(error) => gateway_error(error),
            }
        }
        "/v1/auth/refresh" => {
            match gateway_json::decode::<Empty>("bytebase.v1.RefreshRequest", &body) {
                Ok(input) => gateway_response(service.refresh(ctx, input).await),
                Err(error) => gateway_error(error),
            }
        }
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

fn method_error(method: Method, uri: Uri) -> Response {
    let message =
        format!("not_found: gateway routing error 405: request method {method}, URI {uri}");
    (
        StatusCode::METHOD_NOT_ALLOWED,
        Json(json!({"code":2,"message":message})),
    )
        .into_response()
}

// net/url rejects malformed escapes even in ignored parameters.
fn query_workspace(query: &str) -> Result<String, String> {
    let mut names = Vec::new();
    for pair in query.split('&') {
        if pair.contains(';') {
            return Err("invalid semicolon separator in query".into());
        }
        for component in pair.splitn(2, '=') {
            for (i, _) in component.match_indices('%') {
                let escape = &component.as_bytes()[i..];
                if escape.len() < 3 || !escape[1..3].iter().all(u8::is_ascii_hexdigit) {
                    let invalid = String::from_utf8_lossy(&escape[..3.min(escape.len())]);
                    return Err(format!("invalid URL escape {invalid:?}"));
                }
            }
        }
        for (name, value) in form_urlencoded::parse(pair.as_bytes()) {
            if name == "workspace" {
                names.push(value);
            }
        }
    }
    if names.len() > 1 {
        return Err(format!(
            "too many values for field \"workspace\": {}",
            names.join(", ")
        ));
    }
    Ok(names.pop().unwrap_or_default().into_owned())
}

async fn actuator(
    State(service): State<AuthService>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    if method != Method::GET {
        return method_error(method, uri);
    }
    gateway_response(service.actuator_info(&headers).await)
}

async fn info(
    State(service): State<AuthService>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    if method != Method::GET {
        return method_error(method, uri);
    }
    match query_workspace(uri.query().unwrap_or_default()) {
        Ok(name) => render(service, &headers, &name).await,
        Err(message) => gateway_error(ConnectError::invalid_argument(message)),
    }
}

async fn scoped_info(
    State(service): State<AuthService>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if method != Method::GET {
        return method_error(method, uri);
    }
    render(service, &headers, &format!("workspaces/{id}")).await
}

async fn render(service: AuthService, headers: &HeaderMap, name: &str) -> Response {
    if let Err(error) = service.optional_caller(headers).await {
        return gateway_error(error);
    }
    match service.authentication_info(name).await {
        Ok(response) => Json(response).into_response(),
        Err(error) => gateway_error(error),
    }
}
