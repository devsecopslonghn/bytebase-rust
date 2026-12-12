//! REST bindings from the v1 AuthService HTTP annotations.
use super::service::AuthService;
use axum::{
    Json, Router,
    extract::{Path, State},
    http::{Method, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::any,
};
use connectrpc::ConnectError;
use serde_json::json;

pub(super) fn routes(service: AuthService) -> Router {
    Router::new()
        .route("/v1/auth/info", any(info))
        .route("/v1/workspaces/{workspace}/auth/info", any(scoped_info))
        .with_state(service)
}

fn gateway_error(error: ConnectError) -> Response {
    (
        error.code.http_status(),
        Json(json!({"code":error.code.grpc_code(),"message":error.message})),
    )
        .into_response()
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

async fn info(State(service): State<AuthService>, method: Method, uri: Uri) -> Response {
    if method != Method::GET {
        return method_error(method, uri);
    }
    match query_workspace(uri.query().unwrap_or_default()) {
        Ok(name) => render(service, &name).await,
        Err(message) => gateway_error(ConnectError::invalid_argument(message)),
    }
}

async fn scoped_info(
    State(service): State<AuthService>,
    method: Method,
    uri: Uri,
    Path(id): Path<String>,
) -> Response {
    if method != Method::GET {
        return method_error(method, uri);
    }
    render(service, &format!("workspaces/{id}")).await
}

async fn render(service: AuthService, name: &str) -> Response {
    match service.authentication_info(name).await {
        Ok(response) => Json(response).into_response(),
        Err(error) => gateway_error(error),
    }
}
