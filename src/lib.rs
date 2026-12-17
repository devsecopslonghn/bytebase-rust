mod actuator;
pub mod sharepoint;
pub mod store;

pub mod auth;

use axum::{
    Router,
    body::Body,
    extract::{Request, State},
    http::{HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::Response,
    routing::any,
};

#[derive(Clone, Default)]
pub struct Config {
    pub saas: bool,
}

pub fn router(config: Config) -> Router {
    build_router(config, None)
}
pub fn router_with_auth(config: Config, auth: auth::service::AuthService) -> Router {
    build_router(config, Some(auth))
}
fn build_router(config: Config, auth: Option<auth::service::AuthService>) -> Router {
    let mut router = Router::new().route("/healthz", any(health));
    if let Some(auth) = auth {
        router = router.merge(auth.routes());
    }
    router
        .fallback(fallback)
        .layer(middleware::from_fn_with_state(config, security_headers))
}

async fn health(request: Request) -> Response {
    if request.method() != Method::GET {
        return unsupported_method(request.method());
    }
    Response::builder()
        .header("content-type", "text/plain; charset=UTF-8")
        .body(Body::from("OK"))
        .unwrap()
}

async fn fallback(request: Request) -> Response {
    if request.method() != Method::GET {
        return unsupported_method(request.method());
    }
    Response::builder()
        .header("content-type", "text/html; charset=UTF-8")
        .body(Body::from(
            "This Bytebase build does not bundle frontend and backend together.",
        ))
        .unwrap()
}

fn unsupported_method(method: &Method) -> Response {
    let mut response = if method == Method::OPTIONS {
        Response::builder()
            .status(StatusCode::NO_CONTENT)
            .body(Body::empty())
            .unwrap()
    } else if method == Method::HEAD {
        Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .body(Body::empty())
            .unwrap()
    } else {
        echo_error(StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed")
    };
    response
        .headers_mut()
        .insert("allow", HeaderValue::from_static("OPTIONS, GET"));
    response
}

fn echo_error(status: StatusCode, message: &str) -> Response {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Body::from(format!("{{\"message\":\"{message}\"}}\n")))
        .unwrap()
}

async fn security_headers(State(config): State<Config>, request: Request, next: Next) -> Response {
    let https = request
        .headers()
        .get("x-forwarded-proto")
        .is_some_and(|v| v == "https");
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    for (name, value) in [
        ("cross-origin-opener-policy", "same-origin-allow-popups"),
        ("x-frame-options", "SAMEORIGIN"),
        ("x-content-type-options", "nosniff"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    if https {
        headers.insert(
            "strict-transport-security",
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    headers.insert(
        "content-security-policy",
        HeaderValue::from_str(&csp(config.saas)).unwrap(),
    );
    response
}

fn csp(saas: bool) -> String {
    let mut script = "script-src 'self'  'wasm-unsafe-eval'".to_owned();
    let mut img = "img-src 'self' data: blob: discordapp.com".to_owned();
    let mut connect =
        "connect-src 'self' data: ws: wss: https://api.github.com https://hub.bytebase.com"
            .to_owned();
    if saas {
        script.push_str(" https://www.googletagmanager.com https://*.i.posthog.com");
        img.push_str(" https://*.google-analytics.com https://*.googletagmanager.com");
        connect.push_str(" https://*.google-analytics.com https://*.analytics.google.com https://*.googletagmanager.com https://*.i.posthog.com");
    }
    format!(
        "default-src 'self'; {script}; style-src 'self' 'unsafe-inline'; {img}; {connect}; font-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'"
    )
}
