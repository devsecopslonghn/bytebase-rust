//! Isolated protocol runtime candidate. These synthetic routes are not Bytebase APIs.
use buffa_types::google::protobuf::{Int64Value, Struct};
use connectrpc::{ConnectError, RequestContext, Response, Router, ServiceResult, handler_fn};
use std::time::Duration;

async fn echo(ctx: RequestContext, request: Struct) -> ServiceResult<Struct> {
    if request.fields.get("name").and_then(|v| v.as_str()) == Some("denied") {
        return Err(ConnectError::permission_denied("synthetic denied"));
    }
    if request.fields.get("name").and_then(|v| v.as_str()) == Some("sleep") {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let auth = ctx
        .header("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    Ok(Response::new(request)
        .with_header("echo-auth", auth)
        .with_header(
            "set-cookie",
            "access-token=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
        )
        .with_header(
            "set-cookie",
            "refresh-token=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
        ))
}
async fn integer(_: RequestContext, request: Int64Value) -> ServiceResult<Int64Value> {
    Response::ok(request)
}
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let connect = Router::new()
        .route::<_, Struct, Struct>("migration.probe.Transport", "Echo", handler_fn(echo))
        .route::<_, Int64Value, Int64Value>(
            "migration.probe.Transport",
            "Integer",
            handler_fn(integer),
        );
    let source_settings = std::env::var("CONNECT_PROBE_SOURCE_SETTINGS").as_deref() == Ok("true");
    let mut service = connect.into_axum_service();
    if source_settings {
        service = service
            .with_limits(connectrpc::Limits::unlimited())
            .with_compression_policy(
                connectrpc::compression::CompressionPolicy::default().with_min_size(0),
            );
    }
    let app = axum::Router::new()
        .fallback_service(service)
        .layer(axum::middleware::from_fn(
            move |mut request: axum::extract::Request, next: axum::middleware::Next| async move {
                if source_settings
                    && !request.headers().contains_key("accept-encoding")
                    && request
                        .headers()
                        .get("content-encoding")
                        .is_some_and(|v| v == "gzip")
                {
                    request.headers_mut().insert(
                        "accept-encoding",
                        axum::http::HeaderValue::from_static("gzip"),
                    );
                }
                if source_settings && request.method() == axum::http::Method::GET {
                    return axum::response::Response::builder()
                        .status(405)
                        .header("allow", "POST")
                        .body(axum::body::Body::empty())
                        .unwrap();
                }
                let content_type = request.headers().get("content-type").cloned();
                let mut response = next.run(request).await;
                if source_settings
                    && response.status().is_success()
                    && let Some(content_type) = content_type
                    && content_type
                        .to_str()
                        .is_ok_and(|v| v.starts_with("application/json;"))
                {
                    response.headers_mut().insert("content-type", content_type);
                }
                response
            },
        ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    eprintln!("Listening on {}", listener.local_addr()?);
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let mut terminate =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).unwrap();
            terminate.recv().await;
        })
        .await?;
    Ok(())
}
