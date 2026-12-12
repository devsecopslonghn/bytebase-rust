use super::{
    AuthService, ConnectError, RequestContext, RequestDb, Response, ServiceResult, TEST,
    create_payload, lookup, notification::Event, parse_name,
};
use crate::auth::wire::bytebase::v1::{TestWebhookRequest, TestWebhookResponse};
use serde_json::Value;
use std::time::Duration;

impl AuthService {
    pub(in crate::auth) async fn test_webhook(
        &self,
        ctx: RequestContext,
        req: TestWebhookRequest,
    ) -> ServiceResult<TestWebhookResponse> {
        let access = self
            .authorize_projects(
                &ctx,
                TEST,
                "bb.projects.update",
                std::slice::from_ref(&req.project),
            )
            .await?;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let external = self
            .webhook_external_url(&access.claims.workspace_id, &db)
            .await?;
        let (id, _) = parse_name(&req.project, false)?;
        let project = access.rows.first().ok_or_else(|| {
            ConnectError::not_found(format!("project {:?} not found", req.project))
        })?;
        if project.deleted {
            return Err(ConnectError::not_found(format!(
                "project {:?} has been deleted",
                req.project
            )));
        }
        let mut hook = serde_json::to_value(&req.webhook).map_err(super::internal)?;
        let stored = req.webhook.url.is_empty() && !req.webhook.name.is_empty();
        let kind = hook["type"]
            .as_str()
            .ok_or_else(|| ConnectError::invalid_argument("webhook type must not be unspecified"))?
            .to_owned();
        if stored {
            let (parent, hook_id) = parse_name(&req.webhook.name, true).map_err(|e| {
                ConnectError::invalid_argument(format!(
                    "invalid webhook name: {}",
                    e.message.unwrap_or_default()
                ))
            })?;
            if parent != id {
                return Err(ConnectError::invalid_argument(format!(
                    "webhook {:?} does not belong to project {id:?}",
                    req.webhook.name
                )));
            }
            let saved = lookup(&db, id, hook_id)
                .await?
                .ok_or_else(|| ConnectError::not_found(format!("webhook {hook_id:?} not found")))?;
            hook["url"] = saved["url"].clone();
        }
        let payload = create_payload(&hook).map_err(|error| {
            if stored
                && error
                    .message
                    .as_deref()
                    .unwrap_or_default()
                    .starts_with("invalid webhook URL:")
            {
                ConnectError::invalid_argument(format!(
                    "the stored webhook URL is not a valid {kind} webhook URL"
                ))
            } else {
                error
            }
        })?;
        let url = payload["url"].as_str().unwrap_or_default();
        let user = &access.user;
        let rows = db
            .query(
                "SELECT name FROM principal WHERE email=$1".into(),
                vec![Box::new(user.email.clone())],
            )
            .await
            .map_err(|e| ConnectError::internal(format!("failed to get user: {e}")))?;
        let actor = rows
            .first()
            .ok_or_else(|| {
                ConnectError::internal(format!("user not found for email {:?}", user.email))
            })?
            .get::<_, &str>(0);
        let slug = req
            .webhook
            .title
            .replace('&', "and")
            .replace('@', "at")
            .to_ascii_lowercase()
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("-");
        let slug = slug.trim_matches(['-', '_']);
        let link = format!("{external}/{}/webhooks/{slug}-", req.project);
        let event = Event {
            title: &req.webhook.title,
            link: &link,
            actor,
            email: &user.email,
            project: &req.project,
            project_title: &project.title,
        };
        let error = deliver(&kind, url, &event, stored)
            .await
            .err()
            .unwrap_or_default();
        Ok(Response::new(TestWebhookResponse {
            error,
            ..Default::default()
        }))
    }
}

fn failure(stored: bool, status: Option<u16>, message: impl FnOnce() -> String) -> String {
    if !stored {
        return message();
    }
    match status {
        Some(status) => format!("the stored webhook URL answered with status code {status}"),
        None => "the test notification could not be delivered to the stored webhook URL".into(),
    }
}

async fn deliver(kind: &str, url: &str, event: &Event<'_>, stored: bool) -> Result<(), String> {
    let adaptive = kind == "TEAMS" && crate::store::projects::power_automate(url);
    let chat = kind == "GOOGLE_CHAT";
    let message = event.render(kind, adaptive);
    let network = |_: reqwest::Error| {
        failure(stored, None, || {
            if chat {
                "failed to POST Google Chat webhook".into()
            } else {
                format!("failed to POST webhook to {url}")
            }
        })
    };
    // A redirect would move a signed message outside the validated host.
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(3))
        .build()
        .map_err(network)?;
    #[cfg(test)]
    let endpoint = format!(
        "http://127.0.0.1:{}/",
        std::env::var("BB_WEBHOOK_FIXTURE_PORT")
            .unwrap()
            .parse::<u16>()
            .unwrap()
    );
    #[cfg(not(test))]
    let endpoint = url;
    let response = client
        .post(endpoint)
        .header(
            "content-type",
            if chat {
                "application/json; charset=UTF-8"
            } else {
                "application/json"
            },
        )
        .body(message.to_string())
        .send()
        .await
        .map_err(network)?;
    let status = response.status().as_u16();
    let mut response = response;
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(network)? {
        if body.len() + chunk.len() > 1024 * 1024 {
            return Err(failure(stored, None, || {
                "webhook response exceeds 1 MiB".into()
            }));
        }
        body.extend_from_slice(&chunk);
    }
    let text = String::from_utf8_lossy(&body);
    let success = if adaptive || chat {
        (200..300).contains(&status)
    } else {
        status == 200 || (kind == "DISCORD" && status == 204)
    };
    if !success {
        return Err(failure(stored, Some(status), || {
            let target = match kind {
                "GOOGLE_CHAT" => "Google Chat webhook".to_owned(),
                "SLACK" | "WECOM" => format!("webhook to {url}"),
                _ => format!("webhook {url}"),
            };
            format!("failed to POST {target}, status code: {status}, response body: {text}")
        }));
    }
    if adaptive || chat || (kind == "DISCORD" && (status == 204 || text.is_empty())) {
        return Ok(());
    }
    if kind == "SLACK" || kind == "TEAMS" {
        if text == if kind == "SLACK" { "ok" } else { "1" } {
            return Ok(());
        }
        return Err(failure(stored, None, || text.chars().take(100).collect()));
    }
    let result: Value = serde_json::from_slice(&body).map_err(|e| {
        failure(stored, None, || {
            format!("malformed webhook response from {url}: {e}")
        })
    })?;
    let (code, msg) = match kind {
        "DINGTALK" | "WECOM" => ("errcode", "errmsg"),
        "DISCORD" => ("code", "message"),
        _ => ("code", "msg"),
    };
    if result[code].as_i64().unwrap_or_default() != 0 {
        return Err(failure(stored, None, || {
            result[msg].as_str().unwrap_or_default().to_owned()
        }));
    }
    Ok(())
}

// This harness exists only in the unit test executable. Production has no
// configurable endpoint override.
#[cfg(test)]
#[tokio::test]
#[ignore = "started by benchmarks/verify_project_delivery.py"]
async fn loopback_server() {
    let addr = std::env::var("BYTEBASE_LISTEN")
        .unwrap()
        .parse::<std::net::SocketAddr>()
        .unwrap();
    assert!(addr.ip().is_loopback());
    let config = std::env::var("BYTEBASE_METADATA_URL")
        .unwrap()
        .parse::<tokio_postgres::Config>()
        .unwrap();
    let pool = deadpool_postgres::Pool::builder(deadpool_postgres::Manager::new(
        config,
        tokio_postgres::NoTls,
    ))
    .max_size(4)
    .build()
    .unwrap();
    let auth = AuthService::load(
        pool,
        false,
        crate::auth::session_policy::LicenseMode::Development,
    )
    .await
    .unwrap();
    let app = crate::router_with_auth(crate::Config { saas: false }, auth);
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .await
    .unwrap();
}
