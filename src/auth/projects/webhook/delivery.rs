use super::{
    AuthService, ConnectError, RequestContext, RequestDb, Response, ServiceResult, TEST,
    create_payload, lookup,
    notification::{Event, Level},
    parse_name,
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
            .effective_external_url(&access.claims.workspace_id, &db)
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
            title: &format!("Test webhook {:?}", req.webhook.title),
            title_zh: &format!("测试 webhook {:?}", req.webhook.title),
            summary: "This is a test",
            level: Level::Info,
            environment: "",
            subject: "Test issue",
            description: "This is a test issue",
            creator: actor,
            creator_email: &user.email,
            link: &link,
            actor,
            email: &user.email,
            project: &req.project,
            project_title: &project.title,
        };
        let message = render(&event, &kind, url);
        let error = deliver(&kind, url, &message, stored)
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

fn render(event: &Event<'_>, kind: &str, url: &str) -> String {
    event
        .render(
            kind,
            kind == "TEAMS" && crate::store::projects::power_automate(url),
        )
        .to_string()
}

async fn deliver(kind: &str, url: &str, message: &str, stored: bool) -> Result<(), String> {
    let adaptive = kind == "TEAMS" && crate::store::projects::power_automate(url);
    let chat = kind == "GOOGLE_CHAT";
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
        .body(message.to_owned())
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

impl AuthService {
    // Called once for the transition to submitted, after activity recording.
    // Failures here must not roll back an issue or suppress approval finding.
    pub(in crate::auth) async fn notify_issue_created(
        &self,
        db: &RequestDb,
        access: &crate::auth::projects::ResolvedProjects,
        project: &str,
        issue: &crate::auth::wire::bytebase::v1::Issue,
    ) {
        let workspace = &access.claims.workspace_id;
        let creator = issue
            .creator
            .strip_prefix("users/")
            .unwrap_or(&issue.creator);
        let Ok(rows) = db
            .query_static(
                "SELECT h.payload::text,p.name FROM project_webhook h
             JOIN project p ON p.resource_id=h.project
             WHERE p.workspace=$1 AND h.project=$2",
                vec![Box::new(workspace.clone()), Box::new(project.to_owned())],
            )
            .await
        else {
            eprintln!("failed to read issue webhook subscriptions");
            return;
        };
        let Some(first) = rows.first() else {
            return;
        };
        let hooks = subscriptions(&rows, "ISSUE_CREATED");
        if hooks.is_empty() {
            return;
        }
        let Ok(external) = self.effective_external_url(workspace, db).await else {
            eprintln!("issue webhook external URL unavailable");
            return;
        };
        let actor = &access.user;
        // The submitter may differ from the original draft creator.
        let account = if actor.email == creator {
            None
        } else {
            crate::auth::principal::PrincipalResolver::new(self.pool.clone())
                .account(creator)
                .await
                .ok()
                .flatten()
        };
        let creator_name = if actor.email == creator {
            actor.name.as_str()
        } else {
            account
                .as_ref()
                .map_or(issue.title.as_str(), |a| a.name.as_str())
        };
        let description = match issue.description.char_indices().nth(450) {
            Some((end, _)) => format!(
                "{}... (view details in Bytebase)",
                &issue.description[..end]
            ),
            None => issue.description.clone(),
        };
        let event = Event {
            title: "Issue created",
            title_zh: "创建工单",
            summary: &format!("{} created issue {}", actor.name, issue.title),
            level: Level::Info,
            environment: "",
            subject: &issue.title,
            description: &description,
            creator: creator_name,
            creator_email: creator,
            link: &format!("{external}/{}", issue.name),
            actor: &actor.name,
            email: &actor.email,
            project: &format!("projects/{project}"),
            project_title: first.get(1),
        };
        dispatch(&event, hooks);
    }

    // Only the successful ledger claimant can publish. Callers may own a
    // connection, so resolve metadata independently after the claim commits.
    pub(in crate::auth) fn rollout_notification(
        &self,
        project: &str,
        plan: i64,
        failed_environment: Option<&str>,
    ) {
        let service = self.clone();
        let project = project.to_owned();
        let failed = failed_environment.map(str::to_owned);
        tokio::spawn(async move {
            let db = RequestDb::new(
                service.pool.clone(),
                Some(std::time::Instant::now() + Duration::from_secs(10)),
            );
            let Ok(rows) = db
                .query_static(
                    "SELECT h.payload::text,p.workspace,p.name,pl.name,
                 (SELECT env->>'id' FROM setting s,
                    jsonb_array_elements(s.value->'environments') WITH ORDINALITY AS e(env,n)
                  WHERE s.workspace=p.workspace AND s.name='ENVIRONMENT'
                    AND EXISTS (SELECT 1 FROM task t WHERE t.project=pl.project
                                AND t.plan_id=pl.id AND t.environment=env->>'id')
                  ORDER BY n DESC LIMIT 1)
                 FROM project_webhook h JOIN project p ON p.resource_id=h.project
                 JOIN plan pl ON pl.project=p.resource_id
                 WHERE h.project=$1 AND pl.id=$2 AND NOT p.deleted AND NOT pl.deleted",
                    vec![Box::new(project.clone()), Box::new(plan)],
                )
                .await
            else {
                eprintln!("failed to read rollout webhook subscriptions");
                return;
            };
            let Some(row) = rows.first() else {
                return;
            };
            let (level, activity, title, title_zh, summary, environment) =
                if let Some(env) = failed.as_deref() {
                    (
                        Level::Failure,
                        "PIPELINE_FAILED",
                        "Rollout failed",
                        "发布失败",
                        "Rollout failed",
                        env,
                    )
                } else {
                    (
                        Level::Success,
                        "PIPELINE_COMPLETED",
                        "Rollout completed",
                        "发布完成",
                        "Rollout completed successfully",
                        row.get::<_, Option<&str>>(4).unwrap_or_default(),
                    )
                };
            let hooks = subscriptions(&rows, activity);
            if hooks.is_empty() {
                return;
            }
            let Ok(external) = service.effective_external_url(row.get(1), &db).await else {
                eprintln!("rollout webhook external URL unavailable");
                return;
            };
            let event = Event {
                level,
                title,
                title_zh,
                summary,
                environment,
                subject: row.get(3),
                description: "",
                creator: "",
                creator_email: "",
                actor: "",
                email: "",
                project: &format!("projects/{project}"),
                project_title: row.get(2),
                link: &format!("{external}/projects/{project}/plans/{plan}/rollout"),
            };
            dispatch(&event, hooks);
        });
    }
}

fn subscriptions(rows: &[tokio_postgres::Row], activity: &str) -> Vec<Value> {
    let mut hooks = Vec::new();
    for row in rows {
        let Ok(hook) = super::metadata_json::decode("bytebase.store.ProjectWebhook", row.get(0))
            .and_then(serde_json::to_value)
        else {
            eprintln!("invalid project webhook metadata");
            return Vec::new();
        };
        if hook["activities"]
            .as_array()
            .is_some_and(|activities| activities.iter().any(|a| a == activity))
        {
            hooks.push(hook);
        }
    }
    hooks
}

fn dispatch(event: &Event<'_>, hooks: Vec<Value>) {
    for hook in hooks {
        let (Some(kind), Some(url)) = (hook["type"].as_str(), hook["url"].as_str()) else {
            continue;
        };
        if super::url::validate(kind, url).is_err() {
            continue;
        }
        let message = render(event, kind, url);
        let kind = kind.to_owned();
        let url = url.to_owned();
        tokio::spawn(async move {
            // Three attempts, jittered around 5 and 7.5 seconds. Each
            // HTTP call is bounded by the provider transport timeout.
            for interval in [5000, 7500, 0] {
                if deliver(&kind, &url, &message, true).await.is_ok() {
                    return;
                }
                if interval == 0 {
                    break;
                }
                let mut random = [0; 2];
                let delay = if getrandom::fill(&mut random).is_ok() {
                    interval / 2 + u64::from(u16::from_le_bytes(random)) * interval / 65536
                } else {
                    interval
                };
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            eprintln!("project webhook failed after three attempts");
        });
    }
}
