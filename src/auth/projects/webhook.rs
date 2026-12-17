mod delivery;
mod notification;
mod url;
pub(in crate::auth) const TEST: &str = "/bytebase.v1.ProjectService/TestWebhook";
use super::{
    AuthService, ConnectError, Project, ProjectQuery, RequestContext, RequestDb, Response,
    ServiceResult, project_fields,
};
use crate::auth::{
    login_policy::LoginPolicy,
    project_create::ProjectAudit,
    session_policy::SessionPolicy,
    wire::bytebase::v1::{AddWebhookRequest, RemoveWebhookRequest, UpdateWebhookRequest, Webhook},
};
use crate::store::metadata_json;
use serde_json::{Value, json};
use std::time::Instant;

pub(in crate::auth) const ADD: &str = "/bytebase.v1.ProjectService/AddWebhook";
pub(in crate::auth) const UPDATE: &str = "/bytebase.v1.ProjectService/UpdateWebhook";
pub(in crate::auth) const REMOVE: &str = "/bytebase.v1.ProjectService/RemoveWebhook";

struct Mutation<'a> {
    method: &'static str,
    resource: &'a str,
    hook: &'a Webhook,
    paths: &'a [String],
    allow_missing: bool,
}

fn audit_request(req: &impl serde::Serialize) -> Value {
    let mut value = serde_json::to_value(req)
        .unwrap_or_else(|_| json!({"_bytebase":"payload could not be encoded"}));
    if let Some(hook) = value["webhook"].as_object_mut() {
        hook.remove("url");
    }
    value
}

impl AuthService {
    pub(in crate::auth) async fn add_webhook(
        &self,
        ctx: RequestContext,
        req: AddWebhookRequest,
    ) -> ServiceResult<Project> {
        self.mutate_webhook(
            ctx,
            Mutation {
                method: ADD,
                resource: &req.project,
                hook: &req.webhook,
                paths: &[],
                allow_missing: false,
            },
            audit_request(&req),
        )
        .await
    }
    pub(in crate::auth) async fn update_webhook(
        &self,
        ctx: RequestContext,
        req: UpdateWebhookRequest,
    ) -> ServiceResult<Project> {
        self.mutate_webhook(
            ctx,
            Mutation {
                method: UPDATE,
                resource: &req.webhook.name,
                hook: &req.webhook,
                paths: &req.update_mask.paths,
                allow_missing: req.allow_missing,
            },
            audit_request(&req),
        )
        .await
    }
    pub(in crate::auth) async fn remove_webhook(
        &self,
        ctx: RequestContext,
        req: RemoveWebhookRequest,
    ) -> ServiceResult<Project> {
        self.mutate_webhook(
            ctx,
            Mutation {
                method: REMOVE,
                resource: &req.webhook.name,
                hook: &req.webhook,
                paths: &[],
                allow_missing: false,
            },
            audit_request(&req),
        )
        .await
    }

    async fn mutate_webhook(
        &self,
        ctx: RequestContext,
        change: Mutation<'_>,
        request: Value,
    ) -> ServiceResult<Project> {
        let started = Instant::now();
        let resource = change.resource.to_string();
        let access = self
            .authorize_projects(
                &ctx,
                change.method,
                "bb.projects.update",
                std::slice::from_ref(&resource),
            )
            .await?;
        let ws = &access.claims.workspace_id;
        let project = access.rows.first();
        let parent = project
            .map(|r| format!("projects/{}", r.id))
            .unwrap_or_else(|| format!("workspaces/{ws}"));
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let outcome = self.apply_hook(&db, ws, project, &change).await;
        ProjectAudit {
            started,
            method: change.method,
            parent,
            resource,
            request,
        }
        .write(self, &ctx, &access.user, access.claims, &outcome)
        .await;
        outcome.map(Response::new)
    }

    async fn apply_hook(
        &self,
        db: &RequestDb,
        ws: &str,
        project: Option<&crate::store::projects::Project>,
        change: &Mutation<'_>,
    ) -> Result<Project, ConnectError> {
        let (id, hook_id) = parse_name(change.resource, change.method != ADD)?;
        let Some(project) = project else {
            return Err(ConnectError::not_found(format!("project {id:?} not found")));
        };
        if project.deleted {
            let name = if change.method == ADD {
                change.resource
            } else {
                id
            };
            return Err(ConnectError::not_found(format!(
                "project {name:?} has been deleted"
            )));
        }
        if change.method != REMOVE {
            self.effective_external_url(ws, db).await?;
        }
        let hook = serde_json::to_value(change.hook).map_err(internal)?;
        let current = if change.method == ADD {
            None
        } else {
            lookup(db, id, hook_id).await?
        };
        match current {
            None if change.method == ADD || change.allow_missing => {
                let payload = create_payload(&hook)?;
                db.query(
                    "INSERT INTO project_webhook(project,payload) VALUES ($1,$2::text::jsonb)"
                        .into(),
                    vec![Box::new(id.to_owned()), Box::new(payload.to_string())],
                )
                .await
                .map_err(internal)?;
            }
            None => {
                return Err(ConnectError::not_found(format!(
                    "webhook {hook_id:?} not found"
                )));
            }
            Some(_) if change.method == REMOVE => {
                db.query(
                    "DELETE FROM project_webhook WHERE project=$1 AND resource_id=$2".into(),
                    vec![Box::new(id.to_owned()), Box::new(hook_id.to_owned())],
                )
                .await
                .map_err(internal)?;
            }
            Some(mut payload) => {
                patch(&mut payload, &hook, change.paths)?;
                let updated = db
                    .query(
                        "UPDATE project_webhook SET payload=$3::text::jsonb
                     WHERE project=$1 AND resource_id=$2 RETURNING resource_id"
                            .into(),
                        vec![
                            Box::new(id.to_owned()),
                            Box::new(hook_id.to_owned()),
                            Box::new(payload.to_string()),
                        ],
                    )
                    .await
                    .map_err(internal)?;
                if updated.is_empty() {
                    return Err(ConnectError::internal(format!(
                        "project hook not found: {hook_id}"
                    )));
                }
            }
        }
        let rows = ProjectQuery::by_ids(ws, vec![id.to_owned()])
            .execute(db)
            .await
            .map_err(internal)?;
        project_fields(rows.projects)?
            .pop()
            .ok_or_else(|| ConnectError::not_found(format!("project {id:?} not found")))
    }
    pub(in crate::auth) async fn effective_external_url(
        &self,
        ws: &str,
        db: &RequestDb,
    ) -> Result<String, ConnectError> {
        let external = if let Some(url) = &self.external_url {
            url.to_string()
        } else {
            let session = SessionPolicy::new(self.pool.clone(), self.license.clone())
                .with_deadline(db.deadline);
            let profile = LoginPolicy::new(session, self.saas)
                .profile(ws)
                .await
                .map_err(|e| {
                    ConnectError::internal(format!("failed to get workspace setting: {e}"))
                })?;
            profile
                .get_field_by_name("external_url")
                .unwrap()
                .as_str()
                .unwrap()
                .to_string()
        };
        if external.is_empty() {
            return Err(ConnectError::failed_precondition(
                "external URL isn't setup yet, see https://docs.bytebase.com/get-started/self-host/external-url",
            ));
        }
        Ok(external)
    }
}

fn internal(e: impl ToString) -> ConnectError {
    ConnectError::internal(e.to_string())
}

async fn lookup(db: &RequestDb, id: &str, hook: &str) -> Result<Option<Value>, ConnectError> {
    let rows = db
        .query(
            "SELECT payload::text FROM project_webhook WHERE project=$1 AND resource_id=$2".into(),
            vec![Box::new(id.to_owned()), Box::new(hook.to_owned())],
        )
        .await
        .map_err(internal)?;
    rows.first()
        .map(|row| {
            metadata_json::decode("bytebase.store.ProjectWebhook", row.get(0))
                .and_then(serde_json::to_value)
                .map_err(internal)
        })
        .transpose()
}

fn parse_name(name: &str, nested: bool) -> Result<(&str, &str), ConnectError> {
    let parts: Vec<_> = name.split('/').collect();
    if parts.len() != if nested { 4 } else { 2 } {
        return Err(ConnectError::invalid_argument(format!(
            "invalid request {name:?}"
        )));
    }
    for (pair, prefix) in parts
        .as_chunks::<2>()
        .0
        .iter()
        .zip(["projects", "webhooks"])
    {
        if pair[0] != prefix || pair[1].is_empty() {
            return Err(ConnectError::invalid_argument(format!(
                "invalid prefix \"{prefix}/\" in request {name:?}"
            )));
        }
    }
    Ok((parts[1], parts.get(3).copied().unwrap_or_default()))
}

fn create_payload(hook: &Value) -> Result<Value, ConnectError> {
    let kind = hook["type"]
        .as_str()
        .ok_or_else(|| ConnectError::invalid_argument("webhook type must not be unspecified"))?;
    let mut payload = json!({"type":kind});
    let mut paths = vec!["title".into(), "direct_message".into()];
    if hook.get("notificationTypes").is_some() {
        paths.push("notification_type".into())
    }
    paths.push("url".into());
    patch(&mut payload, hook, &paths)?;
    Ok(payload)
}
fn patch(payload: &mut Value, hook: &Value, paths: &[String]) -> Result<(), ConnectError> {
    for path in paths {
        let (from, to) = match path.as_str() {
            "type" => return Err(ConnectError::invalid_argument("type cannot be updated")),
            "title" => ("title", "title"),
            "direct_message" => ("directMessage", "directMessage"),
            "url" => {
                url::validate(
                    payload["type"].as_str().unwrap_or_default(),
                    hook["url"].as_str().unwrap_or_default(),
                )?;
                ("url", "url")
            }
            "notification_type" => {
                let types = hook["notificationTypes"]
                    .as_array()
                    .filter(|v| !v.is_empty())
                    .ok_or_else(|| {
                        ConnectError::invalid_argument("notification types should not be empty")
                    })?;
                for activity in types {
                    match activity.as_str() {
                        Some("TYPE_UNSPECIFIED") => {
                            return Err(ConnectError::invalid_argument(
                                "activity type must not be unspecified",
                            ));
                        }
                        Some(
                            "ISSUE_CREATED"
                            | "ISSUE_APPROVAL_REQUESTED"
                            | "ISSUE_SENT_BACK"
                            | "ISSUE_APPROVED"
                            | "PIPELINE_FAILED"
                            | "PIPELINE_COMPLETED",
                        ) => {}
                        _ => {
                            return Err(ConnectError::invalid_argument(format!(
                                "unsupported activity type: {}",
                                activity
                                    .as_str()
                                    .map_or_else(|| activity.to_string(), str::to_owned)
                            )));
                        }
                    }
                }
                ("notificationTypes", "activities")
            }
            _ => {
                return Err(ConnectError::invalid_argument(format!(
                    "invalid field {path:?}"
                )));
            }
        };
        if let Some(value) = hook.get(from) {
            payload[to] = value.clone()
        } else if let Some(fields) = payload.as_object_mut() {
            fields.remove(to);
        }
    }
    Ok(())
}
