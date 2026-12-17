use super::{
    AuthService, ConnectError, PrincipalResolver, Project, RequestContext, RequestDb,
    ResolvedProjects, Response, ServiceResult, UPDATE_PATH, permissions, project_fields,
};
use crate::{
    auth::{
        project_create::{ProjectAudit, redact_project, validate_issue_labels, validate_labels},
        session_policy::{SessionPolicy, now_seconds},
        validation,
        wire::bytebase::v1::UpdateProjectRequest,
    },
    sharepoint::{graph, normalize_url},
    store::projects,
};
use serde_json::json;
use std::time::Instant;

const UPDATE: &str = "bb.projects.update";
const CREATE: &str = "bb.projects.create";

fn internal(e: impl ToString) -> ConnectError {
    ConnectError::internal(e.to_string())
}

impl AuthService {
    pub(in crate::auth) async fn update_project(
        &self,
        ctx: RequestContext,
        req: UpdateProjectRequest,
    ) -> ServiceResult<Project> {
        validation::update_project(&req)?;
        let started = Instant::now();
        let name = req.project.name.clone();
        let target = self
            .authorize_projects(&ctx, UPDATE_PATH, UPDATE, std::slice::from_ref(&name))
            .await?;
        if req.allow_missing {
            self.require_create(&target).await?;
        }
        let ws = &target.claims.workspace_id;
        let parent = target
            .rows
            .first()
            .map(|p| format!("projects/{}", p.id))
            .unwrap_or_else(|| format!("workspaces/{ws}"));
        // Bad field masks can fail proto JSON serialization. Audit must
        // preserve the handler's decision even when the request cannot encode.
        let request = redact_project(
            serde_json::to_value(&req)
                .unwrap_or_else(|_| json!({"_bytebase":"payload could not be encoded"})),
        );
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let outcome = self.patch_project(&db, ws, &req, target.rows.first()).await;
        ProjectAudit {
            started,
            method: UPDATE_PATH,
            parent,
            resource: name,
            request,
        }
        .write(self, &ctx, &target.user, target.claims, &outcome)
        .await;
        outcome.map(Response::new)
    }

    async fn require_create(&self, target: &ResolvedProjects) -> Result<(), ConnectError> {
        let ws = &target.claims.workspace_id;
        let resolver = PrincipalResolver::new(self.pool.clone());
        if resolver
            .check_workspace_permission(ws, &target.user, self.saas, CREATE)
            .await
            .map_err(internal)?
        {
            return Ok(());
        }
        let granted = resolver
            .project_grants(ws, &target.user, CREATE, &target.rows)
            .await
            .map_err(internal)?;
        if !target.rows.is_empty() && target.rows.iter().all(|p| granted.contains(&p.id)) {
            return Ok(());
        }
        let resources: Vec<_> = target
            .rows
            .iter()
            .map(|p| format!("projects/{}", p.id))
            .collect();
        let extra = resources.join(" ");
        let error = ConnectError::permission_denied(format!(
            "permission denied: allow_missing=true requires both {UPDATE} and {CREATE}, extra [{extra}]"
        ));
        Err(permissions::denied_detail(
            error,
            UPDATE_PATH,
            &[UPDATE, CREATE],
            &resources,
        ))
    }

    async fn patch_project(
        &self,
        db: &RequestDb,
        ws: &str,
        req: &UpdateProjectRequest,
        current: Option<&projects::Project>,
    ) -> Result<Project, ConnectError> {
        let project = req
            .project
            .as_option()
            .ok_or_else(|| ConnectError::invalid_argument("project must be set"))?;
        let mask = req
            .update_mask
            .as_option()
            .ok_or_else(|| ConnectError::invalid_argument("update_mask must be set"))?;
        let name = &project.name;
        if name.split('/').count() != 2 {
            return Err(ConnectError::invalid_argument(format!(
                "invalid request {name:?}"
            )));
        }
        if !name.starts_with("projects/") {
            return Err(ConnectError::invalid_argument(format!(
                "invalid prefix \"projects/\" in request {name:?}"
            )));
        }
        let current = current
            .ok_or_else(|| ConnectError::not_found(format!("project {name:?} not found")))?;
        if current.deleted {
            return Err(ConnectError::not_found(format!(
                "project {name:?} has been deleted"
            )));
        }
        if current.id == "default" || current.id == format!("default-{ws}") {
            return Err(ConnectError::invalid_argument(
                "default project cannot be updated",
            ));
        }
        let session =
            SessionPolicy::new(self.pool.clone(), self.license.clone()).with_deadline(db.deadline);
        let input = serde_json::to_value(project).map_err(internal)?;
        let descriptor = validation::POOL
            .get_message_by_name("bytebase.v1.Project")
            .unwrap();
        let mut title = None;
        let mut settings = current.settings().map_err(internal)?;
        let mut dirty = false;
        for path in &mask.paths {
            match path.as_str() {
                "title" => {
                    title = Some(project.title.clone());
                    continue;
                }
                "labels" => validate_labels(project)?,
                "issue_labels" => validate_issue_labels(project)?,
                "data_classification_config_id" => {
                    let configs = session
                        .optional_setting(
                            ws,
                            "DATA_CLASSIFICATION",
                            "bytebase.store.DataClassificationSetting",
                        )
                        .await
                        .map_err(|_| {
                            ConnectError::internal("failed to get data classification setting")
                        })?;
                    let config = serde_json::to_value(configs).map_err(internal)?;
                    if !config["configs"].as_array().is_some_and(|items| {
                        items.iter().any(|item| {
                            item["id"].as_str().unwrap_or_default()
                                == project.data_classification_config_id
                        })
                    }) {
                        return Err(ConnectError::invalid_argument(format!(
                            "data classification {} not exists",
                            project.data_classification_config_id
                        )));
                    }
                }
                "export_setting" => {
                    let raw = project.export_setting.sharepoint.url.trim();
                    settings.as_object_mut().unwrap().remove("exportSetting");
                    if !raw.is_empty() {
                        let url = self.resolve_export(&session, ws, raw).await?;
                        settings["exportSetting"] = json!({"sharepoint":{"url":url}});
                    }
                    dirty = true;
                    continue;
                }
                "force_issue_labels"
                | "enforce_issue_title"
                | "enforce_sql_review"
                | "postgres_database_tenant_mode"
                | "allow_self_approval"
                | "execution_retry_policy"
                | "ci_sampling_size"
                | "parallel_tasks_per_rollout"
                | "require_issue_approval"
                | "require_plan_check_no_error"
                | "allow_request_role"
                | "allow_just_in_time_access"
                | "allow_last_plan_editor_approval" => {}
                _ => {
                    return Err(ConnectError::invalid_argument(format!(
                        "unsupport update_mask \"{path}\""
                    )));
                }
            }
            let field = descriptor.get_field_by_name(path).unwrap();
            let key = field.json_name();
            if let Some(value) = input.get(key) {
                settings[key] = value.clone();
            } else if path == "execution_retry_policy" {
                settings[key] = json!({});
            } else {
                settings.as_object_mut().unwrap().remove(key);
            }
            dirty = true;
        }
        let rows = projects::update(db, ws, current.id.clone(), title, dirty.then_some(settings))
            .await
            .map_err(internal)?;
        project_fields(rows)?
            .pop()
            .ok_or_else(|| ConnectError::not_found(format!("project {name:?} not found")))
    }

    async fn resolve_export(
        &self,
        session: &SessionPolicy,
        ws: &str,
        raw: &str,
    ) -> Result<String, ConnectError> {
        if !session
            .effective(ws, now_seconds())
            .await
            .feature_enabled("FEATURE_SHAREPOINT_EXPORT")
        {
            return Err(ConnectError::permission_denied(
                "feature FEATURE_SHAREPOINT_EXPORT is a ENTERPRISE feature, please upgrade to access it",
            ));
        }
        let export = session
            .optional_setting(ws, "EXPORT", "bytebase.store.ExportSetting")
            .await
            .map_err(|e| internal(format!("failed to get export setting: {e}")))?;
        let url = normalize_url(raw).map_err(ConnectError::invalid_argument)?;
        let export = serde_json::to_value(export).map_err(internal)?;
        let field = |key: &str| {
            export["sharepoint"][key]
                .as_str()
                .unwrap_or_default()
                .to_string()
        };
        let config = graph::Config {
            tenant_id: field("tenantId"),
            client_id: field("clientId"),
            client_secret: field("clientSecret"),
        };
        if config.tenant_id.is_empty()
            || config.client_id.is_empty()
            || config.client_secret.is_empty()
        {
            return Err(ConnectError::failed_precondition(
                "SharePoint is not configured for this workspace",
            ));
        }
        let client = self
            .graph
            .get(config)
            .map_err(|e| internal(format!("failed to create SharePoint client: {e}")))?;
        client.resolve(&url).await.map_err(|e| match e.kind {
            graph::Kind::Credential => ConnectError::failed_precondition(graph::CREDENTIAL),
            graph::Kind::Inaccessible => ConnectError::failed_precondition(graph::INACCESSIBLE),
            _ => ConnectError::unavailable(format!(
                "failed to resolve the SharePoint destination: {e}"
            )),
        })?;
        Ok(url)
    }
}
