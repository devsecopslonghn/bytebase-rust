use super::{AuthService, BATCH_DELETE_PATH, DELETE_PATH, ordered};
use crate::auth::{
    project_create::ProjectAudit,
    wire::bytebase::v1::{BatchDeleteProjectsRequest, DeleteProjectRequest, State},
};
use crate::store::{project_delete, request::RequestDb};
use buffa_types::google::protobuf::Empty;
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use std::{collections::HashSet, time::Instant};

impl AuthService {
    pub(in crate::auth) async fn delete_project(
        &self,
        ctx: RequestContext,
        req: DeleteProjectRequest,
    ) -> ServiceResult<Empty> {
        let request = serde_json::json!(req);
        self.remove_projects(ctx, DELETE_PATH, vec![req.name], req.purge, request)
            .await
    }
    pub(in crate::auth) async fn batch_delete_projects(
        &self,
        ctx: RequestContext,
        req: BatchDeleteProjectsRequest,
    ) -> ServiceResult<Empty> {
        let request = serde_json::json!(req);
        self.remove_projects(ctx, BATCH_DELETE_PATH, req.names, req.purge, request)
            .await
    }
    async fn remove_projects(
        &self,
        ctx: RequestContext,
        method: &'static str,
        names: Vec<String>,
        purge: bool,
        request: serde_json::Value,
    ) -> ServiceResult<Empty> {
        let started = Instant::now();
        let resolved = self
            .authorize_projects(&ctx, method, "bb.projects.delete", &names)
            .await?;
        let ws = &resolved.claims.workspace_id;
        let batch = method == BATCH_DELETE_PATH;
        let resource = if batch {
            String::new()
        } else {
            names[0].clone()
        };
        let mut seen = HashSet::new();
        let mut parents: Vec<_> = names
            .iter()
            .filter_map(|name| {
                let id = name.strip_prefix("projects/")?.split('/').next()?;
                (id != "-" && seen.insert(id)).then(|| format!("projects/{id}"))
            })
            .collect();
        if parents.is_empty() {
            parents.push(format!("workspaces/{ws}"))
        }
        let outcome = async {
            if names.is_empty() {
                return Err(ConnectError::invalid_argument("names cannot be empty"));
            }
            let projects = ordered(resolved.rows, names)?;
            let default = format!("projects/default-{ws}");
            if projects
                .iter()
                .any(|p| p.name == default || p.name == "projects/default")
            {
                return Err(ConnectError::invalid_argument(if purge {
                    "default project cannot be purged"
                } else {
                    "default project cannot be deleted"
                }));
            }
            let mut ids = vec![];
            for p in projects {
                if purge && p.state != State::DELETED {
                    return Err(ConnectError::failed_precondition(format!(
                        "project {:?} must be archived before it can be deleted",
                        p.name
                    )));
                }
                if purge || p.state != State::DELETED {
                    ids.push(p.name["projects/".len()..].to_owned())
                }
            }
            let db = RequestDb::new(self.pool.clone(), ctx.deadline());
            if purge {
                let noun = if batch { "projects" } else { "project" };
                project_delete::purge(&db, ws.clone(), ids)
                    .await
                    .map_err(|e| ConnectError::internal(format!("failed to purge {noun}: {e}")))?;
            } else {
                project_delete::archive(&db, ws, ids)
                    .await
                    .map_err(|e| ConnectError::internal(e.to_string()))?;
            }
            Ok(Empty::default())
        }
        .await;
        for parent in parents {
            ProjectAudit {
                started,
                method,
                parent,
                resource: resource.clone(),
                request: request.clone(),
            }
            .write(
                self,
                &ctx,
                &resolved.user,
                resolved.claims.clone(),
                &outcome,
            )
            .await;
        }
        outcome.map(Response::new)
    }
}
