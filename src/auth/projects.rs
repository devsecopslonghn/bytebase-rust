pub(super) mod iam;
pub(super) mod webhook;
pub(super) const SET_IAM_PATH: &str = "/bytebase.v1.ProjectService/SetIamPolicy";
pub(super) const IAM_PATH: &str = "/bytebase.v1.ProjectService/GetIamPolicy";
mod delete;
mod update;
pub(super) const DELETE_PATH: &str = "/bytebase.v1.ProjectService/DeleteProject";
pub(super) const BATCH_DELETE_PATH: &str = "/bytebase.v1.ProjectService/BatchDeleteProjects";
pub(super) const UPDATE_PATH: &str = "/bytebase.v1.ProjectService/UpdateProject";
use super::{
    headers, permissions,
    principal::PrincipalResolver,
    service::AuthService,
    wire::bytebase::v1::{
        BatchGetProjectsRequest, BatchGetProjectsResponse, GetProjectRequest, ListProjectsRequest,
        ListProjectsResponse, Project, SearchProjectsRequest, SearchProjectsResponse,
    },
};
use crate::store::{projects::ProjectQuery, request::RequestDb};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};

pub(super) const PATH: &str = "/bytebase.v1.ProjectService/ListProjects";
pub(super) const SEARCH_PATH: &str = "/bytebase.v1.ProjectService/SearchProjects";
const GET: &str = "bb.projects.get";
const LIST: &str = "bb.projects.list";

impl AuthService {
    pub(super) async fn list_projects(
        &self,
        ctx: RequestContext,
        req: ListProjectsRequest,
    ) -> ServiceResult<ListProjectsResponse> {
        let access = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, claims) = self.authenticate_access(&access).await?;
        let ws = claims.workspace_id;
        let allowed = PrincipalResolver::new(self.pool.clone())
            .check_workspace_permission(&ws, &user, self.saas, LIST)
            .await
            .map_err(|e| {
                ConnectError::internal(format!(
                    "failed to check permission for method {PATH:?}, extra [], err: {e}"
                ))
            })?;
        if !allowed {
            return Err(permissions::denied(PATH, LIST));
        }
        let page = self.project_page(&ctx, ws, req).await?;
        Ok(Response::new(ListProjectsResponse {
            projects: project_fields(page.projects)?,
            next_page_token: page.next_page_token,
            ..Default::default()
        }))
    }

    pub(super) async fn search_projects(
        &self,
        ctx: RequestContext,
        req: SearchProjectsRequest,
    ) -> ServiceResult<SearchProjectsResponse> {
        let access = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, claims) = self.authenticate_access(&access).await?;
        let ws = claims.workspace_id;
        let req = ListProjectsRequest {
            page_size: req.page_size,
            page_token: req.page_token,
            show_deleted: req.show_deleted,
            filter: req.filter,
            order_by: req.order_by,
            ..Default::default()
        };
        let page = self.project_page(&ctx, ws.clone(), req).await?;
        let resolver = PrincipalResolver::new(self.pool.clone());
        let all = resolver
            .check_workspace_permission(&ws, &user, self.saas, GET)
            .await
            .map_err(|e| ConnectError::internal(format!("failed to check permission: {e}")))?;
        // Preserve the token of the unfiltered page, even if no row is visible.
        let mut visible = page.projects;
        if !all {
            let grants = resolver
                .project_grants(&ws, &user, GET, &visible)
                .await
                .map_err(|e| {
                    ConnectError::internal(format!("failed to check project permissions: {e}"))
                })?;
            visible.retain(|project| grants.contains(&project.id));
        }
        Ok(Response::new(SearchProjectsResponse {
            projects: project_fields(visible)?,
            next_page_token: page.next_page_token,
            ..Default::default()
        }))
    }

    async fn project_page(
        &self,
        ctx: &RequestContext,
        ws: String,
        req: ListProjectsRequest,
    ) -> Result<crate::store::projects::ProjectPage, ConnectError> {
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let query = tokio::task::spawn_blocking(move || {
            ProjectQuery::new(
                &ws,
                req.page_size,
                &req.page_token,
                req.show_deleted,
                &req.filter,
                &req.order_by,
            )
        })
        .await
        .map_err(|_| ConnectError::internal("project filter processing failed"))?
        .map_err(ConnectError::invalid_argument)?;
        query
            .execute(&db)
            .await
            .map_err(|e| ConnectError::internal(e.to_string()))
    }
}

fn project_fields(
    rows: Vec<crate::store::projects::Project>,
) -> Result<Vec<Project>, ConnectError> {
    rows.into_iter()
        .map(|p| serde_json::from_value(p.public_fields()?))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ConnectError::internal(e.to_string()))
}

pub(super) const RESTORE_PATH: &str = "/bytebase.v1.ProjectService/UndeleteProject";
pub(super) const GET_PATH: &str = "/bytebase.v1.ProjectService/GetProject";
pub(super) const BATCH_PATH: &str = "/bytebase.v1.ProjectService/BatchGetProjects";

impl AuthService {
    pub(super) async fn get_project(
        &self,
        ctx: RequestContext,
        req: GetProjectRequest,
    ) -> ServiceResult<Project> {
        let mut projects = self.read_projects(ctx, GET_PATH, vec![req.name]).await?;
        projects
            .pop()
            .map(Response::new)
            .ok_or_else(|| ConnectError::internal("missing project"))
    }

    pub(super) async fn batch_get_projects(
        &self,
        ctx: RequestContext,
        req: BatchGetProjectsRequest,
    ) -> ServiceResult<BatchGetProjectsResponse> {
        let projects = self.read_projects(ctx, BATCH_PATH, req.names).await?;
        Ok(Response::new(BatchGetProjectsResponse {
            projects,
            ..Default::default()
        }))
    }

    async fn read_projects(
        &self,
        ctx: RequestContext,
        method: &str,
        names: Vec<String>,
    ) -> Result<Vec<Project>, ConnectError> {
        let resolved = self.authorize_projects(&ctx, method, GET, &names).await?;
        ordered(resolved.rows, names)
    }

    pub(super) async fn authorize_projects(
        &self,
        ctx: &RequestContext,
        method: &str,
        permission: &str,
        names: &[String],
    ) -> Result<ResolvedProjects, ConnectError> {
        let access = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, claims) = self.authenticate_access(&access).await?;
        let rows = self
            .authorize_project_principal(ctx, method, permission, names, &user, &claims)
            .await?;
        Ok(ResolvedProjects { user, claims, rows })
    }

    pub(super) async fn authorize_project_principal(
        &self,
        ctx: &RequestContext,
        method: &str,
        permission: &str,
        names: &[String],
        user: &super::principal::Principal,
        claims: &super::tokens::VerifiedClaims,
    ) -> Result<Vec<crate::store::projects::Project>, ConnectError> {
        use std::collections::BTreeSet;
        let ws = claims.workspace_id.clone();
        // Resolve the resource prefix before IAM. Full name validation runs
        // after authorization, as it does in the Go service handler.
        // Project roles cannot grant workspace permissions, even if the request names a project.
        let mut workspace_required = names.is_empty() || permission.starts_with("bb.workspaces.");
        let mut ids = BTreeSet::new();
        for name in names {
            let mut parts = name.split('/');
            match parts.next() {
                Some("projects") if name != "projects/-" => {
                    let id = parts.next().filter(|id| !id.is_empty()).ok_or_else(|| {
                        ConnectError::invalid_argument(format!(
                            "invalid projects resource {name:?}"
                        ))
                    })?;
                    ids.insert(id.to_string());
                }
                Some("workspaces") => {
                    let id = parts.next().filter(|id| !id.is_empty()).ok_or_else(|| {
                        ConnectError::invalid_argument(format!(
                            "invalid workspaces resource {name:?}"
                        ))
                    })?;
                    if id != ws {
                        return Err(ConnectError::permission_denied("workspace mismatch"));
                    }
                    workspace_required = true;
                }
                _ => workspace_required = true,
            }
        }
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let rows = if ids.is_empty() {
            Vec::new()
        } else {
            ProjectQuery::by_ids(&ws, ids.iter().cloned().collect())
                .execute(&db)
                .await
                .map_err(|e| ConnectError::internal(format!("failed to get project: {e}")))?
                .projects
        };
        if rows.len() != ids.len() {
            let found: std::collections::HashSet<_> = rows.iter().map(|p| p.id.as_str()).collect();
            for name in names {
                if let Some(id) = name
                    .strip_prefix("projects/")
                    .and_then(|path| path.split('/').next())
                    && ids.contains(id)
                    && !found.contains(id)
                {
                    return Err(ConnectError::not_found(format!("project {id:?} not found")));
                }
            }
        }
        let resolver = PrincipalResolver::new(self.pool.clone());
        let internal = |e| {
            ConnectError::internal(format!(
                "failed to check permission for method {method:?}, extra [], err: {e}"
            ))
        };
        if !resolver
            .check_workspace_permission(&ws, user, self.saas, permission)
            .await
            .map_err(internal)?
        {
            if workspace_required {
                return Err(permissions::denied(method, permission));
            }
            let allowed = resolver
                .project_grants(&ws, user, permission, &rows)
                .await
                .map_err(internal)?;
            if ids.iter().any(|id| !allowed.contains(id)) {
                let resources = ids
                    .iter()
                    .map(|id| format!("projects/{id}"))
                    .collect::<Vec<_>>();
                return Err(permissions::denied_resources(
                    method, permission, &resources,
                ));
            }
        }
        Ok(rows)
    }

    pub(super) async fn undelete_project(
        &self,
        ctx: RequestContext,
        req: super::wire::bytebase::v1::UndeleteProjectRequest,
    ) -> ServiceResult<Project> {
        let started = std::time::Instant::now();
        let name = req.name;
        let mut resolved = self
            .authorize_projects(
                &ctx,
                RESTORE_PATH,
                "bb.projects.undelete",
                std::slice::from_ref(&name),
            )
            .await?;
        let ws = &resolved.claims.workspace_id;
        let parent = resolved
            .rows
            .first()
            .map(|r| format!("projects/{}", r.id))
            .unwrap_or_else(|| format!("workspaces/{ws}"));
        let outcome = async {
            let rows = std::mem::take(&mut resolved.rows);
            let mut project = ordered(rows, vec![name.clone()])?
                .pop()
                .ok_or_else(|| ConnectError::internal("missing project"))?;
            if project.state == super::wire::bytebase::v1::State::DELETED {
                let db = RequestDb::new(self.pool.clone(), ctx.deadline());
                let id = name.trim_start_matches("projects/").to_owned();
                let refreshed = crate::store::projects::restore(&db, ws, id)
                    .await
                    .map_err(|e| ConnectError::internal(e.to_string()))?;
                project = project_fields(refreshed)?.pop().ok_or_else(|| {
                    ConnectError::not_found(format!("project {name:?} not found"))
                })?;
            }
            Ok(project)
        }
        .await;
        super::project_create::ProjectAudit {
            started,
            method: RESTORE_PATH,
            parent,
            resource: name.clone(),
            request: serde_json::json!({"name":name}),
        }
        .write(self, &ctx, &resolved.user, resolved.claims, &outcome)
        .await;
        outcome.map(Response::new)
    }
}

pub(super) struct ResolvedProjects {
    pub(super) user: super::principal::Principal,
    pub(super) claims: super::tokens::VerifiedClaims,
    pub(super) rows: Vec<crate::store::projects::Project>,
}

fn ordered(
    rows: Vec<crate::store::projects::Project>,
    names: Vec<String>,
) -> Result<Vec<Project>, ConnectError> {
    use std::collections::HashMap;
    let mut indexed: HashMap<_, _> = project_fields(rows)?
        .into_iter()
        .map(|p| (p.name.clone(), p))
        .collect();
    let single = names.len() == 1;
    names
        .into_iter()
        .map(|name| {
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
            let row = if single {
                indexed.remove(&name)
            } else {
                indexed.get(&name).cloned()
            };
            row.ok_or_else(|| ConnectError::not_found(format!("project {name:?} not found")))
        })
        .collect()
}

/// Parse an exact project path after authorization, retaining Go prefix diagnostics.
pub(super) fn resource_ids<'a, const N: usize>(
    name: &'a str,
    keys: [&str; N],
) -> Result<[&'a str; N], ConnectError> {
    let mut parts = name.split('/');
    if parts.clone().count() != 2 * N {
        return Err(ConnectError::invalid_argument(format!(
            "invalid request {name:?}"
        )));
    }
    let mut ids = [""; N];
    for (id, key) in ids.iter_mut().zip(keys) {
        let prefix = parts.next();
        *id = parts.next().unwrap_or_default();
        if prefix != Some(key) || id.is_empty() {
            return Err(ConnectError::invalid_argument(format!(
                "invalid prefix \"{key}/\" in request {name:?}"
            )));
        }
    }
    Ok(ids)
}
