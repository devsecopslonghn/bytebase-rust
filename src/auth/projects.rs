use super::{
    headers, permissions,
    principal::PrincipalResolver,
    service::AuthService,
    wire::bytebase::v1::{
        ListProjectsRequest, ListProjectsResponse, Project, SearchProjectsRequest,
        SearchProjectsResponse,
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
