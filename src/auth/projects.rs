use super::{
    headers, permissions,
    principal::PrincipalResolver,
    service::AuthService,
    wire::bytebase::v1::{ListProjectsRequest, ListProjectsResponse},
};
use crate::store::{projects::ProjectQuery, request::RequestDb};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};

pub(super) const PATH: &str = "/bytebase.v1.ProjectService/ListProjects";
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
        let page = query
            .execute(&db)
            .await
            .map_err(|e| ConnectError::internal(e.to_string()))?;
        let projects = page
            .projects
            .into_iter()
            .map(|p| serde_json::from_value(p.public_fields()?))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| ConnectError::internal(e.to_string()))?;
        Ok(Response::new(ListProjectsResponse {
            projects,
            next_page_token: page.next_page_token,
            ..Default::default()
        }))
    }
}
