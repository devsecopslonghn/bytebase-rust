use super::{
    AuthService, ConnectError, FIELDS, LIST, PrincipalResolver, RequestContext, RequestDb,
    Response, ServiceResult, decode, internal, resource_ids,
};
use crate::{
    auth::wire::bytebase::v1::{ListSavedQueriesRequest, ListSavedQueriesResponse},
    store::{pagination::Page, request::Parameters, saved_filter},
};
impl AuthService {
    pub(in crate::auth) async fn list_saved_queries(
        &self,
        ctx: RequestContext,
        req: ListSavedQueriesRequest,
    ) -> ServiceResult<ListSavedQueriesResponse> {
        const PERM: &str = "bb.savedQueries.list";
        let resolved = self
            .authorize_projects(&ctx, LIST, PERM, std::slice::from_ref(&req.parent))
            .await?;
        if req.page_size < 0 {
            return Err(ConnectError::invalid_argument(format!(
                "page size must be non-negative: {}",
                req.page_size
            )));
        }
        let [id] = resource_ids(&req.parent, ["projects"])?;
        let ws = resolved.claims.workspace_id;
        let project = (id != "-").then_some(id);
        if !PrincipalResolver::new(self.pool.clone())
            .project_wide_permission(&ws, &resolved.user, self.saas, PERM, project)
            .await
            .map_err(internal)?
        {
            return Err(ConnectError::permission_denied(
                "permission denied: bb.savedQueries.list",
            ));
        }
        let page = Page::parse(req.page_size, &req.page_token, 1000)
            .map_err(ConnectError::invalid_argument)?;
        let mut args: Parameters = vec![
            Box::new(ws),
            Box::new(resolved.user.email),
            Box::new(true),
            Box::new(project.map(str::to_owned)),
            Box::new(i64::from(page.limit) + 1),
            Box::new(i64::from(page.offset)),
        ];
        let predicate = saved_filter::predicate(&req.filter, &mut args)
            .map_err(ConnectError::invalid_argument)?;
        let order = saved_filter::order(&req.order_by).map_err(ConnectError::invalid_argument)?;
        let sql = format!(
            "{FIELDS} AND ($4::text IS NULL OR q.project=$4) AND ({predicate}) ORDER BY {order} LIMIT $5 OFFSET $6"
        );
        let rows = RequestDb::new(self.pool.clone(), ctx.deadline())
            .query(sql, args)
            .await
            .map_err(|e| ConnectError::internal(format!("failed to list saved queries: {e}")))?;
        let mut result = ListSavedQueriesResponse::default();
        if rows.len() > page.limit as usize {
            result.next_page_token = page.next_token()
        }
        for row in rows.iter().take(page.limit as usize) {
            result.saved_queries.push(decode(row)?.query)
        }
        Ok(Response::new(result))
    }
}
