use super::{AuthService, LIST, SELECT, issue, resource_ids};
use crate::auth::{
    headers,
    principal::PrincipalResolver,
    wire::bytebase::v1::{
        ListIssuesRequest, ListIssuesResponse, SearchIssuesRequest, SearchIssuesResponse,
    },
};
use crate::store::{
    issue_filter::Filter,
    pagination::Page,
    projects::ProjectQuery,
    request::{Parameters, RequestDb},
};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};

impl AuthService {
    pub(crate) async fn list_issues(
        &self,
        ctx: RequestContext,
        req: ListIssuesRequest,
    ) -> ServiceResult<ListIssuesResponse> {
        self.issue_page(ctx, req, false).await.map(Response::new)
    }
    pub(crate) async fn search_issues(
        &self,
        ctx: RequestContext,
        req: SearchIssuesRequest,
    ) -> ServiceResult<SearchIssuesResponse> {
        let list = self
            .issue_page(
                ctx,
                ListIssuesRequest {
                    parent: req.parent,
                    filter: req.filter,
                    query: req.query,
                    page_size: req.page_size,
                    page_token: req.page_token,
                    order_by: req.order_by,
                    ..Default::default()
                },
                true,
            )
            .await?;
        Ok(Response::new(SearchIssuesResponse {
            issues: list.issues,
            next_page_token: list.next_page_token,
            ..Default::default()
        }))
    }
    async fn issue_page(
        &self,
        ctx: RequestContext,
        req: ListIssuesRequest,
        search: bool,
    ) -> Result<ListIssuesResponse, ConnectError> {
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, claims) = self.authenticate_access(&token).await?;
        if !search {
            self.authorize_project_principal(
                &ctx,
                LIST,
                "bb.issues.list",
                std::slice::from_ref(&req.parent),
                &user,
                &claims,
            )
            .await?;
        }
        if req.page_size < 0 {
            return Err(ConnectError::invalid_argument(format!(
                "page size must be non-negative: {}",
                req.page_size
            )));
        }
        let [project] = resource_ids(&req.parent, ["projects"])?;
        let page = Page::parse(req.page_size, &req.page_token, 1000)
            .map_err(ConnectError::invalid_argument)?;
        let mut filter = Filter::parse(&req.filter).map_err(ConnectError::invalid_argument)?;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let internal = |_| ConnectError::internal("failed to search issue");
        for name in filter.creator.iter().chain(filter.current_approver.iter()) {
            let email = name.strip_prefix("users/").unwrap_or(name);
            let found = db
                .query(
                    "SELECT 1 FROM principal WHERE email=$1".into(),
                    vec![Box::new(email.to_owned())],
                )
                .await
                .map_err(internal)?;
            if found.is_empty() {
                return Err(ConnectError::invalid_argument(format!(
                    "failed to parse filter: internal: failed to get user {name} with error cannot found user {email}"
                )));
            }
        }
        let ws = &claims.workspace_id;
        let ids = if search {
            let resolver = PrincipalResolver::new(self.pool.clone());
            let projects = if project == "-" {
                ProjectQuery::active(ws)
            } else {
                ProjectQuery::by_ids(ws, vec![project.to_owned()])
            }
            .execute(&db)
            .await
            .map_err(|_| ConnectError::internal("failed to list projects"))?
            .projects;
            if project != "-" && projects.is_empty() {
                return Err(ConnectError::not_found(format!(
                    "project not found for id: {project}"
                )));
            }
            let perm = "bb.issues.get";
            let err = |_| ConnectError::internal("failed to check permission");
            let allowed = if resolver
                .check_workspace_permission(ws, &user, self.saas, perm)
                .await
                .map_err(err)?
            {
                projects.into_iter().map(|p| p.id).collect::<Vec<_>>()
            } else {
                resolver
                    .project_grants(ws, &user, perm, &projects)
                    .await
                    .map_err(err)?
                    .into_iter()
                    .collect()
            };
            if project != "-" && allowed.is_empty() {
                return Err(ConnectError::permission_denied(format!(
                    "user does not have permission {perm:?} in {:?}",
                    req.parent
                )));
            }
            allowed
        } else {
            vec![project.to_owned()]
        };
        if let Some(name) = &filter.current_approver {
            let member = format!("users/{}", name.strip_prefix("users/").unwrap_or(name));
            let resolver = PrincipalResolver::new(self.pool.clone());
            let policy = resolver
                .iam_policy(ws)
                .await
                .map_err(|_| ConnectError::internal("failed to get workspace iam policy"))?;
            let global = resolver.approval_roles(ws, &member, &policy).await;
            let resources = ids
                .iter()
                .map(|p| format!("projects/{p}"))
                .collect::<Vec<_>>();
            let rows=db.query("SELECT resource,payload::text FROM policy WHERE workspace=$1 AND type='IAM' AND resource_type='PROJECT' AND resource=ANY($2)".into(),vec![Box::new(ws.clone()),Box::new(resources)]).await.map_err(internal)?;
            let mut pairs = Vec::new();
            for id in &ids {
                pairs.extend(global.iter().map(|role| (id.clone(), role.clone())));
            }
            for row in rows {
                let Some(id) = row.get::<_, &str>(0).strip_prefix("projects/") else {
                    continue;
                };
                let policy = serde_json::from_str(row.get(1))
                    .map_err(|_| ConnectError::internal("invalid project policy"))?;
                pairs.extend(
                    resolver
                        .approval_roles(ws, &member, &policy)
                        .await
                        .into_iter()
                        .map(|role| (id.to_string(), role)),
                );
            }
            filter.roles = Some(pairs);
        }
        let mut args: Parameters = vec![
            Box::new(ws.clone()),
            Box::new(ids),
            Box::new(page.limit + 1),
            Box::new(page.offset),
        ];
        let clause = filter
            .query(&req.query, &req.order_by, &mut args)
            .map_err(ConnectError::invalid_argument)?;
        let rows = db
            .query(format!("{SELECT} WHERE {clause}"), args)
            .await
            .map_err(internal)?;
        let next_page_token = if rows.len() > page.limit as usize {
            page.next_token()
        } else {
            String::new()
        };
        let issues = rows
            .iter()
            .take(page.limit as usize)
            .map(issue)
            .collect::<Result<_, _>>()?;
        Ok(ListIssuesResponse {
            issues,
            next_page_token,
            ..Default::default()
        })
    }
}
