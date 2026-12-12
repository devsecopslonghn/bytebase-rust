use super::{
    AuthService, ConnectError, FIELDS, PrincipalKind, PrincipalResolver, RequestContext, RequestDb,
    Response, ServiceResult, caller_member, decode, headers, internal, resolve_project,
    resource_ids,
};
use crate::{
    auth::wire::bytebase::v1::{
        SearchSavedQueriesRequest, SearchSavedQueriesResponse, SearchSavedQueryFoldersRequest,
        SearchSavedQueryFoldersResponse,
    },
    store::{
        pagination::Page,
        request::Parameters,
        saved_filter::{self, GRANTED},
    },
};
use std::collections::BTreeSet;

enum Search {
    Queries,
    Folders,
}

struct Scope {
    db: RequestDb,
    args: Parameters,
}
impl Scope {
    async fn predicate(&mut self, filter: &str, titles: bool) -> Result<String, ConnectError> {
        let (expr, creators) = saved_filter::search(filter, &mut self.args, titles)
            .map_err(ConnectError::invalid_argument)?;
        if !creators.is_empty() {
            const UNKNOWN: &str =
                "SELECT c.email FROM unnest($1::text[]) WITH ORDINALITY c(email,n)
            WHERE NOT EXISTS(SELECT 1 FROM principal p WHERE p.email=c.email)
            ORDER BY n LIMIT 1";
            let missing = self
                .db
                .query(UNKNOWN.into(), vec![Box::new(creators)])
                .await
                .map_err(internal)?;
            if let Some(r) = missing.first() {
                return Err(ConnectError::invalid_argument(format!(
                    "user with email {} not found",
                    r.get::<_, &str>(0)
                )));
            }
        }
        Ok(format!(
            "q.project=$4 AND ($6 OR q.creator=$2 OR {GRANTED}) AND ({expr})"
        ))
    }
}

impl AuthService {
    async fn saved_scope(
        &self,
        ctx: &RequestContext,
        parent: &str,
        kind: Search,
    ) -> Result<Scope, ConnectError> {
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, claims) = self.authenticate_access(&token).await?;
        let ws = claims.workspace_id;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let [id] = resource_ids(parent, ["projects"])?;
        resolve_project(&db, &ws, id).await?;
        // The third projection parameter chooses previews for queries or
        // excludes the root folder for folder discovery.
        let (method, projection): (&str, Box<dyn tokio_postgres::types::ToSql + Send + Sync>) =
            match kind {
                Search::Queries => ("SearchSavedQueries", Box::new(false)),
                Search::Folders => ("SearchSavedQueryFolders", Box::new(String::new())),
            };
        if id == "-" {
            return Err(ConnectError::invalid_argument(format!(
                "{method} does not support parent \"projects/-\""
            )));
        }
        let resolver = PrincipalResolver::new(self.pool.clone());
        let wide = |permission| {
            resolver.project_wide_permission(&ws, &user, self.saas, permission, Some(id))
        };
        if !wide("bb.savedQueries.search").await.map_err(internal)? {
            return Err(ConnectError::permission_denied(
                "permission denied: bb.savedQueries.search",
            ));
        }
        let mut members = vec![caller_member(&user)];
        if user.kind == PrincipalKind::EndUser {
            members.extend(self.saved_groups(&ws, &members[0]).await?);
        }
        let unrestricted = wide("bb.savedQueries.get").await.map_err(internal)?;
        let args: Parameters = vec![
            Box::new(ws),
            Box::new(user.email),
            projection,
            Box::new(id.to_owned()),
            Box::new(members),
            Box::new(unrestricted),
        ];
        Ok(Scope { db, args })
    }

    pub(in crate::auth) async fn search_saved_queries(
        &self,
        ctx: RequestContext,
        req: SearchSavedQueriesRequest,
    ) -> ServiceResult<SearchSavedQueriesResponse> {
        let mut scope = self.saved_scope(&ctx, &req.parent, Search::Queries).await?;
        if req.page_size < 0 {
            return Err(ConnectError::invalid_argument(
                "page size cannot be negative",
            ));
        }
        let page = Page::parse(req.page_size, &req.page_token, 1000)
            .map_err(ConnectError::invalid_argument)?;
        let predicate = scope.predicate(&req.filter, true).await?;
        let sql = format!(
            "{FIELDS} AND {predicate} ORDER BY q.name,q.resource_id LIMIT {} OFFSET {}",
            page.limit + 1,
            page.offset
        );
        let rows =
            scope.db.query(sql, scope.args).await.map_err(|e| {
                ConnectError::internal(format!("failed to list saved queries: {e}"))
            })?;
        let mut result = SearchSavedQueriesResponse::default();
        if rows.len() > page.limit as usize {
            result.next_page_token = page.next_token()
        }
        for row in rows.iter().take(page.limit as usize) {
            result.saved_queries.push(decode(row)?.query)
        }
        Ok(Response::new(result))
    }

    pub(in crate::auth) async fn search_saved_folders(
        &self,
        ctx: RequestContext,
        req: SearchSavedQueryFoldersRequest,
    ) -> ServiceResult<SearchSavedQueryFoldersResponse> {
        let mut scope = self.saved_scope(&ctx, &req.parent, Search::Folders).await?;
        let predicate = scope.predicate(&req.filter, false).await?;
        let sql = format!(
            "SELECT DISTINCT q.folder FROM saved_query q JOIN project p ON p.resource_id=q.project WHERE p.workspace=$1 AND NOT p.deleted AND q.folder<>$3 AND {predicate}"
        );
        let rows = scope.db.query(sql, scope.args).await.map_err(|e| {
            ConnectError::internal(format!("failed to search saved query folders: {e}"))
        })?;
        let mut paths = BTreeSet::new();
        for row in rows {
            let path = row.get::<_, &str>(0);
            for (index, _) in path.match_indices('/') {
                paths.insert(path[..index].to_owned());
            }
            paths.insert(path.to_owned());
        }
        Ok(Response::new(SearchSavedQueryFoldersResponse {
            folders: paths.into_iter().collect(),
            ..Default::default()
        }))
    }
}
