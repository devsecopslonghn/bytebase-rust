use super::{
    headers,
    projects::resource_ids,
    service::AuthService,
    wire::bytebase::v1::{
        GetQueryHistoryRequest, ListQueryHistoriesRequest, ListQueryHistoriesResponse,
        QueryHistory, SearchQueryHistoriesRequest, SearchQueryHistoriesResponse,
    },
};
use crate::store::{pagination::Page, query_filter::HistoryFilter, request::RequestDb};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::{Value, json};
use tokio_postgres::Row;

pub(super) const GET: &str = "/bytebase.v1.QueryHistoryService/GetQueryHistory";
pub(super) const LIST: &str = "/bytebase.v1.QueryHistoryService/ListQueryHistories";
pub(super) const SEARCH: &str = "/bytebase.v1.QueryHistoryService/SearchQueryHistories";

pub(super) const SQL_GET: &str = "/bytebase.v1.SQLService/GetQueryHistory";
pub(super) const SQL_LIST: &str = "/bytebase.v1.SQLService/ListQueryHistories";
pub(super) const SQL_SEARCH: &str = "/bytebase.v1.SQLService/SearchQueryHistories";

const SELECT: &str = r#"SELECT h.project,h.resource_id,h.database,h.statement,h.type,h.creator,
 to_char(h.created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
 h.payload::text,
 CASE WHEN h.creator LIKE '%@service.bytebase.com' THEN
      (SELECT email FROM service_account WHERE email=lower(h.creator))
      WHEN h.creator LIKE '%@workload.bytebase.com' THEN
      (SELECT email FROM workload_identity WHERE email=lower(h.creator))
      ELSE (SELECT email FROM principal WHERE email=h.creator) END
 FROM query_history h JOIN project p ON p.resource_id=h.project WHERE "#;

fn convert(row: &Row) -> Result<QueryHistory, String> {
    let text = |i: usize| row.get::<_, &str>(i);
    let email = row
        .get::<_, Option<&str>>(8)
        .ok_or_else(|| format!("cannot found user with email {}", text(5)))?;
    let payload: Value = serde_json::from_str(text(7)).map_err(|e| e.to_string())?;
    let kind = match text(4) {
        v @ ("QUERY" | "EXPORT") => v,
        _ => "TYPE_UNSPECIFIED",
    };
    let mut result = json!({
        "name": format!("projects/{}/queryHistories/{}",text(0),text(1)),
        "creator": format!("users/{email}"),
        "database": text(2),
        "statement": text(3),
        "createTime": text(6),
        "type": kind,
    });
    for key in ["error", "duration"] {
        if !payload[key].is_null() {
            result[key] = payload[key].clone()
        }
    }
    serde_json::from_value(result).map_err(|e| e.to_string())
}

impl AuthService {
    pub(super) async fn get_history(
        &self,
        ctx: RequestContext,
        req: GetQueryHistoryRequest,
    ) -> ServiceResult<QueryHistory> {
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, claims) = self.authenticate_access(&token).await?;
        let [project, id] = resource_ids(&req.name, ["projects", "queryHistories"])?;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let rows = db
            .query(
                format!(
                    "{SELECT} p.workspace=$1 AND h.creator=$2 AND h.project=$3 AND h.resource_id=$4"
                ),
                vec![
                    Box::new(claims.workspace_id),
                    Box::new(user.email),
                    Box::new(project.to_string()),
                    Box::new(id.to_string()),
                ],
            )
            .await
            .map_err(|e| ConnectError::internal(format!("failed to get query history: {e}")))?;
        let row = rows.first().ok_or_else(|| {
            ConnectError::not_found(format!("query history {:?} not found", req.name))
        })?;
        Ok(Response::new(convert(row).map_err(|e| {
            ConnectError::internal(format!("failed to convert query history: {e}"))
        })?))
    }

    pub(super) async fn search_histories(
        &self,
        ctx: RequestContext,
        req: SearchQueryHistoriesRequest,
    ) -> ServiceResult<SearchQueryHistoriesResponse> {
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, claims) = self.authenticate_access(&token).await?;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let [project] = resource_ids(&req.parent, ["projects"])?;
        if project == "-" {
            return Err(ConnectError::invalid_argument(
                "the wildcard parent \"projects/-\" is not supported; specify a concrete project",
            ));
        }
        if db
            .query(
                "SELECT 1 FROM project WHERE workspace=$1 AND resource_id=$2".into(),
                vec![
                    Box::new(claims.workspace_id.clone()),
                    Box::new(project.to_owned()),
                ],
            )
            .await
            .map_err(|e| ConnectError::internal(format!("failed to get project: {e}")))?
            .is_empty()
        {
            return Err(ConnectError::not_found(format!(
                "project {:?} not found",
                req.parent
            )));
        }
        let (query_histories, next_page_token) = fetch(
            db,
            claims.workspace_id,
            Some(user.email),
            project,
            req.filter,
            req.page_size,
            &req.page_token,
        )
        .await?;
        Ok(Response::new(SearchQueryHistoriesResponse {
            query_histories,
            next_page_token,
            ..Default::default()
        }))
    }

    pub(super) async fn list_histories(
        &self,
        ctx: RequestContext,
        req: ListQueryHistoriesRequest,
    ) -> ServiceResult<ListQueryHistoriesResponse> {
        self.list_histories_for(ctx, req, LIST).await
    }

    pub(super) async fn list_histories_for(
        &self,
        ctx: RequestContext,
        req: ListQueryHistoriesRequest,
        method: &'static str,
    ) -> ServiceResult<ListQueryHistoriesResponse> {
        let access = self
            .authorize_projects(
                &ctx,
                method,
                "bb.queryHistories.list",
                std::slice::from_ref(&req.parent),
            )
            .await?;
        let [project] = resource_ids(&req.parent, ["projects"])?;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let (query_histories, next_page_token) = fetch(
            db,
            access.claims.workspace_id,
            None,
            project,
            req.filter,
            req.page_size,
            &req.page_token,
        )
        .await?;
        Ok(Response::new(ListQueryHistoriesResponse {
            query_histories,
            next_page_token,
            ..Default::default()
        }))
    }
}

async fn fetch(
    db: RequestDb,
    ws: String,
    owner: Option<String>,
    project: &str,
    filter: String,
    size: i32,
    token: &str,
) -> Result<(Vec<QueryHistory>, String), ConnectError> {
    let list = owner.is_none();
    let mut f = tokio::task::spawn_blocking(move || HistoryFilter::parse(&filter, list))
        .await
        .map_err(|e| ConnectError::internal(e.to_string()))?
        .map_err(ConnectError::invalid_argument)?;
    let page = Page::parse(size, token, 1000).map_err(ConnectError::invalid_argument)?;
    let workspace = f.bind(ws);
    let mut sql = format!("{SELECT} p.workspace={workspace} AND ({})", f.predicate);
    if let Some(email) = owner {
        sql.push_str(&format!(" AND h.creator={}", f.bind(email)))
    }
    if project != "-" {
        sql.push_str(&format!(" AND h.project={}", f.bind(project.to_owned())))
    }
    sql.push_str(&format!(
        " ORDER BY h.created_at DESC,h.resource_id DESC LIMIT {} OFFSET {}",
        f.bind(i64::from(page.limit) + 1),
        f.bind(i64::from(page.offset))
    ));
    let rows = db
        .query(sql, f.args)
        .await
        .map_err(|e| ConnectError::internal(format!("failed to list history: {e}")))?;
    let limit = page.limit as usize;
    let next = if rows.len() > limit {
        page.next_token()
    } else {
        String::new()
    };
    let items = rows
        .iter()
        .take(limit)
        .map(convert)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ConnectError::internal(format!("failed to convert log entity: {e}")))?;
    Ok((items, next))
}
