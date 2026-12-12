use super::{
    database_target::DatabaseTarget,
    service::AuthService,
    wire::bytebase::v1::{
        Changelog, ChangelogView, GetChangelogRequest, ListChangelogsRequest,
        ListChangelogsResponse,
    },
};
use crate::store::{changelog_filter::ChangelogFilter, pagination::Page};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::json;

pub(super) const LIST: &str = "/bytebase.v1.ChangelogService/ListChangelogs";
pub(super) const GET: &str = "/bytebase.v1.ChangelogService/GetChangelog";

const HISTORY: &str = r#"SELECT c.resource_id,to_char(c.created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
    c.status,CASE WHEN $3 THEN COALESCE(s.raw_dump,'') ELSE '' END,
    COALESCE(c.payload->>'taskRun',''),COALESCE(p.name,'')
    FROM changelog c
    LEFT JOIN sync_history s ON s.resource_id=c.sync_history
    LEFT JOIN task t ON t.project=(regexp_match(c.payload->>'taskRun','projects/([^/]+)/'))[1]
        AND t.id=(regexp_match(c.payload->>'taskRun','tasks/([0-9]+)/'))[1]::int
    LEFT JOIN plan p ON p.project=t.project AND p.id=t.plan_id
    JOIN db d ON d.instance=c.instance AND d.name=c.db_name
    JOIN instance i ON i.resource_id=d.instance
    WHERE c.instance=$1 AND c.db_name=$2
        AND ($4::text IS NULL OR c.resource_id=$4)
        AND ($5::text IS NULL OR c.status=$5)
        AND (NOT $6 OR c.sync_history IS NOT NULL)
        AND ($7::text IS NULL OR c.created_at >= $7::text::timestamptz)
        AND ($8::text IS NULL OR c.created_at <= $8::text::timestamptz)
        AND ($9::text IS NULL OR c.created_at < $9::text::timestamptz)
        AND d.project=$12 AND i.workspace=$13 AND i.project IS NOT DISTINCT FROM $14::text
    ORDER BY c.created_at DESC,c.resource_id DESC LIMIT $10 OFFSET $11"#;

async fn history(
    target: DatabaseTarget,
    parent: &str,
    id: Option<&str>,
    view: buffa::EnumValue<ChangelogView>,
    filter: ChangelogFilter,
    limit: i32,
    offset: i32,
) -> Result<Vec<Changelog>, ConnectError> {
    let rows = target
        .db
        .query(
            HISTORY.into(),
            vec![
                Box::new(target.instance),
                Box::new(target.database),
                Box::new(view == buffa::EnumValue::Known(ChangelogView::Full)),
                Box::new(id.map(str::to_owned)),
                Box::new(filter.status),
                Box::new(filter.snapshot),
                Box::new(filter.after),
                Box::new(filter.before),
                Box::new(filter.strictly_before),
                Box::new(i64::from(limit)),
                Box::new(i64::from(offset)),
                Box::new(target.project),
                Box::new(target.access.claims.workspace_id),
                Box::new(target.owner),
            ],
        )
        .await
        .map_err(|e| ConnectError::internal(format!("failed to list changelogs: {e}")))?;
    rows.into_iter()
        .map(|row| {
            let id: &str = row.get(0);
            let schema: &str = row.get(3);
            serde_json::from_value(json!({
                "name":format!("{parent}/changelogs/{id}"),"createTime":row.get::<_,&str>(1),
                "status":row.get::<_,&str>(2),"schema":schema,"schemaSize":schema.len().to_string(),
                "taskRun":row.get::<_,&str>(4),"planTitle":row.get::<_,&str>(5)
            }))
            .map_err(|e| ConnectError::internal(e.to_string()))
        })
        .collect()
}
impl AuthService {
    pub(super) async fn list_changelogs(
        &self,
        ctx: RequestContext,
        req: ListChangelogsRequest,
    ) -> ServiceResult<ListChangelogsResponse> {
        let target = self
            .database_target(&ctx, &req.parent, LIST, "bb.changelogs.list", "")
            .await?;
        let page = Page::parse(req.page_size, &req.page_token, 1000)
            .map_err(ConnectError::invalid_argument)?;
        let filter = ChangelogFilter::parse(&req.filter).map_err(|e| {
            ConnectError::invalid_argument(format!(
                "failed to parse the filter {:?}: invalid_argument: {e}",
                req.filter
            ))
        })?;
        let mut changelogs = history(
            target,
            &req.parent,
            None,
            req.view,
            filter,
            page.limit + 1,
            page.offset,
        )
        .await?;
        let next_page_token = if changelogs.len() > page.limit as usize {
            changelogs.pop();
            page.next_token()
        } else {
            String::new()
        };
        Ok(Response::new(ListChangelogsResponse {
            changelogs,
            next_page_token,
            ..Default::default()
        }))
    }
    pub(super) async fn get_changelog(
        &self,
        ctx: RequestContext,
        req: GetChangelogRequest,
    ) -> ServiceResult<Changelog> {
        let (parent, id) = req
            .name
            .rsplit_once("/changelogs/")
            .filter(|(_, id)| !id.is_empty() && !id.contains('/'))
            .ok_or_else(|| {
                ConnectError::invalid_argument(format!("invalid request {:?}", req.name))
            })?;
        let target = self
            .database_target(&ctx, parent, GET, "bb.changelogs.get", "")
            .await?;
        let item = history(
            target,
            parent,
            Some(id),
            req.view,
            ChangelogFilter::default(),
            1,
            0,
        )
        .await?
        .pop()
        .ok_or_else(|| ConnectError::not_found(format!("changelog {id:?} not found")))?;
        Ok(Response::new(item))
    }
}
