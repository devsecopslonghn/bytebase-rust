mod rules;
mod write;
pub(super) const CREATE: &str = "/bytebase.v1.ReviewConfigService/CreateReviewConfig";
pub(super) const UPDATE: &str = "/bytebase.v1.ReviewConfigService/UpdateReviewConfig";
pub(super) const DELETE: &str = "/bytebase.v1.ReviewConfigService/DeleteReviewConfig";
pub(super) const LIST: &str = "/bytebase.v1.ReviewConfigService/ListReviewConfigs";
pub(super) const GET: &str = "/bytebase.v1.ReviewConfigService/GetReviewConfig";
use super::{
    projects::resource_ids,
    service::AuthService,
    wire::bytebase::v1::{
        GetReviewConfigRequest, ListReviewConfigsRequest, ListReviewConfigsResponse, ReviewConfig,
    },
};
use crate::store::request::RequestDb;
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};

fn internal(e: impl std::fmt::Display) -> ConnectError {
    ConnectError::internal(e.to_string())
}

async fn fetch(
    db: &RequestDb,
    ws: &str,
    id: Option<&str>,
) -> Result<Vec<ReviewConfig>, ConnectError> {
    const CONFIGS:&str="SELECT id,name,enabled,coalesce(payload->'sqlReviewRules',payload->'sql_review_rules','[]'::jsonb)::text
 FROM review_config WHERE workspace=$1 AND ($2::text IS NULL OR id=$2)";
    let rows = db
        .query(
            CONFIGS.into(),
            vec![Box::new(ws.to_owned()), Box::new(id.map(str::to_owned))],
        )
        .await
        .map_err(internal)?;
    let mut configs = vec![];
    for row in rows {
        let rules = serde_json::from_str(row.get::<_, &str>(3)).map_err(internal)?;
        configs.push(ReviewConfig {
            name: format!("reviewConfigs/{}", row.get::<_, &str>(0)),
            title: row.get(1),
            enabled: row.get(2),
            rules,
            ..Default::default()
        });
    }
    if configs.is_empty() {
        return Ok(configs);
    }
    // Go GetProject includes archived rows even when the converter requests active ones.
    const TAGS:&str="SELECT resource,payload->'tags'->>'bb.tag.review_config' FROM policy t
 WHERE workspace=$1 AND type='TAG' AND enforce AND payload->'tags'->>'bb.tag.review_config' IS NOT NULL
 AND ((resource_type='PROJECT' AND EXISTS (SELECT 1 FROM project p WHERE p.workspace=$1 AND 'projects/'||p.resource_id=t.resource))
 OR (resource_type='ENVIRONMENT' AND EXISTS (SELECT 1 FROM setting s, jsonb_array_elements(s.value::jsonb->'environments') e
 WHERE s.workspace=$1 AND s.name='ENVIRONMENT' AND 'environments/'||(e->>'id')=t.resource))) ORDER BY resource";
    let tags = db
        .query(TAGS.into(), vec![Box::new(ws.to_owned())])
        .await
        .map_err(internal)?;
    let mut by_name: std::collections::HashMap<_, _> = configs
        .iter_mut()
        .map(|c| (c.name.as_str(), &mut c.resources))
        .collect();
    for tag in tags {
        if let Some(resources) = by_name.get_mut(tag.get::<_, &str>(1)) {
            resources.push(tag.get(0))
        }
    }
    Ok(configs)
}

impl AuthService {
    pub(super) async fn list_review_configs(
        &self,
        ctx: RequestContext,
        _: ListReviewConfigsRequest,
    ) -> ServiceResult<ListReviewConfigsResponse> {
        let access = self
            .authorize_projects(&ctx, LIST, "bb.reviewConfigs.list", &[])
            .await?;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let review_configs = fetch(&db, &access.claims.workspace_id, None).await?;
        Ok(Response::new(ListReviewConfigsResponse {
            review_configs,
            ..Default::default()
        }))
    }
    pub(super) async fn get_review_config(
        &self,
        ctx: RequestContext,
        req: GetReviewConfigRequest,
    ) -> ServiceResult<ReviewConfig> {
        let access = self
            .authorize_projects(&ctx, GET, "bb.reviewConfigs.get", &[])
            .await?;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let [id] = resource_ids(&req.name, ["reviewConfigs"])?;
        fetch(&db, &access.claims.workspace_id, Some(id))
            .await?
            .pop()
            .map(Response::new)
            .ok_or_else(|| {
                ConnectError::not_found(format!("cannot found review config {}", req.name))
            })
    }
}
