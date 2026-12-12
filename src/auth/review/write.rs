use super::{
    AuthService, CREATE, ConnectError, DELETE, RequestContext, RequestDb, Response, ReviewConfig,
    ServiceResult, UPDATE, fetch, internal, resource_ids, rules,
};
use crate::auth::{
    permissions,
    principal::PrincipalResolver,
    project_create::{ProjectAudit, valid_resource_id},
    validation,
    wire::bytebase::v1::{
        CreateReviewConfigRequest, DeleteReviewConfigRequest, UpdateReviewConfigRequest,
    },
};
use buffa_types::google::protobuf::Empty;
use serde_json::json;
use std::time::Instant;

async fn read(db: &RequestDb, ws: &str, id: &str) -> Result<ReviewConfig, ConnectError> {
    fetch(db, ws, Some(id))
        .await?
        .pop()
        .ok_or_else(|| ConnectError::not_found(format!("review config {id:?} not found")))
}
async fn insert(
    db: &RequestDb,
    ws: &str,
    config: &ReviewConfig,
) -> Result<ReviewConfig, ConnectError> {
    let payload = rules::payload(&config.rules)?;
    let [id] = resource_ids(&config.name, ["reviewConfigs"]).map_err(|e| {
        ConnectError::invalid_argument(format!(
            "invalid config name {}: {}",
            config.name,
            e.message.as_deref().unwrap_or_default()
        ))
    })?;
    if !valid_resource_id(id) {
        return Err(ConnectError::invalid_argument(format!(
            "invalid config id {}",
            config.name
        )));
    }
    // Go ignores enabled on create and relies on the database default.
    let sql =
        "INSERT INTO review_config(id,workspace,name,payload) VALUES($1,$2,$3,$4::text::jsonb)";
    db.query(
        sql.into(),
        vec![
            Box::new(id.to_owned()),
            Box::new(ws.to_owned()),
            Box::new(config.title.clone()),
            Box::new(payload),
        ],
    )
    .await
    .map_err(|e| {
        if e.to_string().contains("duplicate key") {
            ConnectError::already_exists(format!("review config ID {id:?} already exists"))
        } else {
            internal(e)
        }
    })?;
    read(db, ws, id).await
}
async fn patch(
    db: &RequestDb,
    ws: &str,
    req: &UpdateReviewConfigRequest,
) -> Result<ReviewConfig, ConnectError> {
    let config = &req.review_config;
    let [id] = resource_ids(&config.name, ["reviewConfigs"])?;
    let keys = || -> crate::store::request::Parameters {
        vec![Box::new(id.to_owned()), Box::new(ws.to_owned())]
    };
    if db
        .query(
            "SELECT 1 FROM review_config WHERE id=$1 AND workspace=$2".into(),
            keys(),
        )
        .await
        .map_err(internal)?
        .is_empty()
    {
        if req.allow_missing {
            return insert(db, ws, config).await;
        }
        return Err(ConnectError::not_found(format!(
            "review config {id:?} not found"
        )));
    }
    let (mut title, mut enabled, mut payload) = (None, None, None);
    for field in &req.update_mask.paths {
        match field.as_str() {
            "title" => title = Some(config.title.clone()),
            "enabled" => enabled = Some(config.enabled),
            "rules" => payload = Some(rules::payload(&config.rules)?),
            _ => {
                return Err(ConnectError::invalid_argument(format!(
                    "invalid update mask path {field:?}"
                )));
            }
        }
    }
    if req.update_mask.paths.is_empty() {
        return Err(ConnectError::internal("no fields to update"));
    }
    let sql = "UPDATE review_config SET name=coalesce($3,name),enabled=coalesce($4,enabled),payload=coalesce($5::text::jsonb,payload) WHERE id=$1 AND workspace=$2";
    let mut args = keys();
    args.push(Box::new(title));
    args.push(Box::new(enabled));
    args.push(Box::new(payload));
    db.query(sql.into(), args).await.map_err(internal)?;
    read(db, ws, id).await
}
async fn remove(db: &RequestDb, ws: &str, name: &str) -> Result<Empty, ConnectError> {
    let [id] = resource_ids(name, ["reviewConfigs"])?;
    db.query(
        "DELETE FROM review_config WHERE id=$1 AND workspace=$2".into(),
        vec![Box::new(id.to_owned()), Box::new(ws.to_owned())],
    )
    .await
    .map_err(|e| ConnectError::internal(format!("failed to delete review config: {e}")))?;
    let sql="UPDATE policy SET payload=CASE WHEN (payload->'tags')-'bb.tag.review_config'='{}'::jsonb THEN '{}'::jsonb
 ELSE jsonb_build_object('tags',(payload->'tags')-'bb.tag.review_config') END, updated_at=now()
 WHERE workspace=$1 AND type='TAG' AND enforce AND payload->'tags'->>'bb.tag.review_config'=$2";
    db.query(
        sql.into(),
        vec![Box::new(ws.to_owned()), Box::new(name.to_owned())],
    )
    .await
    .map_err(|e| ConnectError::internal(format!("failed to update tag policy: {e}")))?;
    Ok(Empty::default())
}
impl AuthService {
    pub(in crate::auth) async fn create_review_config(
        &self,
        ctx: RequestContext,
        req: CreateReviewConfigRequest,
    ) -> ServiceResult<ReviewConfig> {
        validation::review_config(
            "bytebase.v1.CreateReviewConfigRequest",
            req.review_config.as_option(),
        )?;
        let started = Instant::now();
        let access = self
            .authorize_projects(&ctx, CREATE, "bb.reviewConfigs.create", &[])
            .await?;
        let ws = &access.claims.workspace_id;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let outcome = async {
            let review_config = req
                .review_config
                .as_option()
                .ok_or_else(|| ConnectError::invalid_argument("review_config is required"))?;
            insert(&db, ws, review_config).await
        }
        .await;
        ProjectAudit {
            started,
            method: CREATE,
            parent: format!("workspaces/{ws}"),
            resource: req.review_config.name.clone(),
            request: json!(req),
        }
        .write(self, &ctx, &access.user, access.claims, &outcome)
        .await;
        outcome.map(Response::new)
    }

    pub(in crate::auth) async fn update_review_config(
        &self,
        ctx: RequestContext,
        req: UpdateReviewConfigRequest,
    ) -> ServiceResult<ReviewConfig> {
        validation::review_config(
            "bytebase.v1.UpdateReviewConfigRequest",
            req.review_config.as_option(),
        )?;
        let started = Instant::now();
        let access = self
            .authorize_projects(&ctx, UPDATE, "bb.reviewConfigs.update", &[])
            .await?;
        let ws = &access.claims.workspace_id;
        if req.allow_missing
            && !PrincipalResolver::new(self.pool.clone())
                .check_workspace_permission(ws, &access.user, self.saas, "bb.reviewConfigs.create")
                .await
                .map_err(|e| {
                    ConnectError::internal(format!(
                        "failed to check create permission \"bb.reviewConfigs.create\", extra [], err: {e}"
                    ))
                })?
        {
            return Err(permissions::denied_detail(
                ConnectError::permission_denied(
                    "permission denied: allow_missing=true requires both bb.reviewConfigs.update and bb.reviewConfigs.create, extra []",
                ),
                UPDATE,
                &["bb.reviewConfigs.update", "bb.reviewConfigs.create"],
                &[],
            ));
        }
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let outcome = patch(&db, ws, &req).await;
        ProjectAudit {
            started,
            method: UPDATE,
            parent: format!("workspaces/{ws}"),
            resource: req
                .review_config
                .as_option()
                .map(|r| r.name.clone())
                .unwrap_or_default(),
            request: json!(req),
        }
        .write(self, &ctx, &access.user, access.claims, &outcome)
        .await;
        outcome.map(Response::new)
    }

    pub(in crate::auth) async fn delete_review_config(
        &self,
        ctx: RequestContext,
        req: DeleteReviewConfigRequest,
    ) -> ServiceResult<Empty> {
        let started = Instant::now();
        let access = self
            .authorize_projects(&ctx, DELETE, "bb.reviewConfigs.delete", &[])
            .await?;
        let ws = &access.claims.workspace_id;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let outcome = remove(&db, ws, &req.name).await;
        ProjectAudit {
            started,
            method: DELETE,
            parent: format!("workspaces/{ws}"),
            resource: req.name.clone(),
            request: json!(req),
        }
        .write(self, &ctx, &access.user, access.claims, &outcome)
        .await;
        outcome.map(Response::new)
    }
}
