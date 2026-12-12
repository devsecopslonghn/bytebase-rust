use super::{
    AuthService, ConnectError, DELETE, MOVE, RequestContext, RequestDb, Response, ServiceResult,
    headers, json, load, missing, resolve, resolve_project, resource_ids,
};
use crate::auth::{
    project_create::{AuditDetail, ProjectAudit},
    validation::violation_details,
    wire::bytebase::v1::{
        DeleteSavedQueryRequest, MoveMySavedQueriesRequest, MoveMySavedQueriesResponse,
    },
};
use crate::store::request::Error;
use buffa_types::google::protobuf::Empty;
use std::time::Instant;

pub(super) fn folder(s: &str) -> Result<&str, ConnectError> {
    let path = s.trim_matches('/');
    if path.contains("//") {
        return Err(ConnectError::invalid_argument(format!(
            "invalid folder {s:?}: empty path segment"
        )));
    }
    Ok(path)
}

fn validate(req: &MoveMySavedQueriesRequest) -> Result<(), ConnectError> {
    let mut messages = vec![];
    let mut violations = vec![];
    for (field, name, text) in [
        (2, "source_folder", &req.source_folder),
        (3, "target_folder", &req.target_folder),
    ] {
        let (rule, number, reason) = if field == 2 && text.is_empty() {
            ("min_len", 2, "must be at least 1 characters")
        } else if text.chars().count() > 256 {
            ("max_len", 3, "must be at most 256 characters")
        } else {
            continue;
        };
        messages.push(format!("{name}: {reason}"));
        violations.push(json!({"field":{"elements":[{"fieldNumber":field,"fieldName":name,"fieldType":"TYPE_STRING"}]},
 "rule":{"elements":[{"fieldNumber":14,"fieldName":"string","fieldType":"TYPE_MESSAGE"},{"fieldNumber":number,"fieldName":rule,"fieldType":"TYPE_UINT64"}]},
 "ruleId":format!("string.{rule}"),"message":reason}));
    }
    let message = match messages.len() {
        0 => return Ok(()),
        1 => format!("validation error: {}", messages[0]),
        _ => format!("validation errors:\n - {}", messages.join("\n - ")),
    };
    violation_details(message, violations)
}

async fn move_rows(
    db: &RequestDb,
    id: &str,
    email: &str,
    req: &MoveMySavedQueriesRequest,
) -> Result<MoveMySavedQueriesResponse, ConnectError> {
    if id == "-" {
        return Err(ConnectError::invalid_argument(
            "projects/- is not supported",
        ));
    }
    let target = folder(&req.target_folder)?;
    let source = folder(&req.source_folder)?;
    if source.is_empty() {
        return Err(ConnectError::invalid_argument(
            "source_folder cannot be empty",
        ));
    }
    if source == target {
        return Ok(Default::default());
    }
    if target.starts_with(&format!("{source}/")) {
        return Err(ConnectError::invalid_argument(
            "cannot move a folder into itself",
        ));
    }
    let sql="WITH locked AS (
     SELECT resource_id FROM saved_query
     WHERE project=$1 AND creator=$2 AND (folder=$3 OR starts_with(folder,$3||'/'))
     ORDER BY resource_id FOR UPDATE
 ), changed AS (
     UPDATE saved_query SET folder=ltrim($4::text || substring(folder FROM length($3)+1),'/'),updated_at=now()
     WHERE resource_id IN (SELECT resource_id FROM locked) RETURNING 1
 ) SELECT count(*)::int FROM changed";
    let rows = db
        .query(
            sql.into(),
            vec![
                Box::new(id.to_owned()),
                Box::new(email.to_owned()),
                Box::new(source.to_owned()),
                Box::new(target.to_owned()),
            ],
        )
        .await
        .map_err(|e| {
            ConnectError::internal(format!(
                "failed to move folder: failed to move saved query folder: {e}"
            ))
        })?;
    Ok(MoveMySavedQueriesResponse {
        moved_count: rows[0].get(0),
        ..Default::default()
    })
}

async fn remove(db: &RequestDb, id: String, project: String) -> Result<Empty, ConnectError> {
    const STARS: &str = "DELETE FROM saved_query_star WHERE (saved_query,principal) IN (
 SELECT saved_query,principal FROM saved_query_star WHERE saved_query=$1
 AND EXISTS (SELECT 1 FROM saved_query WHERE resource_id=$1 AND project=$2)
 ORDER BY saved_query,principal FOR UPDATE)";
    const QUERY: &str = "DELETE FROM saved_query WHERE resource_id=$1 AND project=$2";
    let removed = db
        .run(move |client| {
            Box::pin(async move {
                let tx = client.transaction().await?;
                tx.execute(STARS, &[&id, &project]).await.map_err(|e| {
                    Error::Other(format!(
                        "failed to delete stars for saved query {id}: {}",
                        Error::from(e)
                    ))
                })?;
                if tx.execute(QUERY, &[&id, &project]).await? == 0 {
                    return Ok(false);
                }
                tx.commit().await?;
                Ok(true)
            })
        })
        .await
        .map_err(|e| ConnectError::internal(format!("failed to delete saved query: {e}")))?;
    if removed {
        Ok(Empty::default())
    } else {
        Err(missing())
    }
}

impl AuthService {
    pub(in crate::auth) async fn move_saved_queries(
        &self,
        ctx: RequestContext,
        req: MoveMySavedQueriesRequest,
    ) -> ServiceResult<MoveMySavedQueriesResponse> {
        let started = Instant::now();
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, claims) = self.authenticate_access(&token).await?;
        let ws = &claims.workspace_id;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let [project] = resource_ids(&req.parent, ["projects"])?;
        resolve_project(&db, ws, project).await?;
        validate(&req)?;
        let parent = if project == "-" {
            format!("workspaces/{ws}")
        } else {
            req.parent.clone()
        };
        let result = move_rows(&db, project, &user.email, &req).await;
        ProjectAudit {
            started,
            method: MOVE,
            parent,
            resource: req.parent.clone(),
            request: json!(req),
        }
        .write(self, &ctx, &user, claims, &result)
        .await;
        result.map(Response::new)
    }
    pub(in crate::auth) async fn delete_saved_query(
        &self,
        ctx: RequestContext,
        req: DeleteSavedQueryRequest,
    ) -> ServiceResult<Empty> {
        let started = Instant::now();
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, claims) = self.authenticate_access(&token).await?;
        let ws = &claims.workspace_id;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let [project, id] = resolve(&db, ws, &req.name).await?;
        let mut detail = None;
        let result = async {
            let stored = load(&db, ws, &user.email, project, id, false).await?;
            if !self
                .saved_permission(ws, &user, &stored, "bb.savedQueries.delete")
                .await?
            {
                detail = Some(AuditDetail::HiddenDenial);
                return Err(missing());
            }
            remove(&db, id.into(), project.into()).await
        }
        .await;
        ProjectAudit {
            started,
            method: DELETE,
            parent: format!("projects/{project}"),
            resource: req.name.clone(),
            request: json!(req),
        }
        .write_with_data(self, &ctx, &user, claims, &result, detail)
        .await;
        result.map(Response::new)
    }
}
