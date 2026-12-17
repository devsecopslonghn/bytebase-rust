use super::{
    headers,
    principal::{Principal, PrincipalKind, PrincipalResolver},
    projects::resource_ids,
    service::AuthService,
    wire::bytebase::v1::{
        GetSavedQueryPolicyRequest, GetSavedQueryRequest, SavedQuery, SavedQueryBinding,
        SavedQueryPolicy, UpdateSavedQueryStarRequest,
    },
};
use crate::store::request::RequestDb;
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio_postgres::Row;

mod list;
mod organize;
mod write;
pub(super) const CREATE: &str = "/bytebase.v1.SavedQueryService/CreateSavedQuery";
pub(super) const UPDATE: &str = "/bytebase.v1.SavedQueryService/UpdateSavedQuery";

mod search;
pub(super) const SEARCH: &str = "/bytebase.v1.SavedQueryService/SearchSavedQueries";
pub(super) const FOLDERS: &str = "/bytebase.v1.SavedQueryService/SearchSavedQueryFolders";

pub(super) const LIST: &str = "/bytebase.v1.SavedQueryService/ListSavedQueries";
mod set_policy;
pub(super) const MOVE: &str = "/bytebase.v1.SavedQueryService/MoveMySavedQueries";
pub(super) const DELETE: &str = "/bytebase.v1.SavedQueryService/DeleteSavedQuery";
pub(super) const SET: &str = "/bytebase.v1.SavedQueryService/SetSavedQueryPolicy";
pub(super) const GET: &str = "/bytebase.v1.SavedQueryService/GetSavedQuery";
pub(super) const POLICY: &str = "/bytebase.v1.SavedQueryService/GetSavedQueryPolicy";
pub(super) const STAR: &str = "/bytebase.v1.SavedQueryService/UpdateSavedQueryStar";

fn missing() -> ConnectError {
    ConnectError::not_found("cannot find the saved query")
}
fn internal(e: impl std::fmt::Display) -> ConnectError {
    ConnectError::internal(format!("failed to get saved query: {e}"))
}

const FIELDS: &str = r#"SELECT q.resource_id,q.project,q.creator,q.name,q.folder,coalesce(q.payload->>'database',''),
 to_char(q.created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
 to_char(q.updated_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
 CASE WHEN $3 THEN q.statement ELSE left(q.statement,2097152) END,octet_length(q.statement),
 EXISTS (SELECT 1 FROM saved_query_star WHERE saved_query=q.resource_id AND principal=$2),q.bindings::text
 FROM saved_query q JOIN project p ON p.resource_id=q.project WHERE p.workspace=$1 AND NOT p.deleted"#;

struct Stored {
    query: SavedQuery,
    bindings: Vec<SavedQueryBinding>,
}

fn decode(row: &Row) -> Result<Stored, ConnectError> {
    let text = |i: usize| row.get::<_, &str>(i);
    let mut query: SavedQuery = serde_json::from_value(json!({
    "name":format!("projects/{}/savedQueries/{}",text(1),text(0)),
    "project":format!("projects/{}",text(1)),
    "creator":format!("users/{}",text(2)),
    "title":text(3),"folder":text(4),"database":text(5),
    "createTime":text(6),"updateTime":text(7),"starred":row.get::<_,bool>(10)
    }))
    .map_err(internal)?;
    query.content = text(8).as_bytes().to_vec();
    query.content_size = i64::from(row.get::<_, i32>(9));
    Ok(Stored {
        query,
        bindings: serde_json::from_str(text(11)).map_err(internal)?,
    })
}

fn policy(mut bindings: Vec<SavedQueryBinding>) -> Result<SavedQueryPolicy, ConnectError> {
    // Hash stored resource names before converting them to the public binding form.
    let canonical = serde_json::to_string(&bindings)
        .map_err(internal)?
        .replace('&', "\\u0026")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029");
    let digest = Sha256::digest(canonical.as_bytes());
    let etag = format!("{:x}", axum::body::Bytes::copy_from_slice(&digest));
    for binding in &mut bindings {
        for member in &mut binding.members {
            if let Some(id) = member.strip_prefix("users/") {
                *member = format!("user:{id}")
            } else if let Some(id) = member.strip_prefix("groups/") {
                *member = format!("group:{id}")
            }
        }
    }
    Ok(SavedQueryPolicy {
        bindings,
        etag,
        ..Default::default()
    })
}

fn caller_member(user: &Principal) -> String {
    let prefix = match user.kind {
        PrincipalKind::EndUser => "users",
        PrincipalKind::ServiceAccount => "serviceAccounts",
        PrincipalKind::WorkloadIdentity => "workloadIdentities",
    };
    format!("{prefix}/{}", user.email)
}
impl AuthService {
    async fn saved_groups(&self, ws: &str, member: &str) -> Result<Vec<String>, ConnectError> {
        // Snapshot group names use the email, falling back to ID only for groups without email.
        let client = self.pool.get().await.map_err(internal)?;
        let query="SELECT 'groups/'||coalesce(nullif(email,''),id) FROM user_group WHERE workspace=$1
                 AND payload->'members' @> jsonb_build_array(jsonb_build_object('member',$2::text))";
        let rows = client
            .query(query, &[&ws, &member])
            .await
            .map_err(|e| ConnectError::internal(format!("failed to resolve groups: {e}")))?;

        Ok(rows.iter().map(|r| r.get(0)).collect())
    }

    async fn saved_permission(
        &self,
        ws: &str,
        user: &Principal,
        row: &Stored,
        permission: &str,
    ) -> Result<bool, ConnectError> {
        if row.query.creator.strip_prefix("users/") == Some(user.email.as_str()) {
            return Ok(true);
        }
        let member = caller_member(user);
        let resolver = PrincipalResolver::new(self.pool.clone());
        let members: Vec<_> = row
            .bindings
            .iter()
            .filter(|binding| match permission {
                "bb.savedQueries.get" | "bb.savedQueries.getIamPolicy" => {
                    matches!(binding.level.to_i32(), 1 | 2)
                }
                "bb.savedQueries.update" => binding.level.to_i32() == 2,
                _ => false,
            })
            .flat_map(|b| b.members.iter())
            .collect();
        if members.contains(&&member) {
            return Ok(true);
        }
        if user.kind == PrincipalKind::EndUser
            && members.iter().any(|m| m.starts_with("groups/"))
            && self
                .saved_groups(ws, &member)
                .await?
                .iter()
                .any(|g| members.contains(&g))
        {
            return Ok(true);
        }
        resolver
            .project_wide_permission(
                ws,
                user,
                self.saas,
                permission,
                row.query.project.strip_prefix("projects/"),
            )
            .await
            .map_err(|e| {
                ConnectError::internal(format!("failed to check permission with error: {e}"))
            })
    }

    async fn read_saved(
        &self,
        ctx: &RequestContext,
        name: &str,
        method: &str,
    ) -> Result<(Stored, String), ConnectError> {
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, claims) = self.authenticate_access(&token).await?;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let ws = claims.workspace_id;
        let [project, id] = resolve(&db, &ws, name).await?;
        let stored = load(&db, &ws, &user.email, project, id, method == GET).await?;
        let permission = if method == POLICY {
            "bb.savedQueries.getIamPolicy"
        } else {
            "bb.savedQueries.get"
        };
        if !self
            .saved_permission(&ws, &user, &stored, permission)
            .await?
        {
            return Err(missing());
        }
        Ok((stored, user.email))
    }
    pub(super) async fn get_saved_query(
        &self,
        ctx: RequestContext,
        req: GetSavedQueryRequest,
    ) -> ServiceResult<SavedQuery> {
        Ok(Response::new(
            self.read_saved(&ctx, &req.name, GET).await?.0.query,
        ))
    }
    pub(super) async fn get_saved_policy(
        &self,
        ctx: RequestContext,
        req: GetSavedQueryPolicyRequest,
    ) -> ServiceResult<SavedQueryPolicy> {
        let (row, _) = self.read_saved(&ctx, &req.resource, POLICY).await?;
        Ok(Response::new(policy(row.bindings)?))
    }
    pub(super) async fn star_saved_query(
        &self,
        ctx: RequestContext,
        req: UpdateSavedQueryStarRequest,
    ) -> ServiceResult<SavedQuery> {
        let (mut row, email) = self.read_saved(&ctx, &req.name, STAR).await?;
        let [project, id] = resource_ids(&req.name, ["projects", "savedQueries"])?;
        let sql = if req.starred {
            "WITH target AS (SELECT resource_id FROM saved_query WHERE resource_id=$1 AND project=$2 FOR UPDATE),
 changed AS (INSERT INTO saved_query_star(saved_query,principal) SELECT resource_id,$3 FROM target ON CONFLICT DO NOTHING) SELECT 1 FROM target"
        } else {
            "WITH target AS (SELECT resource_id FROM saved_query WHERE resource_id=$1 AND project=$2),
 changed AS (DELETE FROM saved_query_star WHERE saved_query IN (SELECT resource_id FROM target) AND principal=$3) SELECT 1 FROM target"
        };
        let rows = RequestDb::new(self.pool.clone(), ctx.deadline())
            .query(
                sql.into(),
                vec![
                    Box::new(id.to_owned()),
                    Box::new(project.to_owned()),
                    Box::new(email),
                ],
            )
            .await
            .map_err(|e| ConnectError::internal(format!("failed to update star: {e}")))?;
        if rows.is_empty() {
            return Err(missing());
        }
        row.query.starred = req.starred;
        Ok(Response::new(row.query))
    }
}

async fn resolve<'a>(
    db: &RequestDb,
    ws: &str,
    name: &'a str,
) -> Result<[&'a str; 2], ConnectError> {
    let [project, id] = resource_ids(name, ["projects", "savedQueries"])?;

    resolve_project(db, ws, project).await?;
    Ok([project, id])
}

async fn resolve_project(db: &RequestDb, ws: &str, project: &str) -> Result<(), ConnectError> {
    if project != "-"
        && db
            .query(
                "SELECT 1 FROM project WHERE workspace=$1 AND resource_id=$2".into(),
                vec![Box::new(ws.to_owned()), Box::new(project.to_owned())],
            )
            .await
            .map_err(internal)?
            .is_empty()
    {
        return Err(ConnectError::not_found(format!(
            "project {project:?} not found"
        )));
    }

    Ok(())
}
async fn load(
    db: &RequestDb,
    ws: &str,
    email: &str,
    project: &str,
    id: &str,
    full: bool,
) -> Result<Stored, ConnectError> {
    let rows = db
        .query(
            format!("{FIELDS} AND q.project=$4 AND q.resource_id=$5"),
            vec![
                Box::new(ws.to_owned()),
                Box::new(email.to_owned()),
                Box::new(full),
                Box::new(project.to_owned()),
                Box::new(id.to_owned()),
            ],
        )
        .await
        .map_err(internal)?;
    let stored = decode(rows.first().ok_or_else(missing)?)?;
    Ok(stored)
}
