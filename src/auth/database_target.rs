use super::{
    headers,
    projects::{ResolvedProjects, resource_ids},
    service::AuthService,
};
use crate::store::request::RequestDb;
use connectrpc::{ConnectError, RequestContext};

fn internal(e: impl std::fmt::Display) -> ConnectError {
    ConnectError::internal(e.to_string())
}
const LOOKUP: &str = "SELECT d.project,d.deleted OR i.deleted, p.deleted FROM instance i
    LEFT JOIN project p ON p.resource_id=i.project AND p.workspace=i.workspace
    LEFT JOIN db d ON d.instance=i.resource_id AND d.name=$3
    WHERE i.workspace=$1 AND i.resource_id=$2
    AND i.project IS NOT DISTINCT FROM $4::text";
pub(super) struct DatabaseTarget {
    pub(super) db: RequestDb,
    pub(super) access: ResolvedProjects,
    pub(super) project: String,
    pub(super) instance: String,
    pub(super) database: String,
    pub(super) deleted: bool,
    pub(super) owner: Option<String>,
}
impl AuthService {
    pub(super) async fn database_target(
        &self,
        ctx: &RequestContext,
        name: &str,
        method: &'static str,
        perm: &'static str,
        suffix: &str,
    ) -> Result<DatabaseTarget, ConnectError> {
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, claims) = self.authenticate_access(&token).await?;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let path = name.strip_suffix(suffix).ok_or_else(|| {
            ConnectError::invalid_argument(format!(
                "failed to parse {name:?}: invalid request {name:?} with suffix {suffix:?}"
            ))
        })?;
        let (owner, instance, database) =
            if let Ok([i, d]) = resource_ids(path, ["instances", "databases"]) {
                (None, i, d)
            } else {
                let [p, i, d] = resource_ids(path, ["projects", "instances", "databases"])
                    .map_err(|e| {
                        ConnectError::invalid_argument(format!(
                            "failed to parse {name:?}: {}",
                            e.message.unwrap_or_default()
                        ))
                    })?;
                (Some(p), i, d)
            };
        let rows = db
            .query_static(
                LOOKUP,
                vec![
                    Box::new(claims.workspace_id.clone()),
                    Box::new(instance.to_owned()),
                    Box::new(database.to_owned()),
                    Box::new(owner.map(str::to_owned)),
                ],
            )
            .await
            .map_err(internal)?;
        let row = rows.first().ok_or_else(|| {
            let key = owner
                .map(|p| format!("projects/{p}/instances/{instance}"))
                .unwrap_or_else(|| instance.to_owned());
            ConnectError::not_found(format!("instance {key:?} not found"))
        })?;
        if let Some(p) = owner
            && row.get::<_, Option<bool>>(2) != Some(false)
        {
            return Err(ConnectError::not_found(format!("project {p:?} not found")));
        }
        let project: String = row
            .get::<_, Option<String>>(0)
            .ok_or_else(|| ConnectError::not_found(format!("database {path:?} not found")))?;
        if owner.is_some_and(|p| p != project) {
            return Err(ConnectError::not_found(format!(
                "database {path:?} not found"
            )));
        }
        let deleted = row.get(1);
        let rows = self
            .authorize_project_principal(
                ctx,
                method,
                perm,
                &[format!("projects/{project}")],
                &user,
                &claims,
            )
            .await?;
        Ok(DatabaseTarget {
            db,
            access: ResolvedProjects { user, claims, rows },
            project,
            instance: instance.into(),
            database: database.into(),
            deleted,
            owner: owner.map(str::to_owned),
        })
    }
}
