use super::{
    headers,
    projects::resource_ids,
    service::AuthService,
    wire::bytebase::v1::{InstanceRole, ListInstanceRolesRequest, ListInstanceRolesResponse},
};
use crate::store::request::RequestDb;
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use regex::Regex;
use std::sync::LazyLock;

pub(super) const LIST: &str = "/bytebase.v1.InstanceRoleService/ListInstanceRoles";

// MariaDB can include a credential in the grant display text. Match the
// whole remaining quoted portion of that grant line, as Go does.
static GRANT_CREDENTIAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(IDENTIFIED (?:BY|VIA) [^'\n]*)'[^\n]*'").expect("grant display expression")
});

#[derive(serde::Deserialize)]
pub(super) struct StoredRole {
    #[serde(default)]
    name: String,
    attribute: Option<String>,
}

pub(super) fn render(parent: &str, role: StoredRole) -> InstanceRole {
    let attribute = role.attribute.map(|text| {
        GRANT_CREDENTIAL
            .replace_all(&text, "${1}'<redacted>'")
            .into_owned()
    });
    InstanceRole {
        name: format!("{parent}/roles/{}", role.name),
        role_name: role.name,
        attribute,
        ..Default::default()
    }
}
impl AuthService {
    pub(super) async fn list_instance_roles(
        &self,
        ctx: RequestContext,
        req: ListInstanceRolesRequest,
    ) -> ServiceResult<ListInstanceRolesResponse> {
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, claims) = self.authenticate_access(&token).await?;
        let parent = &req.parent;
        let (project, instance) = if let Ok([id]) = resource_ids(parent, ["instances"]) {
            (None, id)
        } else if let Ok([project, id]) = resource_ids(parent, ["projects", "instances"]) {
            (Some(project), id)
        } else {
            return Err(ConnectError::invalid_argument(format!(
                "invalid instance name {parent:?}"
            )));
        };
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let sql = "SELECT i.metadata->>'roles',p.deleted FROM instance i
            LEFT JOIN project p ON p.workspace=i.workspace AND p.resource_id=i.project
            WHERE i.workspace=$1 AND i.resource_id=$2 AND i.project IS NOT DISTINCT FROM $3::text";
        let rows = db
            .query(
                sql.into(),
                vec![
                    Box::new(claims.workspace_id.clone()),
                    Box::new(instance.to_owned()),
                    Box::new(project.map(str::to_owned)),
                ],
            )
            .await
            .map_err(|e| ConnectError::internal(e.to_string()))?;
        let row = rows
            .first()
            .ok_or_else(|| ConnectError::not_found(format!("instance {parent:?} not found")))?;
        if let Some(id) = project
            && row.get::<_, Option<bool>>(1) != Some(false)
        {
            return Err(ConnectError::not_found(format!("project {id:?} not found")));
        }
        self.authorize_project_principal(
            &ctx,
            LIST,
            "bb.instanceRoles.list",
            std::slice::from_ref(parent),
            &user,
            &claims,
        )
        .await?;
        // The source uses the cached projection for every request, including
        // refresh and requests with page fields.
        let stored: Vec<StoredRole> =
            serde_json::from_str(row.get::<_, Option<&str>>(0).unwrap_or("[]"))
                .map_err(|e| ConnectError::internal(e.to_string()))?;
        Ok(Response::new(ListInstanceRolesResponse {
            roles: stored
                .into_iter()
                .map(|role| render(parent, role))
                .collect(),
            ..Default::default()
        }))
    }
}
