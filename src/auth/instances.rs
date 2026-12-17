mod catalog;
pub(super) mod mysql;
mod periodic;
pub(super) mod redis;
mod sync;
pub(super) const SYNC: &str = "/bytebase.v1.InstanceService/SyncInstance";
pub(super) const BATCH_SYNC: &str = "/bytebase.v1.InstanceService/BatchSyncInstances";
pub(super) mod preview;
pub(super) const PREVIEW: &str = "/bytebase.v1.InstanceService/ListInstanceDatabase";
mod data_source;
pub(super) use data_source::permit_reader;
pub(super) const ADD_DATA_SOURCE: &str = "/bytebase.v1.InstanceService/AddDataSource";
pub(super) const REMOVE_DATA_SOURCE: &str = "/bytebase.v1.InstanceService/RemoveDataSource";
pub(super) const UPDATE_DATA_SOURCE: &str = "/bytebase.v1.InstanceService/UpdateDataSource";
mod create;
mod neon;
mod sample;
pub(super) const IMPORT: &str = "/bytebase.v1.InstanceService/ImportInstances";
pub(super) const DISCOVER_NEON: &str = "/bytebase.v1.InstanceService/DiscoverNeonBranches";
pub(super) const PREPARE_SAMPLE: &str = "/bytebase.v1.InstanceService/PrepareSampleProjectInstance";
pub(super) const CREATE: &str = "/bytebase.v1.InstanceService/CreateInstance";
mod sources;
mod update;
pub(super) const UPDATE: &str = "/bytebase.v1.InstanceService/UpdateInstance";
pub(super) const BATCH_UPDATE: &str = "/bytebase.v1.InstanceService/BatchUpdateInstances";
mod lifecycle;
pub(super) const DELETE: &str = "/bytebase.v1.InstanceService/DeleteInstance";
pub(super) const UNDELETE: &str = "/bytebase.v1.InstanceService/UndeleteInstance";
use super::{
    database::instance_resource,
    headers, instance_roles,
    projects::resource_ids,
    service::AuthService,
    session_policy::{SessionPolicy, now_seconds},
    wire::bytebase::v1::{
        GetInstanceRequest, Instance, ListInstancesRequest, ListInstancesResponse,
    },
};
use crate::store::{
    database_filter::{Filter, instance_order},
    metadata_json,
    pagination::Page,
    request::RequestDb,
};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::json;

pub(super) const GET: &str = "/bytebase.v1.InstanceService/GetInstance";
pub(super) const LIST: &str = "/bytebase.v1.InstanceService/ListInstances";
const READ: &str =
    "SELECT i.resource_id,i.project,i.deleted,i.environment,i.metadata::text,p.deleted
FROM instance i LEFT JOIN project p ON p.resource_id=i.project AND p.workspace=i.workspace";
fn internal(e: impl std::fmt::Display) -> ConnectError {
    ConnectError::internal(e.to_string())
}

fn convert(row: &tokio_postgres::Row, unified: bool) -> Result<Instance, ConnectError> {
    let id: &str = row.get(0);
    let name = match row.get::<_, Option<&str>>(1) {
        Some(p) => format!("projects/{p}/instances/{id}"),
        None => format!("instances/{id}"),
    };
    let raw: &str = row.get(4);
    let data = json!(metadata_json::decode("bytebase.store.Instance", raw).map_err(internal)?);
    let mut result = render(&name, &data, row.get(3), row.get(2), unified)?;
    if let Some(roles) = data.get("roles") {
        let stored: Vec<instance_roles::StoredRole> =
            serde_json::from_value(roles.clone()).map_err(internal)?;
        result.roles = stored
            .into_iter()
            .map(|role| instance_roles::render(&name, role))
            .collect();
    }
    Ok(result)
}

impl AuthService {
    async fn unified_activation(&self, ctx: &RequestContext, ws: &str) -> bool {
        SessionPolicy::new(self.pool.clone(), self.license.clone())
            .with_deadline(ctx.deadline())
            .effective(ws, now_seconds())
            .await
            .unified_instances()
    }

    pub(super) async fn get_instance(
        &self,
        ctx: RequestContext,
        req: GetInstanceRequest,
    ) -> ServiceResult<Instance> {
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, claims) = self.authenticate_access(&token).await?;
        let ws = &claims.workspace_id;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let name = &req.name;
        let (owner, id) = if let Ok([id]) = resource_ids(name, ["instances"]) {
            (None, id)
        } else if let Ok([p, id]) = resource_ids(name, ["projects", "instances"]) {
            (Some(p), id)
        } else {
            self.authorize_project_principal(&ctx, GET, "bb.instances.get", &[], &user, &claims)
                .await?;
            return Err(ConnectError::invalid_argument(format!(
                "invalid instance name {name:?}"
            )));
        };
        let sql = format!(
            "{READ} WHERE i.workspace=$1 AND i.resource_id=$2 AND i.project IS NOT DISTINCT FROM $3::text"
        );
        let row = db
            .query(
                sql,
                vec![
                    Box::new(ws.clone()),
                    Box::new(id.to_owned()),
                    Box::new(owner.map(str::to_owned)),
                ],
            )
            .await
            .map_err(internal)?
            .pop()
            .ok_or_else(|| ConnectError::not_found(format!("instance {name:?} not found")))?;
        if let Some(p) = owner
            && row.get::<_, Option<bool>>(5) != Some(false)
        {
            return Err(ConnectError::not_found(format!("project {p:?} not found")));
        }
        self.authorize_project_principal(
            &ctx,
            GET,
            "bb.instances.get",
            std::slice::from_ref(name),
            &user,
            &claims,
        )
        .await?;
        Ok(Response::new(convert(
            &row,
            self.unified_activation(&ctx, ws).await,
        )?))
    }

    pub(super) async fn list_instances(
        &self,
        ctx: RequestContext,
        req: ListInstancesRequest,
    ) -> ServiceResult<ListInstancesResponse> {
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, claims) = self.authenticate_access(&token).await?;
        let ws = &claims.workspace_id;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let projects = self
            .authorize_project_principal(
                &ctx,
                LIST,
                "bb.instances.list",
                req.parent.as_slice(),
                &user,
                &claims,
            )
            .await?;
        let page = Page::parse(req.page_size, &req.page_token, 1000)
            .map_err(ConnectError::invalid_argument)?;
        let owner = if let Some(parent) = &req.parent {
            let invalid =
                || ConnectError::invalid_argument(format!("invalid instance parent {parent:?}"));
            let [p] = resource_ids(parent, ["projects"]).map_err(|_| invalid())?;
            if p == "-" {
                return Err(invalid());
            }
            if p == "default" || p == format!("default-{ws}") {
                return Err(ConnectError::invalid_argument(format!(
                    "default project {parent:?} cannot own instances"
                )));
            }
            if !projects
                .iter()
                .any(|project| project.id == p && !project.deleted)
            {
                return Err(ConnectError::not_found(format!(
                    "project {parent:?} not found"
                )));
            }
            Some(p)
        } else {
            None
        };
        let mut filter =
            Filter::instances(&req.filter, owner).map_err(ConnectError::invalid_argument)?;
        let sort = instance_order(&req.order_by).map_err(ConnectError::invalid_argument)?;
        let scope = filter.bind(ws.clone());
        let project = filter.bind(owner.map(str::to_owned));
        let limit = filter.bind(i64::from(page.limit) + 1);
        let offset = filter.bind(i64::from(page.offset));
        let active = if req.show_deleted {
            ""
        } else {
            "AND NOT i.deleted"
        };
        let sql = format!(
            "{READ} WHERE i.workspace={scope} AND i.project IS NOT DISTINCT FROM {project}::text {active} AND ({}) ORDER BY {sort} LIMIT {limit} OFFSET {offset}",
            filter.predicate
        );
        let rows = db.query(sql, filter.args).await.map_err(internal)?;
        let next_page_token = if rows.len() > page.limit as usize {
            page.next_token()
        } else {
            String::new()
        };
        let unified = self.unified_activation(&ctx, ws).await;
        let instances = rows
            .iter()
            .take(page.limit as usize)
            .map(|r| convert(r, unified))
            .collect::<Result<_, _>>()?;
        Ok(Response::new(ListInstancesResponse {
            instances,
            next_page_token,
            ..Default::default()
        }))
    }
}

// The caller holds the workspace quota lock through the subsequent write.
async fn check_quota(
    tx: &tokio_postgres::Transaction<'_>,
    ws: &str,
    plan: &super::session_policy::Subscription,
    adding: bool,
    activating: bool,
) -> Result<Option<ConnectError>, crate::store::request::Error> {
    let usage = tx
        .query_one(
            "SELECT count(*),count(*) FILTER(WHERE (metadata->>'activation')::boolean)
         FROM instance WHERE workspace=$1 AND NOT deleted",
            &[&ws],
        )
        .await?;
    let limit = plan.instance_limit();
    if adding && limit >= 0 && usage.get::<_, i64>(0) >= limit {
        return Ok(Some(ConnectError::resource_exhausted(format!(
            "reached the maximum instance count {limit}"
        ))));
    }
    if activating
        && !plan.unified_instances()
        && usage.get::<_, i64>(1) >= i64::from(plan.active_instances)
    {
        return Ok(Some(ConnectError::resource_exhausted(format!(
            "activation instance count has reached the limit ({})",
            plan.active_instances
        ))));
    }
    Ok(None)
}

fn render(
    name: &str,
    data: &serde_json::Value,
    env: Option<&str>,
    deleted: bool,
    unified: bool,
) -> Result<Instance, ConnectError> {
    let mut out = instance_resource(name, data, env, unified);
    out["state"] = json!(if deleted { "DELETED" } else { "ACTIVE" });
    for field in [
        "externalLink",
        "syncInterval",
        "syncDatabases",
        "lastSyncTime",
        "labels",
        "vendor",
    ] {
        if let Some(value) = data.get(field) {
            out[field] = value.clone();
        }
    }
    serde_json::from_value(out).map_err(internal)
}
