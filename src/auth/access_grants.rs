use super::{
    headers,
    projects::resource_ids,
    service::AuthService,
    wire::bytebase::v1::{
        AccessGrant, ActivateAccessGrantRequest, GetAccessGrantRequest, ListAccessGrantsRequest,
        ListAccessGrantsResponse, RevokeAccessGrantRequest, SearchMyAccessGrantsRequest,
        SearchMyAccessGrantsResponse,
    },
};
use crate::store::{
    access_filter,
    pagination::Page,
    request::{Parameters, RequestDb},
};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::{Value, json};

mod create;
pub(super) use create::grant_finding;

pub(super) fn query_hash(statement: &str) -> String {
    use sha2::{Digest, Sha256};
    let trimmed = statement.trim_matches([' ', '\t', '\n', '\r', '\x0b', '\x0c']);
    data_encoding::HEXLOWER.encode(&Sha256::digest(trimmed.as_bytes()))
}

pub(super) const CREATE: &str = "/bytebase.v1.AccessGrantService/CreateAccessGrant";
pub(super) const GET: &str = "/bytebase.v1.AccessGrantService/GetAccessGrant";
pub(super) const LIST: &str = "/bytebase.v1.AccessGrantService/ListAccessGrants";
pub(super) const SEARCH: &str = "/bytebase.v1.AccessGrantService/SearchMyAccessGrants";

const FIELDS: &str = r#"id,creator,status,payload::text,
    to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
    to_char(updated_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
    to_char(expire_time AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
    "#;
const SCOPE: &str =
    "project=$1 AND project IN (SELECT resource_id FROM project WHERE workspace=$2)";

fn internal(e: impl std::fmt::Display) -> ConnectError {
    ConnectError::internal(e.to_string())
}
fn render(project: &str, row: tokio_postgres::Row) -> Result<AccessGrant, ConnectError> {
    let payload: Value = serde_json::from_str(row.get(3)).map_err(internal)?;
    let mut value = json!({"name":format!("projects/{project}/accessGrants/{}",row.get::<_,&str>(0)),
        "creator":format!("users/{}",row.get::<_,&str>(1)),
        "createTime":row.get::<_,&str>(4),"updateTime":row.get::<_,&str>(5)});
    let status: &str = row.get(2);
    if matches!(status, "ACTIVE" | "PENDING" | "REVOKED") {
        value["status"] = json!(status)
    }
    if let Some(time) = row.get::<_, Option<&str>>(6) {
        value["expireTime"] = json!(time)
    } else if let Some(ttl) = payload.get("requestedDuration") {
        value["ttl"] = ttl.clone()
    }
    for field in [
        "targets",
        "query",
        "unmask",
        "export",
        "reason",
        "schema",
        "container",
    ] {
        if let Some(v) = payload.get(field) {
            value[field] = v.clone()
        }
    }
    if let Some(issue) = payload.get("issueId") {
        let id = issue
            .as_str()
            .map(str::to_owned)
            .unwrap_or_else(|| issue.to_string());
        if id != "0" {
            value["issue"] = json!(format!("projects/{project}/issues/{id}"))
        }
    }
    serde_json::from_value(value).map_err(internal)
}

async fn list(
    db: RequestDb,
    workspace: String,
    creator: Option<String>,
    req: ListAccessGrantsRequest,
) -> Result<ListAccessGrantsResponse, ConnectError> {
    let [project] = resource_ids(&req.parent, ["projects"])?;
    let page = Page::parse(req.page_size, &req.page_token, 1000)
        .map_err(ConnectError::invalid_argument)?;
    let mut args: Parameters = vec![
        Box::new(project.to_string()),
        Box::new(workspace),
        Box::new(creator),
        Box::new(i64::from(page.limit + 1)),
        Box::new(i64::from(page.offset)),
    ];
    let filter =
        access_filter::predicate(&req.filter, &mut args).map_err(ConnectError::invalid_argument)?;
    let order = access_filter::order(&req.order_by).map_err(ConnectError::invalid_argument)?;
    let sql = format!(
        "SELECT {FIELDS} FROM access_grant g WHERE {SCOPE} AND ($3::text IS NULL OR creator=$3) AND ({filter}) ORDER BY {order} LIMIT $4 OFFSET $5"
    );
    let mut rows = db.query(sql, args).await.map_err(internal)?;
    let next_page_token = if rows.len() > page.limit as usize {
        rows.pop();
        page.next_token()
    } else {
        String::new()
    };
    let access_grants = rows
        .into_iter()
        .map(|r| render(project, r))
        .collect::<Result<_, _>>()?;
    Ok(ListAccessGrantsResponse {
        access_grants,
        next_page_token,
        ..Default::default()
    })
}

impl AuthService {
    pub(super) async fn get_access_grant(
        &self,
        ctx: RequestContext,
        req: GetAccessGrantRequest,
    ) -> ServiceResult<AccessGrant> {
        let access = self
            .authorize_projects(
                &ctx,
                GET,
                "bb.accessGrants.get",
                std::slice::from_ref(&req.name),
            )
            .await?;
        let [project, id] = resource_ids(&req.name, ["projects", "accessGrants"])?;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let row = db
            .query(
                format!("SELECT {FIELDS} FROM access_grant g WHERE {SCOPE} AND id=$3"),
                vec![
                    Box::new(project.to_string()),
                    Box::new(access.claims.workspace_id),
                    Box::new(id.to_string()),
                ],
            )
            .await
            .map_err(internal)?
            .pop()
            .ok_or_else(|| {
                ConnectError::not_found(format!("access grant {:?} not found", req.name))
            })?;
        render(project, row).map(Response::new)
    }
    pub(super) async fn list_access_grants(
        &self,
        ctx: RequestContext,
        req: ListAccessGrantsRequest,
    ) -> ServiceResult<ListAccessGrantsResponse> {
        let access = self
            .authorize_projects(
                &ctx,
                LIST,
                "bb.accessGrants.list",
                std::slice::from_ref(&req.parent),
            )
            .await?;
        list(
            RequestDb::new(self.pool.clone(), ctx.deadline()),
            access.claims.workspace_id,
            None,
            req,
        )
        .await
        .map(Response::new)
    }
    pub(super) async fn search_my_access_grants(
        &self,
        ctx: RequestContext,
        req: SearchMyAccessGrantsRequest,
    ) -> ServiceResult<SearchMyAccessGrantsResponse> {
        // Custom authorization only returns grants requested by this caller.
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, claims) = self.authenticate_access(&token).await?;
        let [project] = resource_ids(&req.parent, ["projects"])?;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        if project != "-"
            && db
                .query(
                    "SELECT 1 FROM project WHERE resource_id=$1 AND workspace=$2".into(),
                    vec![
                        Box::new(project.to_owned()),
                        Box::new(claims.workspace_id.clone()),
                    ],
                )
                .await
                .map_err(internal)?
                .is_empty()
        {
            return Err(ConnectError::not_found(format!(
                "project {project:?} not found"
            )));
        }
        let result = list(
            RequestDb::new(self.pool.clone(), ctx.deadline()),
            claims.workspace_id,
            Some(user.email),
            ListAccessGrantsRequest {
                parent: req.parent,
                page_size: req.page_size,
                page_token: req.page_token,
                filter: req.filter,
                order_by: req.order_by,
                ..Default::default()
            },
        )
        .await?;
        Ok(Response::new(SearchMyAccessGrantsResponse {
            access_grants: result.access_grants,
            next_page_token: result.next_page_token,
            ..Default::default()
        }))
    }
}

pub(super) const ACTIVATE: &str = "/bytebase.v1.AccessGrantService/ActivateAccessGrant";
impl AuthService {
    pub(super) async fn activate_access_grant(
        &self,
        ctx: RequestContext,
        req: ActivateAccessGrantRequest,
    ) -> ServiceResult<AccessGrant> {
        self.change_grant(ctx, req.name, ACTIVATE, "bb.accessGrants.activate")
            .await
    }
}

pub(super) const REVOKE: &str = "/bytebase.v1.AccessGrantService/RevokeAccessGrant";
impl AuthService {
    pub(super) async fn revoke_access_grant(
        &self,
        ctx: RequestContext,
        req: RevokeAccessGrantRequest,
    ) -> ServiceResult<AccessGrant> {
        self.change_grant(ctx, req.name, REVOKE, "bb.accessGrants.revoke")
            .await
    }
}

impl AuthService {
    async fn change_grant(
        &self,
        ctx: RequestContext,
        name: String,
        method: &'static str,
        permission: &'static str,
    ) -> ServiceResult<AccessGrant> {
        use super::{
            project_create::ProjectAudit,
            session_policy::{SessionPolicy, now_seconds},
        };
        let started = std::time::Instant::now();
        let access = self
            .authorize_projects(&ctx, method, permission, std::slice::from_ref(&name))
            .await?;
        let [project, id] = resource_ids(&name, ["projects", "accessGrants"])?;
        let ws = &access.claims.workspace_id;
        let result=async{
            let plan=SessionPolicy::new(self.pool.clone(),self.license.clone()).with_deadline(ctx.deadline()).effective(ws,now_seconds()).await;
            if !plan.feature_enabled("FEATURE_JIT"){
                return Err(ConnectError::permission_denied("feature FEATURE_JIT is a ENTERPRISE feature, please upgrade to access it"))
            }
            let db=RequestDb::new(self.pool.clone(),ctx.deadline());
            let activate=method==ACTIVATE;
            let params=||->Parameters{vec![Box::new(project.to_owned()),Box::new(ws.clone()),Box::new(id.to_owned())]};
            // Manual activation preserves the existing expiry or requested TTL.
            let sql=format!("UPDATE access_grant SET status=CASE WHEN $4 THEN 'ACTIVE' ELSE 'REVOKED' END,updated_at=now() WHERE {SCOPE} AND id=$3 AND ($4 OR status='ACTIVE') RETURNING {FIELDS}");
            let mut args=params();
            args.push(Box::new(activate));
            if let Some(row)=db.query(sql,args).await.map_err(internal)?.pop(){
                return render(project,row)
            }
            let missing=format!("access grant {name:?} not found");
            if activate{return Err(internal(format!("failed to get access grant: not_found: {missing}")))}
            if db.query(format!("SELECT 1 FROM access_grant WHERE {SCOPE} AND id=$3"),params()).await.map_err(internal)?.is_empty(){
                return Err(ConnectError::not_found(missing))
            }
            Err(ConnectError::failed_precondition(format!("access grant {name:?} is not in ACTIVE status")))
        }.await;
        ProjectAudit {
            started,
            method,
            parent: format!("projects/{project}"),
            resource: name.clone(),
            request: json!({"name":name}),
        }
        .write(self, &ctx, &access.user, access.claims, &result)
        .await;
        result.map(Response::new)
    }
}
