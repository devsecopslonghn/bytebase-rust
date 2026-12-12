mod write;
use super::{
    headers, permissions,
    principal::PrincipalResolver,
    service::AuthService,
    wire::bytebase::v1::{
        BatchGetGroupsRequest, BatchGetGroupsResponse, GetGroupRequest, Group, ListGroupsRequest,
        ListGroupsResponse,
    },
};
use crate::store::{
    account_filter::AccountFilter, metadata_json, pagination::Page, request::RequestDb,
};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::json;
use std::collections::HashMap;
pub(super) use write::{CREATE, DELETE, UPDATE};

pub(super) const GET: &str = "/bytebase.v1.GroupService/GetGroup";
pub(super) const BATCH: &str = "/bytebase.v1.GroupService/BatchGetGroups";
pub(super) const LIST: &str = "/bytebase.v1.GroupService/ListGroups";
const FIELDS: &str = "id,email,name,description,payload::text";

fn internal(e: impl std::fmt::Display) -> ConnectError {
    ConnectError::internal(e.to_string())
}

fn group(row: &tokio_postgres::Row) -> Result<Group, ConnectError> {
    let payload =
        metadata_json::decode("bytebase.store.GroupPayload", row.get(4)).map_err(internal)?;
    let mut value = json!(payload);
    let email = row.get::<_, Option<&str>>(1).unwrap_or_default();
    let id = if email.is_empty() { row.get(0) } else { email };
    value["name"] = json!(format!("groups/{id}"));
    value["email"] = json!(email);
    value["title"] = json!(row.get::<_, &str>(2));
    value["description"] = json!(row.get::<_, &str>(3));
    let mut group: Group = serde_json::from_value(value).map_err(internal)?;
    for member in &mut group.members {
        if member.role.is_unknown() {
            member.role = Default::default();
        }
    }
    Ok(group)
}

fn identifier(name: &str) -> &str {
    name.strip_prefix("groups/").unwrap_or(name)
}

impl AuthService {
    async fn read_groups(
        &self,
        ctx: RequestContext,
        names: &[String],
        batch: bool,
    ) -> Result<Vec<Group>, ConnectError> {
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (caller, claims) = self.authenticate_access(&token).await?;
        let ws = claims.workspace_id;
        let ids: Vec<_> = names
            .iter()
            .map(|name| identifier(name).to_owned())
            .collect();
        let sql = format!(
            "SELECT {FIELDS} FROM user_group
            WHERE workspace=$1 AND (id=ANY($2) OR email=ANY($2))"
        );
        let rows = RequestDb::new(self.pool.clone(), ctx.deadline())
            .query(sql, vec![Box::new(ws.clone()), Box::new(ids)])
            .await
            .map_err(internal)?;
        let mut by_id = HashMap::new();
        let mut by_email = HashMap::new();
        for row in &rows {
            by_id.insert(row.get::<_, &str>(0), row);
            if let Some(email) = row.get::<_, Option<&str>>(1) {
                by_email.insert(email, row);
            }
        }
        let mut result = Vec::with_capacity(names.len());
        let member = format!("users/{}", caller.email);
        let mut can_read = None;
        for name in names {
            let key = identifier(name);
            let missing = || ConnectError::not_found(format!("group {name:?} not found"));
            // Email lookups take precedence over legacy SCIM IDs that contain '@'.
            let row = if key.contains('@') {
                by_email.get(key).or_else(|| by_id.get(key))
            } else {
                by_id.get(key)
            };
            let Some(row) = row else {
                return Err(if batch {
                    missing()
                } else {
                    ConnectError::not_found(format!("cannot found the group {name}"))
                });
            };
            let item = group(row)?;
            if !item.members.iter().any(|m| m.member == member) {
                let allowed = match can_read {
                    Some(v) => v,
                    None => {
                        let v = PrincipalResolver::new(self.pool.clone())
                            .check_workspace_permission(&ws, &caller, self.saas, "bb.groups.get")
                            .await
                            .map_err(internal)?;
                        can_read = Some(v);
                        v
                    }
                };
                if !allowed {
                    if batch {
                        return Err(missing());
                    }
                    return Err(permissions::denied_detail(
                        ConnectError::permission_denied(
                            "user does not have permission \"bb.groups.get\"",
                        ),
                        GET,
                        &["bb.groups.get"],
                        &[],
                    ));
                }
            }
            result.push(item);
        }
        Ok(result)
    }
    pub(super) async fn get_group(
        &self,
        ctx: RequestContext,
        req: GetGroupRequest,
    ) -> ServiceResult<Group> {
        let mut groups = self.read_groups(ctx, &[req.name], false).await?;
        Ok(Response::new(groups.remove(0)))
    }
    pub(super) async fn batch_groups(
        &self,
        ctx: RequestContext,
        req: BatchGetGroupsRequest,
    ) -> ServiceResult<BatchGetGroupsResponse> {
        let groups = self.read_groups(ctx, &req.names, true).await?;
        Ok(Response::new(BatchGetGroupsResponse {
            groups,
            ..Default::default()
        }))
    }
    pub(super) async fn list_groups(
        &self,
        ctx: RequestContext,
        req: ListGroupsRequest,
    ) -> ServiceResult<ListGroupsResponse> {
        let access = self
            .authorize_projects(&ctx, LIST, "bb.groups.list", &[])
            .await?;
        let page = Page::parse(req.page_size, &req.page_token, 1000)
            .map_err(ConnectError::invalid_argument)?;
        let mut filter = tokio::task::spawn_blocking(move || AccountFilter::groups(&req.filter))
            .await
            .map_err(internal)?
            .map_err(ConnectError::invalid_argument)?;
        let ws = filter.bind(access.claims.workspace_id);
        let mut sql = format!(
            "SELECT {FIELDS} FROM user_group g WHERE workspace={ws} AND ({})",
            filter.predicate
        );
        if let Some(project) = filter.project.take() {
            let project = filter.bind(format!("projects/{project}"));
            sql.push_str(&format!(" AND EXISTS(SELECT 1 FROM policy p
                CROSS JOIN LATERAL jsonb_array_elements(p.payload->'bindings') b
                CROSS JOIN LATERAL jsonb_array_elements_text(b->'members') m(member)
                WHERE p.workspace={ws} AND p.type='IAM' AND (p.resource_type='WORKSPACE' OR (p.resource_type='PROJECT' AND p.resource={project}))
                AND b->>'role' NOT LIKE 'roles/workspace%' AND m.member IN ('allUsers',concat('groups/',g.id),concat('groups/',g.email)))"));
        }
        let limit = filter.bind(i64::from(page.limit) + 1);
        let offset = filter.bind(i64::from(page.offset));
        sql.push_str(&format!(" ORDER BY email,id LIMIT {limit} OFFSET {offset}"));
        let mut rows = RequestDb::new(self.pool.clone(), ctx.deadline())
            .query(sql, filter.args)
            .await
            .map_err(internal)?;
        let next_page_token = if rows.len() > page.limit as usize {
            rows.pop();
            page.next_token()
        } else {
            String::new()
        };
        let groups = rows.iter().map(group).collect::<Result<Vec<_>, _>>()?;
        Ok(Response::new(ListGroupsResponse {
            groups,
            next_page_token,
            ..Default::default()
        }))
    }
}
