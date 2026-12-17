pub(super) mod change_email;
pub(super) mod create;
pub(super) mod factor;
pub(super) mod password;
pub(super) mod update;
use serde_json::json;
pub(super) mod lifecycle;
use super::{
    headers,
    login_policy::validate_end_user_email,
    password_credentials::lowercase_email,
    principal::{Principal, PrincipalKind},
    service::AuthService,
    session_policy::SessionPolicy,
    wire::bytebase::v1::{
        BatchGetUsersRequest, BatchGetUsersResponse, GetUserRequest, ListUsersRequest,
        ListUsersResponse, User,
    },
};
use crate::store::{metadata_json, request::RequestDb};
use buffa_types::google::protobuf::Empty;
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use std::collections::{HashMap, HashSet};

pub(super) const LIST: &str = "/bytebase.v1.UserService/ListUsers";
pub(super) const GET: &str = "/bytebase.v1.UserService/GetUser";
pub(super) const CURRENT: &str = "/bytebase.v1.UserService/GetCurrentUser";
pub(super) const BATCH: &str = "/bytebase.v1.UserService/BatchGetUsers";

fn user_address(name: &str) -> Result<&str, ConnectError> {
    if name.split('/').count() != 2 {
        return Err(ConnectError::invalid_argument(format!(
            "invalid request {name:?}"
        )));
    }
    let email = name
        .strip_prefix("users/")
        .filter(|v| !v.is_empty())
        .ok_or_else(|| {
            ConnectError::invalid_argument(format!("invalid prefix \"users/\" in request {name:?}"))
        })?;
    Ok(email)
}

fn email(name: &str) -> Result<&str, ConnectError> {
    let email = user_address(name)?;
    validate_end_user_email(email)?;
    Ok(email)
}

fn principal(row: &tokio_postgres::Row) -> Result<Principal, serde_json::Error> {
    Ok(Principal {
        id: row.get(0),
        email: row.get(1),
        name: row.get(2),
        phone: row.get(3),
        deleted: row.get(4),
        profile: metadata_json::decode("bytebase.store.UserProfile", row.get(5))?,
        mfa: metadata_json::decode("bytebase.store.MFAConfig", row.get(6))?,
        created_at: row.get(7),
        kind: PrincipalKind::EndUser,
        password_hash: String::new(),
    })
}

fn conversion(e: impl std::fmt::Display) -> ConnectError {
    ConnectError::internal(format!("failed to convert user: {e}"))
}

impl AuthService {
    pub(super) async fn current_user(&self, ctx: RequestContext, _: Empty) -> ServiceResult<User> {
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, claims) = self
            .authenticate_access(&token)
            .await
            .map_err(|_| ConnectError::unauthenticated("authenticated user not found"))?;
        let ws = &claims.workspace_id;
        let value = SessionPolicy::new(self.pool.clone(), self.license.clone())
            .with_deadline(ctx.deadline())
            .login_user(&user, ws, ws)
            .await
            .map_err(conversion)?;
        serde_json::from_value(value)
            .map(Response::new)
            .map_err(conversion)
    }
    pub(super) async fn get_user(
        &self,
        ctx: RequestContext,
        req: GetUserRequest,
    ) -> ServiceResult<User> {
        self.users_by_name(ctx, GET, &[req.name])
            .await?
            .pop()
            .map(Response::new)
            .ok_or_else(|| ConnectError::internal("missing user result"))
    }
    pub(super) async fn batch_users(
        &self,
        ctx: RequestContext,
        req: BatchGetUsersRequest,
    ) -> ServiceResult<BatchGetUsersResponse> {
        let users = self.users_by_name(ctx, BATCH, &req.names).await?;
        Ok(Response::new(BatchGetUsersResponse {
            users,
            ..Default::default()
        }))
    }

    pub(super) async fn list_users(
        &self,
        ctx: RequestContext,
        req: ListUsersRequest,
    ) -> ServiceResult<ListUsersResponse> {
        use crate::store::{account_filter::AccountFilter, pagination::Page};
        let access = self
            .authorize_projects(&ctx, LIST, "bb.users.list", &[])
            .await?;
        let ws = &access.claims.workspace_id;
        let page = Page::parse(req.page_size, &req.page_token, 1000)
            .map_err(ConnectError::invalid_argument)?;
        let mut filter = tokio::task::spawn_blocking(move || AccountFilter::parse(&req.filter))
            .await
            .map_err(|_| ConnectError::internal("failed to parse filter"))?
            .map_err(ConnectError::invalid_argument)?;
        let mut sql = format!(
            "SELECT id,email,name,phone,deleted,profile::text,mfa_config::text,created_at FROM principal p WHERE ({})",
            filter.predicate
        );
        if !req.show_deleted {
            sql.push_str(" AND NOT deleted");
        }
        if self.saas || filter.project.is_some() {
            let workspace = filter.bind(ws.clone());
            let scope = if let Some(id) = filter.project.take() {
                let resolver = super::principal::PrincipalResolver::new(self.pool.clone());
                let resource = format!("projects/{id}");
                let permission = "bb.projects.get";
                let failed = |_| ConnectError::internal("failed to check user permission");
                if !resolver
                    .check_workspace_permission(ws, &access.user, self.saas, permission)
                    .await
                    .map_err(failed)?
                {
                    let db = RequestDb::new(self.pool.clone(), ctx.deadline());
                    let projects =
                        crate::store::projects::ProjectQuery::by_ids(ws, vec![id.clone()])
                            .execute(&db)
                            .await
                            .map_err(|_| ConnectError::internal("failed to check user permission"))?
                            .projects;
                    if projects.is_empty() {
                        return Err(ConnectError::internal("failed to check user permission"));
                    }
                    if !resolver
                        .project_grants(ws, &access.user, permission, &projects)
                        .await
                        .map_err(failed)?
                        .contains(&id)
                    {
                        return Err(ConnectError::permission_denied(
                            "user does not have permission \"bb.projects.get\"",
                        ));
                    }
                }
                let project = filter.bind(resource);
                format!(
                    "(pol.resource_type='WORKSPACE' OR (pol.resource_type='PROJECT' AND pol.resource={project})) AND binding->>'role' NOT LIKE 'roles/workspace%'"
                )
            } else {
                "pol.resource_type='WORKSPACE'".into()
            };
            sql.push_str(&format!(
                " AND EXISTS (SELECT 1 FROM policy pol,
                jsonb_array_elements(pol.payload->'bindings') binding,
                jsonb_array_elements_text(binding->'members') member
                WHERE pol.workspace={workspace} AND pol.type='IAM' AND {scope}
                AND (member='users/'||p.email OR member='allUsers'))"
            ));
        }
        let limit = filter.bind(i64::from(page.limit) + 1);
        let offset = filter.bind(i64::from(page.offset));
        sql.push_str(&format!(
            " ORDER BY created_at,id LIMIT {limit} OFFSET {offset}"
        ));
        let rows = RequestDb::new(self.pool.clone(), ctx.deadline())
            .query(sql, filter.args)
            .await
            .map_err(|e| ConnectError::internal(format!("failed to list user: {e}")))?;
        let mut entries = rows
            .iter()
            .map(principal)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| ConnectError::internal(format!("failed to list user: {e}")))?;
        let next_page_token = if entries.len() > page.limit as usize {
            entries.pop();
            page.next_token()
        } else {
            String::new()
        };
        let users = self
            .render_users(&ctx, ws, entries.iter().collect())
            .await?;
        Ok(Response::new(ListUsersResponse {
            users,
            next_page_token,
            ..Default::default()
        }))
    }

    async fn users_by_name(
        &self,
        ctx: RequestContext,
        method: &str,
        names: &[String],
    ) -> Result<Vec<User>, ConnectError> {
        let access = self
            .authorize_projects(&ctx, method, "bb.users.get", &[])
            .await?;
        if names.is_empty() {
            return Ok(vec![]);
        }
        let ws = access.claims.workspace_id;
        let emails = names
            .iter()
            .map(|name| email(name).map(lowercase_email))
            .collect::<Result<Vec<_>, _>>()?;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let action = if method == GET {
            "get user"
        } else {
            "batch get users"
        };
        // The pinned SaaS lookup checks direct and allUsers bindings. It does
        // not expand group membership or evaluate binding conditions here.
        let rows = db
            .query(
                "SELECT id,email,name,phone,deleted,profile::text,mfa_config::text,created_at
            FROM principal p WHERE email=ANY($1) AND ($2::text IS NULL OR EXISTS (
                SELECT 1 FROM policy pol,
                jsonb_array_elements(pol.payload->'bindings') binding,
                jsonb_array_elements_text(binding->'members') member
                WHERE pol.workspace=$2 AND pol.resource_type='WORKSPACE' AND pol.type='IAM'
                AND (member='users/'||p.email OR member='allUsers')
            )) ORDER BY created_at"
                    .into(),
                vec![
                    Box::new(emails.clone()),
                    Box::new(self.saas.then(|| ws.clone())),
                ],
            )
            .await
            .map_err(|e| ConnectError::internal(format!("failed to {action}: {e}")))?;
        let mut found = HashMap::new();
        for row in &rows {
            let user = principal(row)
                .map_err(|e| ConnectError::internal(format!("failed to {action}: {e}")))?;
            found.insert(user.email.clone(), user);
        }
        let entries = names
            .iter()
            .zip(emails)
            .map(|(name, key)| {
                let user = found.get(&key).ok_or_else(|| {
                    let missing = if method == GET {
                        &name["users/".len()..]
                    } else {
                        name
                    };
                    ConnectError::not_found(format!("user {missing:?} not found"))
                })?;
                Ok(user)
            })
            .collect::<Result<Vec<_>, ConnectError>>()?;
        self.render_users(&ctx, &ws, entries).await
    }

    async fn render_users(
        &self,
        ctx: &RequestContext,
        ws: &str,
        entries: Vec<&Principal>,
    ) -> Result<Vec<User>, ConnectError> {
        let requested: HashSet<_> = entries.iter().map(|user| user.email.as_str()).collect();
        let groups = if requested.is_empty() {
            HashMap::new()
        } else {
            SessionPolicy::new(self.pool.clone(), self.license.clone())
                .with_deadline(ctx.deadline())
                .user_groups(ws, &requested)
                .await
                .map_err(conversion)?
        };
        entries
            .into_iter()
            .map(|user| {
                let value = SessionPolicy::public_user(
                    user,
                    ws,
                    groups
                        .get(&user.email)
                        .map(Vec::as_slice)
                        .unwrap_or_default(),
                )
                .map_err(conversion)?;
                serde_json::from_value(value).map_err(conversion)
            })
            .collect()
    }
}

fn audit_user(user: &User) -> serde_json::Value {
    let mut data = json!(user);
    if let Some(fields) = data.as_object_mut() {
        fields.retain(|k, _| {
            matches!(
                k.as_str(),
                "name" | "state" | "email" | "title" | "workspace" | "mfaEnabled"
            )
        });
    }
    data
}

pub(super) fn require_self(caller: &Principal, name: &str) -> Result<(), ConnectError> {
    if caller.email != email(name)? {
        return Err(ConnectError::permission_denied(
            "name must be the caller's own account",
        ));
    }
    Ok(())
}
