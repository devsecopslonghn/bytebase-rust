use super::{
    AuthService, FIELDS, Group, PrincipalResolver, RequestDb, group, headers, identifier, internal,
};
use crate::auth::{
    login_policy::LoginPolicy,
    principal::Principal,
    project_create::ProjectAudit,
    session_policy::{SessionPolicy, now_seconds},
    validation,
    wire::bytebase::v1::{CreateGroupRequest, DeleteGroupRequest, UpdateGroupRequest},
};
use crate::store::request::Error;
use buffa_types::google::protobuf::Empty;
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::json;
use std::time::Instant;

pub(in crate::auth) const CREATE: &str = "/bytebase.v1.GroupService/CreateGroup";
pub(in crate::auth) const UPDATE: &str = "/bytebase.v1.GroupService/UpdateGroup";
pub(in crate::auth) const DELETE: &str = "/bytebase.v1.GroupService/DeleteGroup";

fn payload(input: &Group) -> Result<String, ConnectError> {
    for member in &input.members {
        if !matches!(member.role.to_i32(), 1 | 2) {
            let role = if member.role.to_i32() == 0 {
                "ROLE_UNSPECIFIED".to_owned()
            } else {
                member.role.to_i32().to_string()
            };
            return Err(ConnectError::invalid_argument(format!(
                "invalid_argument: unsupport group member role {role}"
            )));
        }
    }
    Ok(if input.members.is_empty() {
        "{}".to_owned()
    } else {
        json!({"members":input.members}).to_string()
    })
}

async fn lookup(
    db: &RequestDb,
    ws: &str,
    name: &str,
) -> Result<Option<(String, Group)>, ConnectError> {
    let key = identifier(name);
    let sql = format!(
        "SELECT {FIELDS} FROM user_group WHERE workspace=$1 AND
 (id=$2 OR ($3 AND email=$2)) ORDER BY (email=$2) DESC NULLS LAST LIMIT 1"
    );
    let rows = db
        .query(
            sql,
            vec![
                Box::new(ws.to_owned()),
                Box::new(key.to_owned()),
                Box::new(key.contains('@')),
            ],
        )
        .await
        .map_err(internal)?;
    rows.first()
        .map(|row| Ok((row.get(0), group(row)?)))
        .transpose()
}

async fn insert(
    db: &RequestDb,
    policy: &LoginPolicy,
    ws: &str,
    email: &str,
    input: &Group,
) -> Result<Group, ConnectError> {
    if email.is_empty() {
        return Err(ConnectError::invalid_argument(
            "invalid_argument: missing group_email in the request",
        ));
    }
    let data = payload(input).map_err(|e| {
        ConnectError::invalid_argument(format!(
            "invalid_argument: {}",
            e.message.unwrap_or_default()
        ))
    })?;
    policy
        .validate_email_domains(email, ws, true)
        .await
        .map_err(|e| {
            ConnectError::invalid_argument(format!(
                "invalid email {email:?}: invalid_argument: {}",
                e.message.unwrap_or_default()
            ))
        })?;
    let sql = format!(
        "INSERT INTO user_group(id,workspace,email,name,description,payload)
 VALUES(gen_random_uuid()::text,$1,$2,$3,$4,$5::text::jsonb) RETURNING {FIELDS}"
    );
    let rows = db
        .query(
            sql,
            vec![
                Box::new(ws.to_owned()),
                Box::new(email.to_owned()),
                Box::new(input.title.clone()),
                Box::new(input.description.clone()),
                Box::new(data),
            ],
        )
        .await
        .map_err(internal)?;
    group(&rows[0])
}

async fn patch(
    db: &RequestDb,
    ws: &str,
    id: String,
    req: &UpdateGroupRequest,
) -> Result<Group, ConnectError> {
    let input = &req.group;
    let (mut email, mut title, mut description, mut data) = (None, None, None, None);
    for path in &req.update_mask.paths {
        match path.as_str() {
            "email" => email = Some(input.email.clone()),
            "title" => title = Some(input.title.clone()),
            "description" => description = Some(input.description.clone()),
            "members" => data = Some(payload(input)?),
            _ => {
                return Err(ConnectError::invalid_argument(format!(
                    "unsupported update_mask {path:?}"
                )));
            }
        }
    }
    let ws = ws.to_owned();
    let row = db
        .run(move |client| {
            Box::pin(async move {
                let tx = client.transaction().await?;
                let old = tx
                    .query_one(
                        "SELECT email FROM user_group WHERE workspace=$1 AND id=$2 FOR UPDATE",
                        &[&ws, &id],
                    )
                    .await?;
                let sql = format!(
                    "UPDATE user_group SET email=COALESCE($3,email),name=COALESCE($4,name),
 description=COALESCE($5,description),payload=COALESCE($6::text::jsonb,payload)
 WHERE workspace=$1 AND id=$2 RETURNING {FIELDS}"
                );
                let row = tx
                    .query_one(&sql, &[&ws, &id, &email, &title, &description, &data])
                    .await?;
                let token = |email: Option<&str>| {
                    json!(format!(
                        "groups/{}",
                        email.filter(|s| !s.is_empty()).unwrap_or(&id)
                    ))
                    .to_string()
                };
                let before = token(old.get(0));
                let after = token(row.get(1));
                if before != after {
                    tx.execute(
                        "UPDATE saved_query SET bindings=replace(bindings::text,$1,$2)::jsonb
 WHERE project IN (SELECT resource_id FROM project WHERE workspace=$3)
 AND strpos(bindings::text,$1)>0",
                        &[&before, &after, &ws],
                    )
                    .await
                    .map_err(|e| {
                        Error::Other(format!(
                            "failed to rewrite saved query grants for group {id}: {}",
                            Error::Database(e)
                        ))
                    })?;
                }
                tx.commit().await?;
                Ok(row)
            })
        })
        .await
        .map_err(internal)?;
    group(&row)
}

impl AuthService {
    async fn group_policy(
        &self,
        ctx: &RequestContext,
        ws: &str,
    ) -> Result<LoginPolicy, ConnectError> {
        let session = SessionPolicy::new(self.pool.clone(), self.license.clone())
            .with_deadline(ctx.deadline());
        if !session
            .effective(ws, now_seconds())
            .await
            .feature_enabled("FEATURE_USER_GROUPS")
        {
            return Err(ConnectError::permission_denied(
                "feature FEATURE_USER_GROUPS is a TEAM feature, please upgrade to access it",
            ));
        }
        Ok(LoginPolicy::new(session, self.saas))
    }
    async fn group_access(
        &self,
        ws: &str,
        user: &Principal,
        item: Option<&Group>,
        permission: &str,
    ) -> Result<(), ConnectError> {
        let member = format!("users/{}", user.email);
        if item
            .and_then(|g| g.members.iter().find(|m| m.member == member))
            .is_some_and(|m| m.role.to_i32() == 1)
        {
            return Ok(());
        }
        if !PrincipalResolver::new(self.pool.clone())
            .check_workspace_permission(ws, user, self.saas, permission)
            .await
            .map_err(internal)?
        {
            return Err(ConnectError::permission_denied(format!(
                "user does not have permission {permission:?}"
            )));
        }
        Ok(())
    }
    pub(in crate::auth) async fn create_group(
        &self,
        ctx: RequestContext,
        req: CreateGroupRequest,
    ) -> ServiceResult<Group> {
        validation::group("bytebase.v1.CreateGroupRequest", req.group.as_option())?;
        let started = Instant::now();
        let access = self
            .authorize_projects(&ctx, CREATE, "bb.groups.create", &[])
            .await?;
        let ws = &access.claims.workspace_id;
        let result = async {
            let policy = self.group_policy(&ctx, ws).await?;
            let input = req
                .group
                .as_option()
                .ok_or_else(|| ConnectError::invalid_argument("group is required"))?;
            insert(
                &RequestDb::new(self.pool.clone(), ctx.deadline()),
                &policy,
                ws,
                &req.group_email,
                input,
            )
            .await
        }
        .await;
        ProjectAudit {
            started,
            method: CREATE,
            parent: format!("workspaces/{ws}"),
            resource: req.group.name.clone(),
            request: json!(req),
        }
        .write(self, &ctx, &access.user, access.claims, &result)
        .await;
        result.map(Response::new)
    }
    pub(in crate::auth) async fn update_group(
        &self,
        ctx: RequestContext,
        req: UpdateGroupRequest,
    ) -> ServiceResult<Group> {
        validation::group("bytebase.v1.UpdateGroupRequest", req.group.as_option())?;
        let started = Instant::now();
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (caller, claims) = self.authenticate_access(&token).await?;
        let ws = &claims.workspace_id;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let name = &req.group.name;
        let result = async {
            let policy = self.group_policy(&ctx, ws).await?;
            let Some((id, existing)) = lookup(&db, ws, name).await? else {
                if !req.allow_missing {
                    return Err(ConnectError::not_found(format!("group {name:?} not found")));
                }
                if name.split('/').count() != 2 {
                    return Err(ConnectError::invalid_argument(format!(
                        "invalid request {name:?}"
                    )));
                }
                let email = name
                    .strip_prefix("groups/")
                    .filter(|v| !v.is_empty())
                    .ok_or_else(|| {
                        ConnectError::invalid_argument(format!(
                            "invalid prefix \"groups/\" in request {name:?}"
                        ))
                    })?;
                self.group_access(ws, &caller, None, "bb.groups.create")
                    .await?;
                return insert(&db, &policy, ws, email, &req.group).await;
            };
            if !existing.source.is_empty() {
                return Err(ConnectError::failed_precondition(format!(
                    "not support update external group {name:?}"
                )));
            }
            self.group_access(ws, &caller, Some(&existing), "bb.groups.update")
                .await?;
            patch(&db, ws, id, &req).await
        }
        .await;
        ProjectAudit {
            started,
            method: UPDATE,
            parent: format!("workspaces/{ws}"),
            resource: name.clone(),
            request: json!(req),
        }
        .write(self, &ctx, &caller, claims, &result)
        .await;
        result.map(Response::new)
    }
    pub(in crate::auth) async fn delete_group(
        &self,
        ctx: RequestContext,
        req: DeleteGroupRequest,
    ) -> ServiceResult<Empty> {
        let started = Instant::now();
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (caller, claims) = self.authenticate_access(&token).await?;
        let ws = &claims.workspace_id;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let result = async {
            let (id, existing) = lookup(&db, ws, &req.name).await?.ok_or_else(|| {
                ConnectError::not_found(format!("cannot found the group {}", req.name))
            })?;
            self.group_access(ws, &caller, Some(&existing), "bb.groups.delete")
                .await?;
            db.query(
                "DELETE FROM user_group WHERE workspace=$1 AND id=$2 RETURNING email".into(),
                vec![Box::new(ws.clone()), Box::new(id)],
            )
            .await
            .map_err(internal)?;
            Ok(Empty::default())
        }
        .await;
        ProjectAudit {
            started,
            method: DELETE,
            parent: format!("workspaces/{ws}"),
            resource: req.name.clone(),
            request: json!(req),
        }
        .write(self, &ctx, &caller, claims, &result)
        .await;
        result.map(Response::new)
    }
}
