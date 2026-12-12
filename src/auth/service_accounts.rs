pub(super) const UNDELETE: &str = "/bytebase.v1.ServiceAccountService/UndeleteServiceAccount";
pub(super) const DELETE: &str = "/bytebase.v1.ServiceAccountService/DeleteServiceAccount";
pub(super) const UPDATE: &str = "/bytebase.v1.ServiceAccountService/UpdateServiceAccount";
pub(super) const CREATE: &str = "/bytebase.v1.ServiceAccountService/CreateServiceAccount";
pub(super) const GET: &str = "/bytebase.v1.ServiceAccountService/GetServiceAccount";
pub(super) const LIST: &str = "/bytebase.v1.ServiceAccountService/ListServiceAccounts";
use super::{
    password_credentials::{Onboarding, onboarding_hash, random_string, valid_email},
    principal::machine_email,
    project_create::ProjectAudit,
    service::AuthService,
    validation,
    wire::bytebase::v1::{
        CreateServiceAccountRequest, DeleteServiceAccountRequest, GetServiceAccountRequest,
        ListServiceAccountsRequest, ListServiceAccountsResponse, ServiceAccount, State,
        UndeleteServiceAccountRequest, UpdateServiceAccountRequest,
    },
};
use crate::store::{account_filter::AccountFilter, pagination::Page, request::RequestDb};
use buffa_types::google::protobuf::{Empty, Timestamp};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::json;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const DOMAIN: &str = "service.bytebase.com";
const FIELDS: &str = "email,name,deleted,created_at";

fn scope(parent: &str) -> Result<Option<&str>, ConnectError> {
    if let Some(id) = parent.strip_prefix("projects/") {
        if id.contains('/') {
            return Err(ConnectError::invalid_argument(format!(
                "invalid parent {parent:?}: invalid request {parent:?}"
            )));
        }
        Ok(Some(id))
    } else if parent.starts_with("workspaces/") {
        Ok(None)
    } else {
        Err(ConnectError::invalid_argument(format!(
            "invalid parent format {parent:?}, expected projects/{{project}} or workspaces/{{id}}"
        )))
    }
}
fn validate_email(email: &str) -> Result<(), ConnectError> {
    let reason = if !valid_email(email) {
        "invalid email address"
    } else if !machine_email(email, DOMAIN) {
        "email must end with service.bytebase.com"
    } else {
        return Ok(());
    };
    Err(ConnectError::invalid_argument(format!(
        "invalid service account email {email:?}: {reason}"
    )))
}
fn account(row: &tokio_postgres::Row) -> ServiceAccount {
    let email: String = row.get(0);
    let elapsed = row
        .get::<_, SystemTime>(3)
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    ServiceAccount {
        name: format!("serviceAccounts/{email}"),
        email,
        title: row.get(1),
        state: if row.get(2) {
            State::DELETED
        } else {
            State::ACTIVE
        }
        .into(),
        create_time: Timestamp {
            seconds: elapsed.as_secs() as i64,
            nanos: elapsed.subsec_nanos() as i32,
            ..Default::default()
        }
        .into(),
        ..Default::default()
    }
}
async fn lookup(
    db: &RequestDb,
    ws: &str,
    email: &str,
) -> Result<Option<ServiceAccount>, ConnectError> {
    db.query(
        format!("SELECT {FIELDS} FROM service_account WHERE workspace=$1 AND email=$2"),
        vec![Box::new(ws.to_owned()), Box::new(email.to_owned())],
    )
    .await
    .map(|rows| rows.first().map(account))
    .map_err(|e| ConnectError::internal(format!("failed to get service account: {e}")))
}
async fn get(db: &RequestDb, ws: &str, name: &str) -> Result<ServiceAccount, ConnectError> {
    if name.split('/').count() != 2 {
        return Err(ConnectError::invalid_argument(format!(
            "invalid request {name:?}"
        )));
    }
    let email = name
        .strip_prefix("serviceAccounts/")
        .filter(|v| !v.is_empty())
        .ok_or_else(|| {
            ConnectError::invalid_argument(format!(
                "invalid prefix \"serviceAccounts/\" in request {name:?}"
            ))
        })?;
    validate_email(email)?;
    lookup(db, ws, email)
        .await?
        .ok_or_else(|| ConnectError::not_found(format!("service account {email:?} not found")))
}
async fn generate() -> Result<(String, String), ConnectError> {
    let random =
        random_string(20).map_err(|_| ConnectError::internal("failed to generate service key"))?;
    let key = format!("bbs_{random}");
    let hash = onboarding_hash(Onboarding::Signup(key.clone())).await?;
    Ok((key, hash))
}

async fn create(
    db: &RequestDb,
    ws: &str,
    saas: bool,
    req: &CreateServiceAccountRequest,
) -> Result<ServiceAccount, ConnectError> {
    let project = scope(&req.parent)?;
    if project.is_none() && saas {
        return Err(ConnectError::invalid_argument(
            "donot support create workload identity in workspace",
        ));
    }
    let id = &req.service_account_id;
    if id.is_empty() {
        return Err(ConnectError::invalid_argument(
            "service_account_id is required",
        ));
    }
    let sa = req
        .service_account
        .as_option()
        .ok_or_else(|| ConnectError::invalid_argument("service_account is required"))?;
    let email = match project {
        Some(p) => format!("{id}@{p}.{DOMAIN}"),
        None => format!("{id}@{DOMAIN}"),
    };
    validate_email(&email)?;
    if lookup(db, ws, &email).await?.is_some() {
        return Err(ConnectError::already_exists(format!(
            "service account with email {email:?} already exists"
        )));
    }
    let (key, hash) = generate().await?;
    let sql = format!(
        "INSERT INTO service_account(workspace,email,name,service_key_hash,project)
        VALUES($1,$2,$3,$4,$5) RETURNING {FIELDS}"
    );
    let rows = db
        .query(
            sql,
            vec![
                Box::new(ws.to_owned()),
                Box::new(email),
                Box::new(sa.title.clone()),
                Box::new(hash),
                Box::new(project.map(str::to_owned)),
            ],
        )
        .await
        .map_err(|e| ConnectError::internal(format!("failed to create service account: {e}")))?;
    let mut sa = account(&rows[0]);
    sa.service_key = key;
    Ok(sa)
}

enum Change<'a> {
    Update(&'a UpdateServiceAccountRequest),
    Delete(&'a str),
    Restore(&'a str),
}
async fn change(
    db: &RequestDb,
    ws: &str,
    change: Change<'_>,
) -> Result<ServiceAccount, ConnectError> {
    let mut title = None;
    let mut rotate = false;
    let (name, deleted) = match change {
        Change::Update(req) => {
            let sa = req
                .service_account
                .as_option()
                .ok_or_else(|| ConnectError::invalid_argument("service_account is required"))?;
            let mask = req
                .update_mask
                .as_option()
                .ok_or_else(|| ConnectError::invalid_argument("update_mask is required"))?;
            for path in &mask.paths {
                match path.as_str() {
                    "title" => title = Some(sa.title.clone()),
                    "service_key" => rotate = true,
                    _ => {}
                }
            }
            (sa.name.as_str(), None)
        }
        Change::Delete(n) => (n, Some(true)),
        Change::Restore(n) => (n, Some(false)),
    };
    let sa = get(db, ws, name).await?;
    if deleted == Some(false) {
        if sa.state != State::DELETED {
            return Err(ConnectError::invalid_argument(format!(
                "service account {:?} is already active",
                sa.email
            )));
        }
    } else if sa.state == State::DELETED {
        return Err(ConnectError::not_found(format!(
            "service account {:?} has been deleted",
            sa.email
        )));
    }
    if title.is_none() && !rotate && deleted.is_none() {
        return Ok(sa);
    }
    let (key, hash) = if rotate {
        let (k, h) = generate().await?;
        (k, Some(h))
    } else {
        (String::new(), None)
    };
    let sql = format!(
        "UPDATE service_account SET name=COALESCE($3,name),
        service_key_hash=COALESCE($4,service_key_hash),deleted=COALESCE($5,deleted)
        WHERE workspace=$1 AND email=$2 RETURNING {FIELDS}"
    );
    let rows = db
        .query(
            sql,
            vec![
                Box::new(ws.to_owned()),
                Box::new(sa.email),
                Box::new(title),
                Box::new(hash),
                Box::new(deleted),
            ],
        )
        .await
        .map_err(|e| ConnectError::internal(format!("failed to update service account: {e}")))?;
    let mut updated = account(
        rows.first()
            .ok_or_else(|| ConnectError::not_found("service account no longer exists"))?,
    );
    updated.service_key = key;
    Ok(updated)
}

impl AuthService {
    pub(super) async fn get_service_account(
        &self,
        ctx: RequestContext,
        req: GetServiceAccountRequest,
    ) -> ServiceResult<ServiceAccount> {
        let access = self
            .authorize_projects(&ctx, GET, "bb.serviceAccounts.get", &[])
            .await?;
        get(
            &RequestDb::new(self.pool.clone(), ctx.deadline()),
            &access.claims.workspace_id,
            &req.name,
        )
        .await
        .map(Response::new)
    }
    pub(super) async fn list_service_accounts(
        &self,
        ctx: RequestContext,
        req: ListServiceAccountsRequest,
    ) -> ServiceResult<ListServiceAccountsResponse> {
        let access = self
            .authorize_projects(
                &ctx,
                LIST,
                "bb.serviceAccounts.list",
                std::slice::from_ref(&req.parent),
            )
            .await?;
        let project = scope(&req.parent)?;
        let page = Page::parse(req.page_size, &req.page_token, 1000)
            .map_err(ConnectError::invalid_argument)?;
        let mut filter = tokio::task::spawn_blocking(move || AccountFilter::parse(&req.filter))
            .await
            .map_err(|_| ConnectError::internal("failed to parse filter"))?
            .map_err(ConnectError::invalid_argument)?;
        let ws = filter.bind(access.claims.workspace_id);
        let project = filter.bind(project.map(str::to_owned));
        let deleted = filter.bind(req.show_deleted);
        let limit = filter.bind(i64::from(page.limit) + 1);
        let offset = filter.bind(i64::from(page.offset));
        let sql = format!(
            "SELECT {FIELDS} FROM service_account WHERE workspace={ws}
             AND project IS NOT DISTINCT FROM {project} AND ({deleted} OR NOT deleted)
             AND ({}) ORDER BY created_at,email LIMIT {limit} OFFSET {offset}",
            filter.predicate
        );
        let rows = RequestDb::new(self.pool.clone(), ctx.deadline())
            .query(sql, filter.args)
            .await
            .map_err(|e| ConnectError::internal(format!("failed to list service accounts: {e}")))?;
        let mut service_accounts: Vec<_> = rows.iter().map(account).collect();
        let next_page_token = if service_accounts.len() > page.limit as usize {
            service_accounts.pop();
            page.next_token()
        } else {
            String::new()
        };
        Ok(Response::new(ListServiceAccountsResponse {
            service_accounts,
            next_page_token,
            ..Default::default()
        }))
    }
    async fn mutate_account(
        &self,
        ctx: RequestContext,
        op: Mutation<'_>,
    ) -> ServiceResult<ServiceAccount> {
        let started = Instant::now();
        let (method, permission, resource, mut request, parents) = match op {
            Mutation::Create(req) => {
                validation::service_account(
                    "bytebase.v1.CreateServiceAccountRequest",
                    req.service_account.as_option(),
                )?;
                (
                    CREATE,
                    "bb.serviceAccounts.create",
                    req.parent.clone(),
                    json!(req),
                    std::slice::from_ref(&req.parent),
                )
            }
            Mutation::Update(req) => {
                validation::service_account(
                    "bytebase.v1.UpdateServiceAccountRequest",
                    req.service_account.as_option(),
                )?;
                (
                    UPDATE,
                    "bb.serviceAccounts.update",
                    req.service_account.name.clone(),
                    json!(req),
                    &[][..],
                )
            }
            Mutation::Delete(req) => (
                DELETE,
                "bb.serviceAccounts.delete",
                req.name.clone(),
                json!(req),
                &[][..],
            ),
            Mutation::Restore(req) => (
                UNDELETE,
                "bb.serviceAccounts.undelete",
                req.name.clone(),
                json!(req),
                &[][..],
            ),
        };
        let access = self
            .authorize_projects(&ctx, method, permission, parents)
            .await?;
        let ws = &access.claims.workspace_id;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let mut outcome = match op {
            Mutation::Create(req) => create(&db, ws, self.saas, req).await,
            Mutation::Update(req) => change(&db, ws, Change::Update(req)).await,
            Mutation::Delete(req) => change(&db, ws, Change::Delete(&req.name))
                .await
                .map(|_| ServiceAccount::default()),
            Mutation::Restore(req) => change(&db, ws, Change::Restore(&req.name)).await,
        };
        if let Some(obj) = request
            .get_mut("serviceAccount")
            .and_then(|v| v.as_object_mut())
        {
            obj.remove("serviceKey");
        }
        // Only the caller receives a newly issued key.
        let key = outcome
            .as_mut()
            .ok()
            .map(|v| std::mem::take(&mut v.service_key))
            .unwrap_or_default();
        let parent = if matches!(op, Mutation::Create(_)) && resource.starts_with("projects/") {
            resource.clone()
        } else {
            format!("workspaces/{ws}")
        };
        ProjectAudit {
            started,
            method,
            parent,
            resource,
            request,
        }
        .write(self, &ctx, &access.user, access.claims, &outcome)
        .await;
        let mut result = outcome?;
        result.service_key = key;
        Ok(Response::new(result))
    }
    pub(super) async fn create_service_account(
        &self,
        ctx: RequestContext,
        req: CreateServiceAccountRequest,
    ) -> ServiceResult<ServiceAccount> {
        self.mutate_account(ctx, Mutation::Create(&req)).await
    }
    pub(super) async fn update_service_account(
        &self,
        ctx: RequestContext,
        req: UpdateServiceAccountRequest,
    ) -> ServiceResult<ServiceAccount> {
        self.mutate_account(ctx, Mutation::Update(&req)).await
    }
    pub(super) async fn delete_service_account(
        &self,
        ctx: RequestContext,
        req: DeleteServiceAccountRequest,
    ) -> ServiceResult<Empty> {
        self.mutate_account(ctx, Mutation::Delete(&req)).await?;
        Ok(Response::new(Empty::default()))
    }
    pub(super) async fn undelete_service_account(
        &self,
        ctx: RequestContext,
        req: UndeleteServiceAccountRequest,
    ) -> ServiceResult<ServiceAccount> {
        self.mutate_account(ctx, Mutation::Restore(&req)).await
    }
}
enum Mutation<'a> {
    Create(&'a CreateServiceAccountRequest),
    Update(&'a UpdateServiceAccountRequest),
    Delete(&'a DeleteServiceAccountRequest),
    Restore(&'a UndeleteServiceAccountRequest),
}
