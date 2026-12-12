pub(super) const UNDELETE: &str = "/bytebase.v1.WorkloadIdentityService/UndeleteWorkloadIdentity";
pub(super) const DELETE: &str = "/bytebase.v1.WorkloadIdentityService/DeleteWorkloadIdentity";
pub(super) const UPDATE: &str = "/bytebase.v1.WorkloadIdentityService/UpdateWorkloadIdentity";
pub(super) const CREATE: &str = "/bytebase.v1.WorkloadIdentityService/CreateWorkloadIdentity";
pub(super) const GET: &str = "/bytebase.v1.WorkloadIdentityService/GetWorkloadIdentity";
pub(super) const LIST: &str = "/bytebase.v1.WorkloadIdentityService/ListWorkloadIdentities";
use super::machine_accounts::{AccountPage, Collection, scope};
use super::{
    password_credentials::valid_email,
    principal::machine_email,
    project_create::ProjectAudit,
    service::AuthService,
    validation,
    wire::bytebase::v1::{
        CreateWorkloadIdentityRequest, DeleteWorkloadIdentityRequest, GetWorkloadIdentityRequest,
        ListWorkloadIdentitiesRequest, ListWorkloadIdentitiesResponse, State,
        UndeleteWorkloadIdentityRequest, UpdateWorkloadIdentityRequest, WorkloadIdentity,
        WorkloadIdentityConfig,
    },
};
use crate::store::request::RequestDb;
use buffa_types::google::protobuf::{Empty, Timestamp};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::json;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const DOMAIN: &str = "workload.bytebase.com";
pub(super) const FIELDS: &str = "email,name,deleted,created_at,config::text";

fn validate_email(email: &str) -> Result<(), ConnectError> {
    let reason = if !valid_email(email) {
        "invalid email address"
    } else if !machine_email(email, DOMAIN) {
        "email must end with workload.bytebase.com"
    } else {
        return Ok(());
    };
    Err(ConnectError::invalid_argument(format!(
        "invalid workload identity email {email:?}: {reason}"
    )))
}
fn account(row: &tokio_postgres::Row) -> Result<WorkloadIdentity, ConnectError> {
    let config =
        crate::store::metadata_json::decode("bytebase.store.WorkloadIdentityConfig", row.get(4))
            .map_err(|e| {
                ConnectError::internal(format!("invalid workload identity config: {e}"))
            })?;
    let config: WorkloadIdentityConfig =
        serde_json::from_value(json!(config)).map_err(|e| ConnectError::internal(e.to_string()))?;
    let email: String = row.get(0);
    let elapsed = row
        .get::<_, SystemTime>(3)
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    Ok(WorkloadIdentity {
        workload_identity_config: config.into(),
        name: format!("workloadIdentities/{email}"),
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
    })
}
async fn lookup(
    db: &RequestDb,
    ws: &str,
    email: &str,
) -> Result<Option<WorkloadIdentity>, ConnectError> {
    db.query(
        format!("SELECT {FIELDS} FROM workload_identity WHERE workspace=$1 AND email=$2"),
        vec![Box::new(ws.to_owned()), Box::new(email.to_owned())],
    )
    .await
    .map_err(|e| ConnectError::internal(format!("failed to get workload identity: {e}")))
    .and_then(|rows| rows.first().map(account).transpose())
}
async fn get(db: &RequestDb, ws: &str, name: &str) -> Result<WorkloadIdentity, ConnectError> {
    if name.split('/').count() != 2 {
        return Err(ConnectError::invalid_argument(format!(
            "invalid request {name:?}"
        )));
    }
    let email = name
        .strip_prefix("workloadIdentities/")
        .filter(|v| !v.is_empty())
        .ok_or_else(|| {
            ConnectError::invalid_argument(format!(
                "invalid prefix \"workloadIdentities/\" in request {name:?}"
            ))
        })?;
    validate_email(email)?;
    lookup(db, ws, email)
        .await?
        .ok_or_else(|| ConnectError::not_found(format!("workload identity {email:?} not found")))
}
fn validate_config(config: &WorkloadIdentityConfig) -> Result<(), String> {
    match config.provider_type.to_i32() {
        1..=3 => {}
        0 => return Err("provider_type is required".into()),
        _ => return Err("provider_type is invalid".into()),
    }
    if config.issuer_url.is_empty() {
        return Err("issuer_url is required".into());
    }
    super::wif_keys::remote(&config.issuer_url, "issuer URL")?;
    if !config.jwks_url.is_empty() {
        super::wif_keys::remote(&config.jwks_url, "JWKS URL")?;
    }
    if config.allowed_audiences.is_empty() {
        return Err("allowed_audiences is required".into());
    }
    if config.allowed_audiences.iter().any(String::is_empty) {
        return Err("allowed_audiences must not contain an empty value".into());
    }
    super::wif::validate_subject_pattern(&config.subject_pattern)
}

fn stored_config(identity: &WorkloadIdentity) -> Result<String, ConnectError> {
    let mut config = identity
        .workload_identity_config
        .as_option()
        .ok_or_else(|| ConnectError::invalid_argument("workload_identity_config is required"))?
        .clone();
    for value in [
        &mut config.issuer_url,
        &mut config.jwks_url,
        &mut config.subject_pattern,
    ]
    .into_iter()
    .chain(&mut config.allowed_audiences)
    {
        *value = value.trim().to_owned();
    }
    validate_config(&config).map_err(|e| {
        ConnectError::invalid_argument(format!("invalid workload_identity_config: {e}"))
    })?;
    serde_json::to_string(&config).map_err(|e| ConnectError::internal(e.to_string()))
}

async fn create(
    db: &RequestDb,
    ws: &str,
    saas: bool,
    req: &CreateWorkloadIdentityRequest,
) -> Result<WorkloadIdentity, ConnectError> {
    let project = scope(&req.parent)?;
    if let Some(id) = project {
        let active = db
            .query(
                "SELECT 1 FROM project WHERE workspace=$1 AND resource_id=$2 AND NOT deleted"
                    .into(),
                vec![Box::new(ws.to_owned()), Box::new(id.to_owned())],
            )
            .await
            .map_err(|e| ConnectError::internal(format!("failed to get project {id:?}: {e}")))?;
        if active.is_empty() {
            return Err(ConnectError::not_found(format!(
                "project \"projects/{id}\" not found"
            )));
        }
    }
    if project.is_none() && saas {
        return Err(ConnectError::invalid_argument(
            "donot support create workload identity in workspace",
        ));
    }
    let id = &req.workload_identity_id;
    if id.is_empty() {
        return Err(ConnectError::invalid_argument(
            "workload_identity_id is required",
        ));
    }
    if id.contains('/') {
        return Err(ConnectError::invalid_argument(format!(
            "workload_identity_id {id:?} must not contain \"/\""
        )));
    }
    let identity = req
        .workload_identity
        .as_option()
        .ok_or_else(|| ConnectError::invalid_argument("workload_identity is required"))?;
    let email = match project {
        Some(p) => format!("{id}@{p}.{DOMAIN}"),
        None => format!("{id}@{DOMAIN}"),
    };
    validate_email(&email)?;
    if lookup(db, ws, &email).await?.is_some() {
        return Err(ConnectError::already_exists(format!(
            "workload identity with email {email:?} already exists"
        )));
    }
    let config = stored_config(identity)?;
    let sql = format!(
        "INSERT INTO workload_identity(workspace,email,name,config,project)
        VALUES($1,$2,$3,$4::text::jsonb,$5) RETURNING {FIELDS}"
    );
    let rows = db
        .query(
            sql,
            vec![
                Box::new(ws.to_owned()),
                Box::new(email),
                Box::new(identity.title.clone()),
                Box::new(config),
                Box::new(project.map(str::to_owned)),
            ],
        )
        .await
        .map_err(|e| ConnectError::internal(format!("failed to create workload identity: {e}")))?;
    account(&rows[0])
}

enum Change<'a> {
    Update(&'a UpdateWorkloadIdentityRequest),
    Delete(&'a str),
    Restore(&'a str),
}
async fn change(
    db: &RequestDb,
    ws: &str,
    change: Change<'_>,
) -> Result<WorkloadIdentity, ConnectError> {
    let mut title = None;
    let mut replacement = None;
    let (name, deleted) = match change {
        Change::Update(req) => {
            let identity = req
                .workload_identity
                .as_option()
                .ok_or_else(|| ConnectError::invalid_argument("workload_identity is required"))?;
            let mask = req
                .update_mask
                .as_option()
                .ok_or_else(|| ConnectError::invalid_argument("update_mask is required"))?;
            for path in &mask.paths {
                match path.as_str() {
                    "title" => title = Some(identity.title.clone()),
                    "workload_identity_config" => replacement = Some(identity),
                    _ => {}
                }
            }
            (identity.name.as_str(), None)
        }
        Change::Delete(n) => (n, Some(true)),
        Change::Restore(n) => (n, Some(false)),
    };
    let identity = get(db, ws, name).await?;
    if deleted == Some(false) {
        if identity.state != State::DELETED {
            return Err(ConnectError::invalid_argument(format!(
                "workload identity {:?} is already active",
                identity.email
            )));
        }
    } else if identity.state == State::DELETED {
        return Err(ConnectError::not_found(format!(
            "workload identity {:?} has been deleted",
            identity.email
        )));
    }
    if title.is_none() && replacement.is_none() && deleted.is_none() {
        return Ok(identity);
    }
    let config = replacement.map(stored_config).transpose()?;
    let sql = format!(
        "UPDATE workload_identity SET name=COALESCE($3,name),
        config=COALESCE($4::text::jsonb,config),deleted=COALESCE($5,deleted)
        WHERE workspace=$1 AND email=$2 RETURNING {FIELDS}"
    );
    let rows = db
        .query(
            sql,
            vec![
                Box::new(ws.to_owned()),
                Box::new(identity.email),
                Box::new(title),
                Box::new(config),
                Box::new(deleted),
            ],
        )
        .await
        .map_err(|e| ConnectError::internal(format!("failed to update workload identity: {e}")))?;
    account(
        rows.first()
            .ok_or_else(|| ConnectError::not_found("workload identity no longer exists"))?,
    )
}

impl AuthService {
    pub(super) async fn get_workload_identity(
        &self,
        ctx: RequestContext,
        req: GetWorkloadIdentityRequest,
    ) -> ServiceResult<WorkloadIdentity> {
        let access = self
            .authorize_projects(&ctx, GET, "bb.workloadIdentities.get", &[])
            .await?;
        get(
            &RequestDb::new(self.pool.clone(), ctx.deadline()),
            &access.claims.workspace_id,
            &req.name,
        )
        .await
        .map(Response::new)
    }
    pub(super) async fn list_workload_identities(
        &self,
        ctx: RequestContext,
        req: ListWorkloadIdentitiesRequest,
    ) -> ServiceResult<ListWorkloadIdentitiesResponse> {
        let access = self
            .authorize_projects(
                &ctx,
                LIST,
                "bb.workloadIdentities.list",
                std::slice::from_ref(&req.parent),
            )
            .await?;
        let (rows, next_page_token) = AccountPage {
            parent: req.parent,
            page_size: req.page_size,
            page_token: req.page_token,
            filter: req.filter,
            show_deleted: req.show_deleted,
        }
        .fetch(
            &RequestDb::new(self.pool.clone(), ctx.deadline()),
            access.claims.workspace_id,
            Collection::WorkloadIdentities,
        )
        .await?;
        let workload_identities: Vec<_> = rows.iter().map(account).collect::<Result<_, _>>()?;
        Ok(Response::new(ListWorkloadIdentitiesResponse {
            workload_identities,
            next_page_token,
            ..Default::default()
        }))
    }
    async fn mutate_identity(
        &self,
        ctx: RequestContext,
        op: Mutation<'_>,
    ) -> ServiceResult<WorkloadIdentity> {
        let started = Instant::now();
        let (method, permission, resource, request, parents) = match op {
            Mutation::Create(req) => {
                validation::workload_identity(
                    "bytebase.v1.CreateWorkloadIdentityRequest",
                    req.workload_identity.as_option(),
                )?;
                (
                    CREATE,
                    "bb.workloadIdentities.create",
                    req.parent.clone(),
                    json!(req),
                    std::slice::from_ref(&req.parent),
                )
            }
            Mutation::Update(req) => {
                validation::workload_identity(
                    "bytebase.v1.UpdateWorkloadIdentityRequest",
                    req.workload_identity.as_option(),
                )?;
                (
                    UPDATE,
                    "bb.workloadIdentities.update",
                    req.workload_identity.name.clone(),
                    json!(req),
                    &[][..],
                )
            }
            Mutation::Delete(req) => (
                DELETE,
                "bb.workloadIdentities.delete",
                req.name.clone(),
                json!(req),
                &[][..],
            ),
            Mutation::Restore(req) => (
                UNDELETE,
                "bb.workloadIdentities.undelete",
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
        let outcome = match op {
            Mutation::Create(req) => create(&db, ws, self.saas, req).await,
            Mutation::Update(req) => change(&db, ws, Change::Update(req)).await,
            Mutation::Delete(req) => change(&db, ws, Change::Delete(&req.name))
                .await
                .map(|_| WorkloadIdentity::default()),
            Mutation::Restore(req) => change(&db, ws, Change::Restore(&req.name)).await,
        };
        let parent = super::machine_accounts::audit_parent(ws, parents);
        ProjectAudit {
            started,
            method,
            parent,
            resource,
            request,
        }
        .write(self, &ctx, &access.user, access.claims, &outcome)
        .await;
        outcome.map(Response::new)
    }
    pub(super) async fn create_workload_identity(
        &self,
        ctx: RequestContext,
        req: CreateWorkloadIdentityRequest,
    ) -> ServiceResult<WorkloadIdentity> {
        self.mutate_identity(ctx, Mutation::Create(&req)).await
    }
    pub(super) async fn update_workload_identity(
        &self,
        ctx: RequestContext,
        req: UpdateWorkloadIdentityRequest,
    ) -> ServiceResult<WorkloadIdentity> {
        self.mutate_identity(ctx, Mutation::Update(&req)).await
    }
    pub(super) async fn delete_workload_identity(
        &self,
        ctx: RequestContext,
        req: DeleteWorkloadIdentityRequest,
    ) -> ServiceResult<Empty> {
        self.mutate_identity(ctx, Mutation::Delete(&req)).await?;
        Ok(Response::new(Empty::default()))
    }
    pub(super) async fn undelete_workload_identity(
        &self,
        ctx: RequestContext,
        req: UndeleteWorkloadIdentityRequest,
    ) -> ServiceResult<WorkloadIdentity> {
        self.mutate_identity(ctx, Mutation::Restore(&req)).await
    }
}
enum Mutation<'a> {
    Create(&'a CreateWorkloadIdentityRequest),
    Update(&'a UpdateWorkloadIdentityRequest),
    Delete(&'a DeleteWorkloadIdentityRequest),
    Restore(&'a UndeleteWorkloadIdentityRequest),
}
