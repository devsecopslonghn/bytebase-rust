use crate::store::metadata_connection::Pool;
use crate::store::metadata_json;
use prost_reflect::DynamicMessage;
use serde::Serialize;
use serde_json::Value;
use std::{
    error::Error,
    fmt,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PrincipalKind {
    EndUser,
    ServiceAccount,
    WorkloadIdentity,
}

// Credential material is intentionally not Debug-printable.
pub struct Account {
    pub email: String,
    pub name: String,
    pub kind: PrincipalKind,
    pub phone: String,
    pub workspace: String,
    pub password_hash: String,
    pub deleted: bool,
}
pub struct Principal {
    pub id: i32,
    pub email: String,
    pub name: String,
    pub kind: PrincipalKind,
    pub phone: String,
    pub password_hash: String,
    pub deleted: bool,
    pub profile: DynamicMessage,
    pub mfa: DynamicMessage,
    pub created_at: SystemTime,
}
#[derive(Debug)]
pub struct ResolveError {
    message: String,
    source: Option<Box<dyn Error + Send + Sync>>,
}
impl fmt::Display for ResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}
impl Error for ResolveError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.source.as_deref().map(|e| e as _)
    }
}
impl ResolveError {
    fn denied(message: String) -> Self {
        Self {
            message,
            source: None,
        }
    }
    fn storage(error: impl Error + Send + Sync + 'static) -> Self {
        Self {
            message: error.to_string(),
            source: Some(Box::new(error)),
        }
    }
    fn context(self, message: String) -> Self {
        Self {
            message,
            source: Some(Box::new(self)),
        }
    }
}
impl From<deadpool_postgres::PoolError> for ResolveError {
    fn from(e: deadpool_postgres::PoolError) -> Self {
        Self::storage(e)
    }
}
impl From<tokio_postgres::Error> for ResolveError {
    fn from(e: tokio_postgres::Error) -> Self {
        Self::storage(e)
    }
}
impl From<serde_json::Error> for ResolveError {
    fn from(e: serde_json::Error) -> Self {
        Self::storage(e)
    }
}

#[derive(Clone)]
pub struct PrincipalResolver {
    pub(super) pool: Pool,
}
impl PrincipalResolver {
    pub fn new(pool: impl Into<Pool>) -> Self {
        Self { pool: pool.into() }
    }
    pub async fn resolve(
        &self,
        subject: &str,
        workspace: &str,
        saas: bool,
    ) -> Result<Principal, ResolveError> {
        // Retain the decoded end user for this request only. In particular,
        // do not cache principal state or workspace grants across requests.
        let lookup_error = |e: ResolveError| {
            e.context(format!(
                "failed to find principal {subject:?} in the access token"
            ))
        };
        let missing = || {
            ResolveError::denied(format!(
                "principal {subject:?} not exists in the access token"
            ))
        };
        if principal_kind(subject) == PrincipalKind::EndUser {
            let user = self
                .user(subject)
                .await
                .map_err(lookup_error)?
                .ok_or_else(missing)?;
            validate_identity(&user.email, user.deleted, workspace)?;
            self.verify_user_membership(&user.email, workspace, saas)
                .await?;
            return Ok(user);
        }
        let account = self
            .account(subject)
            .await
            .map_err(lookup_error)?
            .ok_or_else(missing)?;
        validate_identity(&account.email, account.deleted, workspace)?;
        if account.workspace != workspace {
            return Err(ResolveError::denied(format!(
                "principal {:?} does not belong to workspace {workspace:?}",
                account.email
            )));
        }
        self.as_user(account)
            .await?
            .ok_or_else(|| ResolveError::denied(format!("user {subject:?} not found")))
    }
    pub(crate) async fn as_user(
        &self,
        account: Account,
    ) -> Result<Option<Principal>, ResolveError> {
        if account.kind == PrincipalKind::EndUser {
            return self
                .user(&account.email)
                .await
                .map_err(|e| e.context(format!("failed to get user {:?}", account.email)));
        }
        Ok(Some(Principal {
            id: 0,
            email: account.email,
            name: account.name,
            kind: account.kind,
            phone: String::new(),
            password_hash: String::new(),
            deleted: account.deleted,
            profile: metadata_json::decode("bytebase.store.UserProfile", "{}")?,
            mfa: metadata_json::decode("bytebase.store.MFAConfig", "{}")?,
            created_at: UNIX_EPOCH - Duration::from_secs(62_135_596_800),
        }))
    }
    pub async fn account(&self, email: &str) -> Result<Option<Account>, ResolveError> {
        let kind = principal_kind(email);
        if kind == PrincipalKind::EndUser {
            return Ok(self.user(email).await?.map(|u| Account {
                email: u.email,
                name: u.name,
                kind,
                phone: u.phone,
                workspace: String::new(),
                password_hash: u.password_hash,
                deleted: u.deleted,
            }));
        }
        let client = self.pool.get().await?;
        let email = email.to_lowercase();
        let query = if kind == PrincipalKind::ServiceAccount {
            "SELECT email,name,workspace,deleted,service_key_hash FROM service_account WHERE email=$1"
        } else {
            "SELECT email,name,workspace,deleted,config::text FROM workload_identity WHERE email=$1"
        };
        let Some(row) = client.query_opt(query, &[&email]).await? else {
            return Ok(None);
        };
        let secret_or_config: String = row.try_get(4)?;
        if kind == PrincipalKind::WorkloadIdentity {
            metadata_json::decode("bytebase.store.WorkloadIdentityConfig", &secret_or_config)?;
        }
        Ok(Some(Account {
            email: row.try_get(0)?,
            name: row.try_get(1)?,
            workspace: row.try_get(2)?,
            deleted: row.try_get(3)?,
            kind,
            phone: String::new(),
            password_hash: if kind == PrincipalKind::ServiceAccount {
                secret_or_config
            } else {
                String::new()
            },
        }))
    }
    pub(crate) async fn user_for_refresh(
        &self,
        email: &str,
        deadline: Option<std::time::Instant>,
    ) -> Result<Option<Principal>, crate::store::request::Error> {
        let email = email.to_owned();
        crate::store::request::RequestDb::new(self.pool.clone(),deadline).run(move |client|Box::pin(async move {
            let transaction=client.transaction().await?;
            let rows=transaction.query("SELECT id,email,name,phone,password_hash,deleted,profile::text,mfa_config::text,created_at FROM principal ORDER BY created_at ASC,id ASC",&[]).await?;
            let result=decode_users(rows,&email).map_err(|e|crate::store::request::Error::Other(e.to_string()))?;
            transaction.commit().await?;
            Ok(result)
        })).await
    }
    pub(crate) async fn user(&self, email: &str) -> Result<Option<Principal>, ResolveError> {
        let client = self.pool.get().await?;
        let statement=client.prepare_cached("SELECT id,email,name,phone,password_hash,deleted,profile::text,mfa_config::text,created_at FROM principal ORDER BY created_at ASC,id ASC").await?;
        let rows = client.query(&statement, &[]).await?;
        decode_users(rows, email)
    }
    pub(super) async fn reactivate(&self, user: &Principal) -> Result<Principal, ResolveError> {
        let database = |error| ResolveError::storage(crate::store::request::Error::Database(error));
        let mut db = self.pool.get().await?;
        let tx = db.transaction().await.map_err(database)?;
        let row=tx.query_one(
            "UPDATE principal SET deleted=FALSE WHERE id=$1
             RETURNING id,email,name,phone,password_hash,deleted,profile::text,mfa_config::text,created_at",
            &[&user.id],
        ).await.map_err(database)?;
        let email: String = row.try_get(1)?;
        let result = decode_users(vec![row], &email)?.expect("updated principal");
        tx.commit().await.map_err(database)?;
        Ok(result)
    }

    pub(crate) async fn replace_recovery_mfa(
        &self,
        user: &Principal,
        config: &DynamicMessage,
    ) -> Result<(), crate::store::request::Error> {
        self.patch_principal(user, config, "mfa_config", None).await
    }
    pub(super) async fn update_login_profile(
        &self,
        user: &Principal,
        profile: &DynamicMessage,
    ) -> Result<(), crate::store::request::Error> {
        self.patch_principal(user, profile, "profile", None).await
    }
    pub(super) async fn update_password(
        &self,
        user: &Principal,
        profile: &DynamicMessage,
        hash: String,
    ) -> Result<(), crate::store::request::Error> {
        self.patch_principal(user, profile, "profile", Some(hash))
            .await
    }
    async fn patch_principal(
        &self,
        user: &Principal,
        config: &DynamicMessage,
        column: &'static str,
        password_hash: Option<String>,
    ) -> Result<(), crate::store::request::Error> {
        use crate::store::request::{Error, RequestDb};
        let id = user.id;
        let email = user.email.clone();
        let config = serde_json::to_string(config).map_err(|e| Error::Other(e.to_string()))?;
        RequestDb::new(self.pool.clone(), None).run(move |client| Box::pin(async move {
            let transaction = client.transaction().await?;
            let mut params:Vec<&(dyn tokio_postgres::types::ToSql+Sync)>=vec![&config,&id];
            let extra=if let Some(hash)=&password_hash {params.push(hash);",password_hash=$3"}else{""};
            let row = transaction.query_opt(
                &format!("UPDATE principal SET {column}=$1::text::jsonb{extra} WHERE id=$2 RETURNING id,email,name,phone,password_hash,deleted,profile::text,mfa_config::text,created_at"),
                &params,
            ).await?.ok_or_else(|| Error::Other("sql: no rows in result set".into()))?;
            decode_users(vec![row], &email).map_err(|e| Error::Other(e.to_string()))?;
            transaction.commit().await?;
            Ok(())
        })).await
    }
    async fn verify_user_membership(
        &self,
        email: &str,
        workspace: &str,
        saas: bool,
    ) -> Result<(), ResolveError> {
        let policy = self.iam_policy(workspace).await.map_err(|e| {
            let message = format!("failed to get workspace IAM policy: {e}");
            e.context(message)
        })?;
        let member = format!("users/{}", email);
        for binding in policy["bindings"].as_array().into_iter().flatten() {
            for name in binding["members"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                if name == member || (name == "allUsers" && !saas) {
                    return Ok(());
                }
                // Source ignores failed group lookups and continues with the remaining bindings.
                if name.starts_with("groups/")
                    && self
                        .group_members(workspace, name)
                        .await
                        .is_ok_and(|members| members.contains(&member))
                {
                    return Ok(());
                }
            }
        }
        Err(ResolveError::denied(format!(
            "user {:?} is not a member of workspace {workspace:?}",
            email
        )))
    }
    pub(super) async fn iam_policy(&self, workspace: &str) -> Result<Value, ResolveError> {
        let client = self.pool.get().await?;
        let statement=client.prepare_cached("SELECT payload::text FROM policy WHERE workspace=$1 AND resource_type='WORKSPACE' AND resource=$2 AND type='IAM'").await?;
        let row = client
            .query_opt(
                &statement,
                &[&workspace, &format!("workspaces/{workspace}")],
            )
            .await?;
        let payload = match row {
            Some(r) => r.try_get::<_, String>(0)?,
            None => "{}".into(),
        };
        let message = metadata_json::decode("bytebase.store.IamPolicy", &payload)?;
        Ok(serde_json::to_value(message)?)
    }
    pub(super) async fn group_members(
        &self,
        workspace: &str,
        name: &str,
    ) -> Result<Vec<String>, ResolveError> {
        let client = self.pool.get().await?;
        Self::group_on(&**client, workspace, name).await
    }
    async fn group_on(
        client: &impl tokio_postgres::GenericClient,
        workspace: &str,
        name: &str,
    ) -> Result<Vec<String>, ResolveError> {
        let identifier = name.strip_prefix("groups/").unwrap_or(name);
        let by_email = identifier.contains('@');
        let row = if by_email {
            client
                .query_opt(
                    "SELECT payload::text FROM user_group WHERE workspace=$1 AND email=$2",
                    &[&workspace, &identifier],
                )
                .await?
        } else {
            None
        };
        let row = if row.is_none() {
            client
                .query_opt(
                    "SELECT payload::text FROM user_group WHERE workspace=$1 AND id=$2",
                    &[&workspace, &identifier],
                )
                .await?
        } else {
            row
        };
        let Some(row) = row else {
            return Ok(Vec::new());
        };
        let group =
            metadata_json::decode("bytebase.store.GroupPayload", &row.try_get::<_, String>(0)?)?;
        let json = serde_json::to_value(group)?;
        Ok(json["members"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|m| m["member"].as_str().map(str::to_owned))
            .collect())
    }
    // Source countUsersInIamPolicy includes pending invitations and ignores binding conditions.
    pub(crate) async fn count_iam_users(
        &self,
        workspace: &str,
        saas: bool,
    ) -> Result<usize, ResolveError> {
        let policy = self.iam_policy(workspace).await?;
        let client = self.pool.get().await?;
        Self::count_policy_users(&**client, workspace, saas, &policy).await
    }
    pub(super) async fn count_policy_users(
        client: &impl tokio_postgres::GenericClient,
        workspace: &str,
        saas: bool,
        policy: &Value,
    ) -> Result<usize, ResolveError> {
        use super::password_credentials::lowercase_email;
        use std::collections::HashSet;
        let mut emails = HashSet::new();
        let mut groups = Vec::new();
        for binding in policy["bindings"].as_array().into_iter().flatten() {
            for member in binding["members"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                if member == "allUsers" && !saas {
                    let row = client
                        .query_one("SELECT count(*) FROM principal WHERE deleted=FALSE", &[])
                        .await?;
                    return Ok(row.try_get::<_, i64>(0)? as usize);
                }
                if let Some(email) = member.strip_prefix("users/") {
                    emails.insert(lowercase_email(email));
                } else if member.starts_with("groups/") {
                    groups.push(member);
                }
            }
        }
        for group in groups {
            if let Ok(members) = Self::group_on(client, workspace, group).await {
                for member in members {
                    if let Some(email) = member.strip_prefix("users/") {
                        emails.insert(lowercase_email(email));
                    }
                }
            }
        }
        if emails.is_empty() {
            return Ok(0);
        }
        let emails: Vec<_> = emails.into_iter().collect();
        let rows=client.query("SELECT deleted,mfa_config::text,profile::text FROM principal WHERE email=ANY($1) ORDER BY created_at",&[&emails]).await?;
        let mut count = emails.len();
        for row in rows {
            // BatchGetUsersByEmails decodes even the deleted principals before returning.
            metadata_json::decode("bytebase.store.MFAConfig", row.try_get(1)?)?;
            metadata_json::decode_auth("bytebase.store.UserProfile", row.try_get(2)?)?;
            if row.try_get::<_, bool>(0)? {
                count -= 1;
            }
        }
        Ok(count)
    }
}
fn decode_users(
    rows: Vec<tokio_postgres::Row>,
    email: &str,
) -> Result<Option<Principal>, ResolveError> {
    let mut found = None;
    // Source GetUserByEmail fills its user cache from all rows, including deleted users.
    for row in rows {
        let mfa = metadata_json::decode("bytebase.store.MFAConfig", &row.try_get::<_, String>(7)?)?;
        let profile = metadata_json::decode_auth(
            "bytebase.store.UserProfile",
            &row.try_get::<_, String>(6)?,
        )?;
        if row.try_get::<_, String>(1)? == email {
            found = Some(Principal {
                id: row.try_get(0)?,
                email: row.try_get(1)?,
                name: row.try_get(2)?,
                phone: row.try_get(3)?,
                password_hash: row.try_get(4)?,
                deleted: row.try_get(5)?,
                profile,
                mfa,
                created_at: row.try_get(8)?,
                kind: PrincipalKind::EndUser,
            });
        }
    }
    Ok(found)
}

pub(super) fn machine_email(email: &str, suffix: &str) -> bool {
    email.ends_with(&format!("@{suffix}")) || {
        let parts: Vec<_> = email.split('@').collect();
        parts.len() == 2 && parts[1].ends_with(&format!(".{suffix}"))
    }
}

fn principal_kind(email: &str) -> PrincipalKind {
    if machine_email(email, "service.bytebase.com") {
        PrincipalKind::ServiceAccount
    } else if machine_email(email, "workload.bytebase.com") {
        PrincipalKind::WorkloadIdentity
    } else {
        PrincipalKind::EndUser
    }
}

fn validate_identity(email: &str, deleted: bool, workspace: &str) -> Result<(), ResolveError> {
    if deleted {
        return Err(ResolveError::denied(format!(
            "principal {email:?} has been deactivated by administrators"
        )));
    }
    if workspace.is_empty() {
        return Err(ResolveError::denied("empty workspace in the token".into()));
    }
    Ok(())
}
