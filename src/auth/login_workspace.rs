use crate::store::{
    metadata_json,
    workspace_creation::{AdditionalSetting, CreateWorkspace, WorkspaceCreator},
};
use connectrpc::ConnectError;
use serde_json::{Value, json};

use super::{
    password_credentials::lowercase_email,
    principal::{Principal, PrincipalKind},
};
use crate::store::metadata_connection::Pool;
use crate::store::{request::RequestDb, workspaces::WorkspaceStore};

#[derive(Clone)]
pub struct LoginWorkspaceResolver {
    pool: Pool,
    saas: bool,
}
impl LoginWorkspaceResolver {
    pub fn new(pool: impl Into<Pool>, saas: bool) -> Self {
        Self {
            pool: pool.into(),
            saas,
        }
    }
    /// Selects an existing workspace. Use for_login for the subsequent provisioning step.
    pub async fn resolve(&self, user: &Principal, preferred: &str) -> Result<String, String> {
        match user.kind {
            PrincipalKind::ServiceAccount => {
                let rows = RequestDb::new(self.pool.clone(), None)
                    .query(
                        "SELECT deleted,email,name,workspace,service_key_hash,project,created_at FROM service_account WHERE email=$1".into(),
                        vec![Box::new(lowercase_email(&user.email))],
                    )
                    .await
                    .map_err(|e| format!("failed to get service account: {e}"))?;
                match rows.first() {
                    Some(row) => {
                        let read = || -> Result<String, tokio_postgres::Error> {
                            let _: bool = row.try_get(0)?;
                            let _: String = row.try_get(1)?;
                            let _: String = row.try_get(2)?;
                            let workspace: String = row.try_get(3)?;
                            let _: String = row.try_get(4)?;
                            let _: Option<String> = row.try_get(5)?;
                            let _: std::time::SystemTime = row.try_get(6)?;
                            Ok(workspace)
                        };
                        read().map_err(|e| format!("failed to get service account: {e}"))
                    }
                    None => Err(format!("service account {:?} not found", user.email)),
                }
            }
            PrincipalKind::EndUser => {
                let workspaces = WorkspaceStore::new(self.pool.clone());
                let last = user
                    .profile
                    .get_field_by_name("last_login_workspace")
                    .unwrap();
                for candidate in [preferred, last.as_str().unwrap()] {
                    if candidate.is_empty() {
                        continue;
                    }
                    if let Some(workspace) = workspaces
                        .find(Some(candidate), &user.email, !self.saas)
                        .await
                        .map_err(|e| format!("failed to find workspace: {e}"))?
                    {
                        return Ok(workspace.resource_id);
                    }
                }
                Ok(workspaces
                    .find(None, &user.email, !self.saas)
                    .await
                    .map_err(|e| format!("failed to find workspace: {e}"))?
                    .map(|workspace| workspace.resource_id)
                    .unwrap_or_default())
            }
            PrincipalKind::WorkloadIdentity => {
                Err("unsupported user type WORKLOAD_IDENTITY for login".into())
            }
        }
    }
}

#[derive(Default)]
pub struct ProvisionSettings {
    pub gemini_api_key: String,
    pub email_config: String,
}

impl ProvisionSettings {
    pub fn from_env() -> Self {
        Self {
            gemini_api_key: std::env::var("GEMINI_API_KEY").unwrap_or_default(),
            email_config: std::env::var("EMAIL_CONFIG").unwrap_or_default(),
        }
    }

    fn additional(&self) -> Vec<AdditionalSetting> {
        let mut settings = Vec::new();
        if !self.gemini_api_key.is_empty() {
            let config = json!({"enabled":true,"provider":"GEMINI","apiKey":self.gemini_api_key,
                "endpoint":"https://generativelanguage.googleapis.com/v1beta","model":"gemini-3.7-flash","sqlReviewEnabled":true});
            settings.push(AdditionalSetting {
                name: 5,
                payload: Some(
                    metadata_json::decode("bytebase.store.AISetting", &config.to_string())
                        .expect("pinned AI setting"),
                ),
            });
        }
        if !self.email_config.is_empty() {
            let email = metadata_json::decode("bytebase.store.EmailSetting", &self.email_config)
                .ok()
                .filter(|setting| {
                    let Ok(v) = serde_json::to_value(setting) else {
                        return false;
                    };
                    let present = |s: &Value| s.as_str().is_some_and(|s| !s.is_empty());
                    present(&v["from"])
                        && v["type"] == "SMTP"
                        && present(&v["smtp"]["host"])
                        && v["smtp"]["port"].as_i64().is_some_and(|n| n > 0)
                });
            if email.is_some() {
                settings.push(AdditionalSetting {
                    name: 9,
                    payload: email,
                });
            } else {
                eprintln!("invalid EMAIL_CONFIG, skipping workspace email setting");
            }
        }
        settings
    }
}

impl LoginWorkspaceResolver {
    /// Login after successful authentication, before audit context and restrictions.
    pub async fn for_login(
        &self,
        user: &Principal,
        preferred: &str,
        web: bool,
        settings: &ProvisionSettings,
    ) -> Result<String, ConnectError> {
        if web && user.kind != PrincipalKind::EndUser {
            return Err(ConnectError::permission_denied(
                "only users can use web login",
            ));
        }
        if user.deleted {
            return Err(ConnectError::unauthenticated("user has been deactivated"));
        }
        let selected = self
            .resolve(user, preferred)
            .await
            .map_err(|e| ConnectError::internal(format!("failed to resolve workspace: {e}")))?;
        if !selected.is_empty() {
            return Ok(selected);
        }
        let (target, member) = self.target(&user.email, preferred).await.map_err(|e| {
            ConnectError::internal(format!("failed to resolve target workspace: {e}"))
        })?;
        self.provision(&user.email, target, member, settings)
            .await
            .map_err(|e| ConnectError::internal(format!("failed to provision workspace: {e}")))
    }

    // Repeat membership discovery as Go does, preserving invitations made since selection.
    pub(super) async fn target(
        &self,
        email: &str,
        preferred: &str,
    ) -> Result<(String, bool), String> {
        let store = WorkspaceStore::new(self.pool.clone());
        if !preferred.is_empty()
            && let Some(ws) = store
                .find(Some(preferred), email, !self.saas)
                .await
                .map_err(|e| format!("failed to find workspace: {e}"))?
        {
            return Ok((ws.resource_id, true));
        }
        if let Some(ws) = store
            .find(None, email, !self.saas)
            .await
            .map_err(|e| format!("failed to find workspaces: {e}"))?
        {
            return Ok((ws.resource_id, true));
        }
        if self.saas {
            return Ok((String::new(), false));
        }
        let singleton = store
            .singleton_id()
            .await
            .map_err(|e| format!("failed to resolve singleton workspace: {e}"))?;
        Ok((singleton, false))
    }

    pub(super) async fn provision(
        &self,
        email: &str,
        target: String,
        member: bool,
        settings: &ProvisionSettings,
    ) -> Result<String, String> {
        if !target.is_empty() {
            if !self.saas && !member {
                WorkspaceStore::new(self.pool.clone())
                    .grant_workspace_member(&target, email)
                    .await
                    .map_err(|e| format!("failed to add user to workspace: {e}"))?;
            }
            return Ok(target);
        }
        self.create_default(email, settings, "Default workspace")
            .await
    }

    pub(super) async fn create_default(
        &self,
        email: &str,
        settings: &ProvisionSettings,
        title: &str,
    ) -> Result<String, String> {
        let input = CreateWorkspace {
            resource_id: super::password_credentials::random_string(16)
                .map_err(|e| format!("failed to generate workspace ID: {e}"))?,
            payload: Some(
                metadata_json::decode(
                    "bytebase.store.WorkspacePayload",
                    &json!({"title":title}).to_string(),
                )
                .expect("default workspace title"),
            ),
            additional_settings: settings.additional(),
        };
        WorkspaceCreator::new(self.pool.clone())
            .create(input, email)
            .await
            .map(|w| w.resource_id)
            .map_err(|e| format!("failed to create workspace: {e}"))
    }
}
