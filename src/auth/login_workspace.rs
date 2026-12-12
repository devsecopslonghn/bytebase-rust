use super::{
    password_credentials::lowercase_email,
    principal::{Principal, PrincipalKind},
};
use crate::store::{request::RequestDb, workspaces::WorkspaceStore};
use deadpool_postgres::Pool;

#[derive(Clone)]
pub struct LoginWorkspaceResolver {
    pool: Pool,
    saas: bool,
}
impl LoginWorkspaceResolver {
    pub fn new(pool: Pool, saas: bool) -> Self {
        Self { pool, saas }
    }
    /// Selects a workspace after credentials; an empty result requires real provisioning by Login.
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
