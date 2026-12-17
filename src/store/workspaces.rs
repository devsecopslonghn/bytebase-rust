use crate::store::metadata_connection::Pool;
use crate::{auth::iam_condition, store::metadata_json};
use prost_reflect::DynamicMessage;
use serde::Serialize;
use std::{
    collections::HashSet,
    sync::{Arc, LazyLock},
    time::SystemTime,
};
use tokio::sync::Semaphore;

static CEL_WORKERS: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(4)));

#[derive(Serialize)]
pub struct Workspace {
    pub resource_id: String,
    pub payload: DynamicMessage,
}

#[derive(Clone)]
pub struct WorkspaceStore {
    pub(super) pool: Pool,
}
impl WorkspaceStore {
    pub fn new(pool: impl Into<Pool>) -> Self {
        Self { pool: pool.into() }
    }

    pub async fn find(
        &self,
        workspace: Option<&str>,
        email: &str,
        include_all_users: bool,
    ) -> Result<Option<Workspace>, String> {
        Ok(self
            .list(workspace, email, include_all_users)
            .await?
            .into_iter()
            .next())
    }

    pub async fn list(
        &self,
        workspace: Option<&str>,
        email: &str,
        include_all_users: bool,
    ) -> Result<Vec<Workspace>, String> {
        self.list_until(workspace, email, include_all_users, None)
            .await
    }
    pub(crate) async fn list_until(
        &self,
        workspace: Option<&str>,
        email: &str,
        include_all_users: bool,
        deadline: Option<std::time::Instant>,
    ) -> Result<Vec<Workspace>, String> {
        let member = format!("users/{email}");
        let all_filter = if include_all_users {
            " OR member='allUsers'"
        } else {
            ""
        };
        let scope_filter = if workspace.is_some() {
            " AND w.resource_id=$2"
        } else {
            ""
        };
        let query = format!(
            r#"
SELECT DISTINCT w.resource_id, w.payload::text, w.created_at, binding::text
FROM workspace w
JOIN policy p ON p.workspace=w.resource_id
CROSS JOIN LATERAL jsonb_array_elements(p.payload->'bindings') AS binding
WHERE p.resource_type='WORKSPACE' AND p.type='IAM' AND w.deleted=FALSE
AND EXISTS (
    SELECT 1 FROM jsonb_array_elements_text(binding->'members') AS member
    WHERE member=$1 OR (
        member LIKE 'groups/%' AND EXISTS (
            SELECT 1 FROM user_group ug, jsonb_array_elements(ug.payload->'members') AS gm
            WHERE ug.workspace=w.resource_id
              AND ('groups/' || ug.email=member OR 'groups/' || ug.id=member)
              AND gm->>'member'=$1
        )
    ){all_filter}
)
{scope_filter}
ORDER BY w.created_at
"#
        );
        let mut parameters: crate::store::request::Parameters = vec![Box::new(member)];
        if let Some(workspace) = workspace {
            parameters.push(Box::new(workspace.to_owned()));
        }
        let rows = crate::store::request::RequestDb::new(self.pool.clone(), deadline)
            .query(query, parameters)
            .await
            .map_err(|e| format!("failed to find workspaces by member: {e}"))?;
        let request_time = SystemTime::now();
        let permit = CEL_WORKERS
            .clone()
            .acquire_owned()
            .await
            .map_err(|e| e.to_string())?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let mut seen = HashSet::new();
            let mut workspaces = Vec::new();
            for row in rows {
                let resource_id: String = row.try_get(0).map_err(|e| e.to_string())?;
                let payload: String = row.try_get(1).map_err(|e| e.to_string())?;
                let binding: String = row.try_get(3).map_err(|e| e.to_string())?;
                let binding = metadata_json::decode_auth("bytebase.store.Binding", &binding)
                    .map_err(|e| format!("failed to unmarshal workspace IAM binding: {e}"))?;
                let value = serde_json::to_value(binding).map_err(|e| e.to_string())?;
                let expression = value["condition"]["expression"].as_str().unwrap_or("");
                match iam_condition::evaluate(expression, request_time) {
                    Ok(true) if !seen.contains(&resource_id) => {}
                    Ok(_) => continue,
                    Err(error) => {
                        eprintln!("failed to eval workspace IAM binding condition: {error}");
                        continue;
                    }
                }
                let payload = metadata_json::decode("bytebase.store.WorkspacePayload", &payload)
                    .map_err(|e| format!("failed to unmarshal workspace payload: {e}"))?;
                seen.insert(resource_id.clone());
                workspaces.push(Workspace {
                    resource_id,
                    payload,
                });
            }
            Ok(workspaces)
        })
        .await
        .map_err(|e| e.to_string())?
    }
}
