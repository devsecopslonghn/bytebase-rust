use super::{
    metadata_json,
    request::{Error, RequestDb},
    workspaces::WorkspaceStore,
};
use serde_json::{Value, json};
use std::time::SystemTime;

impl WorkspaceStore {
    pub async fn singleton_id(&self) -> Result<String, String> {
        Ok(self.active_id(None).await?.unwrap_or_default())
    }

    pub(crate) async fn active_id(
        &self,
        requested: Option<&str>,
    ) -> Result<Option<String>, String> {
        Ok(self
            .active_until(requested, None)
            .await?
            .map(|ws| ws.resource_id))
    }

    pub(crate) async fn active_until(
        &self,
        requested: Option<&str>,
        deadline: Option<std::time::Instant>,
    ) -> Result<Option<super::workspaces::Workspace>, String> {
        let db = RequestDb::new(self.pool.clone(), deadline);
        let rows=match requested{
            Some(id)=>db.query("SELECT resource_id,payload::text FROM workspace WHERE resource_id=$1 AND deleted=FALSE".into(),vec![Box::new(id.to_owned())]).await,
            None=>db.query("SELECT resource_id,payload::text FROM workspace WHERE deleted=FALSE LIMIT 1".into(),vec![]).await,
        }.map_err(|e|format!("failed to get workspace: {e}"))?;
        let Some(row) = rows.first() else {
            return Ok(None);
        };
        let payload = metadata_json::decode("bytebase.store.WorkspacePayload", row.get(1))
            .map_err(|e| format!("failed to unmarshal workspace payload: {e}"))?;
        Ok(Some(super::workspaces::Workspace {
            resource_id: row.get(0),
            payload,
        }))
    }

    pub(crate) async fn remove_member(
        &self,
        workspace: &str,
        email: &str,
        deadline: Option<std::time::Instant>,
    ) -> Result<(), String> {
        let db = RequestDb::new(self.pool.clone(), deadline);
        let workspace = workspace.to_owned();
        let member = format!("users/{email}");
        db.query("UPDATE user_group SET payload=jsonb_set(payload,'{members}',COALESCE(
            (SELECT jsonb_agg(m) FROM jsonb_array_elements(payload->'members') m WHERE m->>'member' != $1),'[]'::jsonb))
            WHERE workspace=$2 AND EXISTS (SELECT 1 FROM jsonb_array_elements(payload->'members') m WHERE m->>'member'=$1)".into(),
            vec![Box::new(member.clone()),Box::new(workspace.clone())]).await
            .map_err(|e|format!("failed to remove user from groups: failed to remove member {member:?} from groups in workspace {workspace:?}: {e}"))?;
        db.run(move |client| Box::pin(write_membership(client, workspace, member, false)))
            .await
            .map_err(|e| format!("failed to update IAM policy: {e}"))
    }

    /// Only for a verified nonmember. Replacing an invitee's roles would revoke grants.
    pub async fn grant_workspace_member(&self, workspace: &str, email: &str) -> Result<(), Error> {
        let workspace = workspace.to_owned();
        let member = format!("users/{email}");
        RequestDb::new(self.pool.clone(), None)
            .run(move |client| Box::pin(write_membership(client, workspace, member, true)))
            .await
    }
}

async fn write_membership(
    client: &mut deadpool_postgres::Object,
    workspace: String,
    member: String,
    grant: bool,
) -> Result<(), Error> {
    let resource = format!("workspaces/{workspace}");
    let key = format!("{workspace}/WORKSPACE/{resource}");
    let tx = client.transaction().await.map_err(|e| {
        Error::Other(format!(
            "failed to begin transaction: {}",
            Error::Database(e)
        ))
    })?;
    // Share the Go writer's advisory key even when no IAM row exists yet.
    tx.execute("SELECT pg_advisory_xact_lock(1008,hashtext($1))", &[&key])
        .await?;
    let current=tx.query_opt("SELECT payload::text,updated_at FROM policy
                WHERE workspace=$1 AND resource_type='WORKSPACE' AND resource=$2 AND type='IAM' FOR UPDATE",
                &[&workspace,&resource]).await.map_err(|e|Error::Other(format!("failed to lock iam policy for {resource}: {}",Error::Database(e))))?;
    let raw = current.as_ref().map_or("{}", |r| r.get(0));
    let encoded = patch_member(raw, &member, grant).map_err(|e| {
        Error::Other(format!(
            "failed to unmarshal iam policy for {resource}: {e}"
        ))
    })?;
    tx.execute("INSERT INTO policy(workspace,resource_type,resource,inherit_from_parent,type,payload,enforce,updated_at)
                VALUES($1,'WORKSPACE',$2,FALSE,'IAM',$3::text::jsonb,TRUE,$4)
                ON CONFLICT(workspace,resource_type,resource,type) DO UPDATE SET
                inherit_from_parent=FALSE,payload=EXCLUDED.payload,enforce=TRUE,updated_at=EXCLUDED.updated_at",
                &[&workspace,&resource,&encoded,&SystemTime::now()]).await?;
    tx.commit().await.map_err(|e| {
        Error::Other(format!(
            "failed to commit transaction: {}",
            Error::Database(e)
        ))
    })
}

fn patch_member(raw: &str, member: &str, grant: bool) -> Result<String, serde_json::Error> {
    let policy = metadata_json::decode("bytebase.store.IamPolicy", raw)?;
    let mut value = serde_json::to_value(policy)?;
    let bindings = value
        .as_object_mut()
        .unwrap()
        .entry("bindings")
        .or_insert(json!([]))
        .as_array_mut()
        .unwrap();
    let role = "roles/workspaceMember";
    let mut pending = grant;
    for binding in bindings.iter_mut() {
        let target = pending && binding["role"] == role;
        let members = binding
            .as_object_mut()
            .unwrap()
            .entry("members")
            .or_insert(json!([]))
            .as_array_mut()
            .unwrap();
        let index = members.iter().position(|v| v == member);
        if target {
            pending = false;
            if index.is_none() {
                members.push(Value::from(member));
            }
        } else if let Some(index) = index {
            members.remove(index);
        }
        if members.is_empty() {
            binding.as_object_mut().unwrap().remove("members");
        }
    }
    if pending {
        bindings.push(json!({"role":role,"members":[member]}));
    }
    serde_json::to_string(&value)
}
