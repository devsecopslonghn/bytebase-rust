use super::{
    metadata_json,
    request::{Error, RequestDb},
    workspaces::Workspace,
};
use crate::store::metadata_connection::Pool;
use prost_reflect::{DynamicMessage, ReflectMessage};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::LazyLock;

#[derive(Deserialize)]
struct Defaults {
    settings: Vec<DefaultSetting>,
    policies: Vec<DefaultPolicy>,
    default_project_id: String,
}
#[derive(Deserialize)]
struct DefaultSetting {
    name: String,
    value: Value,
}
#[derive(Deserialize)]
struct DefaultPolicy {
    kind: String,
    payload: Value,
}
static DEFAULTS: LazyLock<Defaults> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../resources/workspace/defaults.json"))
        .expect("pinned workspace defaults")
});

#[derive(Clone)]
pub struct AdditionalSetting {
    pub name: i32,
    pub payload: Option<DynamicMessage>,
}
#[derive(Clone)]
pub struct CreateWorkspace {
    pub resource_id: String,
    pub payload: Option<DynamicMessage>,
    pub additional_settings: Vec<AdditionalSetting>,
}
#[derive(Clone)]
pub struct WorkspaceCreator {
    db: RequestDb,
}
impl WorkspaceCreator {
    pub fn new(pool: impl Into<Pool>) -> Self {
        Self {
            db: RequestDb::new(pool, None),
        }
    }
    pub async fn create(
        &self,
        input: CreateWorkspace,
        admin_email: &str,
    ) -> Result<Workspace, Error> {
        let admin_email = admin_email.to_owned();
        self.db.run(move |client| Box::pin(async move {
            let tx = client.transaction().await.map_err(|e|pg_error("failed to begin transaction", e))?;
            let payload = input.payload.unwrap_or_else(||metadata_json::decode("bytebase.store.WorkspacePayload", "{}").expect("empty workspace"));
            let encoded = serde_json::to_string(&payload).map_err(|e|Error::Other(format!("failed to marshal workspace payload: {e}")))?;
            tx.execute("INSERT INTO workspace(resource_id,payload) VALUES($1,$2::text::jsonb)", &[&input.resource_id,&encoded]).await
                .map_err(|e|pg_error("failed to create workspace",e))?;
            for setting in &DEFAULTS.settings {
                insert_setting(&tx, &input.resource_id, &setting.name, &setting.value.to_string()).await?;
            }
            for setting in input.additional_settings {
                let name = metadata_json::setting_name(setting.name);
                let encoded = match setting.payload {
                    Some(payload) => encode_setting(&payload).map_err(|e|Error::Other(format!("failed to marshal setting {name}: {e}")))?,
                    None => "{}".into(),
                };
                insert_setting(&tx, &input.resource_id, &name, &encoded).await?;
            }
            let iam = json!({"bindings":[{"role":"roles/workspaceAdmin","members":[format!("users/{admin_email}")]}]}).to_string();
            insert_policy(&tx, &input.resource_id, "IAM", &iam).await?;
            for policy in &DEFAULTS.policies {
                insert_policy(&tx, &input.resource_id, &policy.kind, &policy.payload.to_string()).await?;
            }
            let prefix = DEFAULTS.default_project_id.strip_suffix("defaults-export").expect("source default project prefix");
            let project_id = format!("{prefix}{}", input.resource_id);
            tx.execute("INSERT INTO project(resource_id,workspace,name,setting) VALUES($1,$2,'Default','{}')", &[&project_id,&input.resource_id]).await
                .map_err(|e|pg_error("failed to create default project",e))?;
            tx.commit().await.map_err(|e|pg_error("failed to commit workspace creation",e))?;
            Ok(Workspace { resource_id: input.resource_id, payload })
        })).await
    }
}
async fn insert_setting(
    tx: &tokio_postgres::Transaction<'_>,
    workspace: &str,
    name: &str,
    encoded: &str,
) -> Result<(), Error> {
    tx.execute(
        "INSERT INTO setting(name,workspace,value) VALUES($1,$2,$3::text::jsonb)",
        &[&name, &workspace, &encoded],
    )
    .await
    .map_err(|e| pg_error(&format!("failed to create setting {name}"), e))?;
    Ok(())
}
async fn insert_policy(
    tx: &tokio_postgres::Transaction<'_>,
    workspace: &str,
    kind: &str,
    encoded: &str,
) -> Result<(), Error> {
    tx.execute("INSERT INTO policy(workspace,resource_type,resource,type,payload,inherit_from_parent,enforce) VALUES($1,'WORKSPACE','workspaces/' || $1,$2,$3::text::jsonb,FALSE,TRUE)", &[&workspace,&kind,&encoded]).await
        .map_err(|e|pg_error(&format!("failed to create workspace {kind} policy"), e))?;
    Ok(())
}
fn pg_error(message: &str, error: tokio_postgres::Error) -> Error {
    Error::Other(format!("{message}: {}", Error::Database(error)))
}

// Match protojson's validation before formatting a Timestamp as RFC 3339.
fn encode_setting(payload: &DynamicMessage) -> Result<String, String> {
    if payload.descriptor().full_name() == "google.protobuf.Timestamp" {
        let seconds = payload
            .get_field_by_name("seconds")
            .unwrap()
            .as_i64()
            .unwrap();
        let nanos = payload
            .get_field_by_name("nanos")
            .unwrap()
            .as_i32()
            .unwrap();
        if !(-62135596800..=253402300799).contains(&seconds) {
            return Err(format!(
                "proto: google.protobuf.Timestamp: seconds out of range {seconds}"
            ));
        }
        if !(0..1_000_000_000).contains(&nanos) {
            return Err(format!(
                "proto: google.protobuf.Timestamp: nanos out of range {nanos}"
            ));
        }
    }
    serde_json::to_string(payload).map_err(|e| e.to_string())
}
