use super::{bad, render};
use crate::auth::{
    project_create::valid_resource_id,
    wire::bytebase::v1::{Setting, UpdateSettingRequest},
};
use connectrpc::ConnectError;
use serde_json::json;
use tokio_postgres::Transaction;

pub(super) fn prepare(
    req: &UpdateSettingRequest,
    tiers: bool,
) -> Result<(Setting, String), ConnectError> {
    let setting = req
        .setting
        .as_option()
        .ok_or_else(|| bad("setting is required"))?;
    let mut payload = super::wire_json(&setting.value)?;
    let mut value = payload
        .get_mut("environment")
        .map(serde_json::Value::take)
        .unwrap_or_else(|| json!({}));
    let mut ids = std::collections::HashSet::new();
    if let Some(envs) = value
        .get_mut("environments")
        .and_then(serde_json::Value::as_array_mut)
    {
        for env in envs {
            if !super::configured(env, "title") {
                return Err(bad("environment title cannot be empty"));
            }
            let id = env["id"].as_str().unwrap_or_default();
            if !valid_resource_id(id) {
                return Err(bad(format!("invalid environment ID {id}")));
            }
            if !ids.insert(id.to_string()) {
                return Err(bad(format!("duplicate environment ID {id}")));
            }
            if let Some(color) = env.get("color") {
                for channel in ["red", "green", "blue", "alpha"] {
                    if let Some(v) = color.get(channel) {
                        let valid = v.as_f64().is_some_and(|f| {
                            (0.0..=1.0).contains(&f) && (channel != "alpha" || f == 1.0)
                        });
                        if !valid {
                            return Err(bad("environment color invalid"));
                        }
                    }
                }
            }
            if !tiers && env["tags"]["protected"] == "protected" {
                return Err(ConnectError::permission_denied(
                    "feature FEATURE_ENVIRONMENT_TIERS is a ENTERPRISE feature, please upgrade to access it",
                ));
            }
            if let Some(fields) = env.as_object_mut() {
                fields.remove("name");
            }
        }
    }
    let raw = value.to_string();
    let response = if req.validate_only {
        setting.clone()
    } else {
        render("ENVIRONMENT", &raw)?
    };
    Ok((response, raw))
}

// An environment ID has workspace scope. Include archived resources, but
// preserve unrelated assignments and identically named environments elsewhere.
pub(super) async fn detach(
    tx: &Transaction<'_>,
    workspace: &str,
    old: &str,
    new: &str,
) -> Result<(), tokio_postgres::Error> {
    let sql = "SELECT id FROM jsonb_to_recordset($1::text::jsonb->'environments') AS prev(id text)
        EXCEPT SELECT id FROM jsonb_to_recordset($2::text::jsonb->'environments') AS next(id text)";
    let removed: Vec<String> = tx
        .query(sql, &[&old, &new])
        .await?
        .iter()
        .filter_map(|row| row.get(0))
        .collect();
    if removed.is_empty() {
        return Ok(());
    }
    tx.execute(
        "UPDATE instance SET environment=NULL WHERE workspace=$1 AND environment=ANY($2)",
        &[&workspace, &removed],
    )
    .await?;
    tx.execute(
        "UPDATE db SET environment=NULL WHERE environment=ANY($2)
        AND instance IN (SELECT resource_id FROM instance WHERE workspace=$1)",
        &[&workspace, &removed],
    )
    .await?;
    Ok(())
}
