use super::{bad, render};
use crate::auth::wire::bytebase::v1::{Setting, UpdateSettingRequest};
use connectrpc::ConnectError;
use serde_json::json;

pub(super) fn prepare(
    req: &UpdateSettingRequest,
    enabled: bool,
) -> Result<(Setting, String), ConnectError> {
    if !enabled {
        return Err(ConnectError::permission_denied(
            "feature FEATURE_DATA_CLASSIFICATION is a ENTERPRISE feature, please upgrade to access it",
        ));
    }
    let setting = req
        .setting
        .as_option()
        .ok_or_else(|| bad("setting is required"))?;
    let value = json!(setting.value);
    let data = value
        .get("dataClassification")
        .ok_or_else(|| bad("data classification setting is required"))?;
    let configs = data["configs"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    if configs.len() > 1 {
        return Err(bad("only support define 1 classification config for now"));
    }
    if let Some(config) = configs.first() {
        let classes = config["classification"]
            .as_object()
            .filter(|m| !m.is_empty())
            .ok_or_else(|| bad("missing classification map"))?;
        let levels = config["levels"]
            .as_array()
            .filter(|a| !a.is_empty())
            .ok_or_else(|| bad("levels must not be empty"))?;
        let mut seen = std::collections::HashSet::new();
        for level in levels {
            let n = level["level"].as_i64().unwrap_or_default();
            if !seen.insert(n) {
                return Err(bad(format!("duplicate level number: {n}")));
            }
        }
        let valid = 1..=levels.len() as i64;
        for n in valid.clone() {
            if !seen.contains(&n) {
                return Err(bad(format!(
                    "levels must be consecutive integers starting from 1, missing level {n}"
                )));
            }
        }
        for (key, item) in classes {
            if let Some(level) = item["level"].as_i64()
                && !valid.contains(&level)
            {
                return Err(bad(format!(
                    "classification {key:?} references invalid level {level}"
                )));
            }
        }
    }
    let raw = data.to_string();
    let response = if req.validate_only {
        setting.clone()
    } else {
        render("DATA_CLASSIFICATION", &raw)?
    };
    Ok((response, raw))
}

pub(super) async fn assign(
    tx: &tokio_postgres::Transaction<'_>,
    workspace: &str,
    raw: &str,
) -> Result<(), tokio_postgres::Error> {
    let sql = "WITH config AS (SELECT $2::text::jsonb #>> '{configs,0,id}' AS id)
        UPDATE project SET setting=CASE WHEN coalesce(config.id,'')=''
        THEN setting-'dataClassificationConfigId'-'data_classification_config_id'
        ELSE jsonb_set(setting-'data_classification_config_id','{dataClassificationConfigId}',to_jsonb(config.id)) END
        FROM config WHERE workspace=$1 AND NOT deleted";
    tx.execute(sql, &[&workspace, &raw]).await?;
    Ok(())
}
