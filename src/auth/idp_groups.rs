//! The provider owns only local group memberships, never SCIM-managed groups.
use crate::store::metadata_connection::Pool;
use crate::store::{metadata_json, request::RequestDb};
use serde_json::{Value, json};

pub(super) async fn sync(
    pool: Pool,
    workspace: &str,
    email: &str,
    claim: &[String],
) -> Result<(), String> {
    let db = RequestDb::new(pool, None);
    let rows = db
        .query(
            "SELECT id, coalesce(email,''), name, payload::text
         FROM user_group WHERE workspace=$1 ORDER BY user_group.email,id"
                .into(),
            vec![Box::new(workspace.to_owned())],
        )
        .await
        .map_err(|e| format!("failed to list groups: {e}"))?;
    let member = format!("users/{email}");
    let mut patches = Vec::new();
    for row in rows {
        let payload = metadata_json::decode("bytebase.store.GroupPayload", row.get(3))
            .map_err(|e| format!("failed to list groups: {e}"))?;
        let mut payload = serde_json::to_value(payload).map_err(|e| e.to_string())?;
        if payload["source"].as_str().is_some_and(|s| !s.is_empty()) {
            continue;
        }
        let email: &str = row.get(1);
        let title: &str = row.get(2);
        let included = claim.iter().any(|g| g == email || g == title);
        let members = payload["members"].as_array().cloned().unwrap_or_default();
        if included == members.iter().any(|m| m["member"] == member) {
            continue;
        }
        let mut members = members;
        if included {
            members.push(json!({"member":member,"role":"MEMBER"}));
        } else {
            members.retain(|m| m["member"] != member);
        }
        if members.is_empty() {
            payload.as_object_mut().unwrap().remove("members");
        } else {
            payload["members"] = Value::Array(members);
        }
        patches.push((row.get::<_, String>(0), payload.to_string()));
    }
    // As in Store.UpdateGroup, each payload-only update commits independently.
    for (id, payload) in patches {
        let changed = db
            .query(
                "UPDATE user_group SET payload=$1::text::jsonb
             WHERE id=$2 AND workspace=$3 RETURNING id"
                    .into(),
                vec![
                    Box::new(payload),
                    Box::new(id.clone()),
                    Box::new(workspace.to_owned()),
                ],
            )
            .await
            .map_err(|e| format!("failed to update group {id:?}: {e}"))?;
        if changed.is_empty() {
            return Err(format!(
                "failed to update group {id:?}: sql: no rows in result set"
            ));
        }
    }
    Ok(())
}
