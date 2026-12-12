use super::{AuthService, SessionPolicy, WorkspaceStore};
use crate::auth::{principal::PrincipalResolver, smtp::Setting};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

impl AuthService {
    // Delivery is best effort after commit. The request can finish before SMTP.
    pub(in crate::auth) fn queue_workspace_invites(
        &self,
        ws: &str,
        previous: Value,
        delta: &Value,
    ) {
        let added: Vec<_> = delta["policyDelta"]["bindingDeltas"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|d| d["action"] == "ADD")
            .filter_map(|d| {
                Some((
                    d["member"].as_str()?.to_owned(),
                    d["role"].as_str()?.to_owned(),
                ))
            })
            .collect();
        if added.is_empty() {
            return;
        }
        let service = self.clone();
        let ws = ws.to_owned();
        tokio::spawn(async move {
            service.invite_members(&ws, previous, added).await;
        });
    }

    async fn invite_members(
        &self,
        ws: &str,
        previous: Value,
        added: Vec<(String, String)>,
    ) -> Option<()> {
        let session = SessionPolicy::new(self.pool.clone(), self.license.clone());
        let raw = session
            .optional_setting(ws, "EMAIL", "bytebase.store.EmailSetting")
            .await
            .ok()??;
        let config: Setting = serde_json::from_value(serde_json::to_value(raw).ok()?).ok()?;
        if config.kind != "SMTP" {
            return None;
        }
        let smtp = config.smtp.as_ref()?;
        let external = match &self.external_url {
            Some(url) => url.to_string(),
            None => session
                .optional_setting(
                    ws,
                    "WORKSPACE_PROFILE",
                    "bytebase.store.WorkspaceProfileSetting",
                )
                .await
                .ok()??
                .get_field_by_name("external_url")?
                .as_str()?
                .to_owned(),
        };
        if external.is_empty() {
            return None;
        }
        let title = WorkspaceStore::new(self.pool.clone())
            .active_until(Some(ws), None)
            .await
            .ok()
            .flatten()
            .and_then(|row| {
                row.payload
                    .get_field_by_name("title")?
                    .as_str()
                    .map(str::to_owned)
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| ws.to_owned());
        let resolver = PrincipalResolver::new(self.pool.clone());
        let mut existing = HashSet::new();
        for binding in previous["bindings"].as_array().into_iter().flatten() {
            for member in binding["members"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                existing.extend(emails(&resolver, ws, member).await);
            }
        }
        let mut recipients = HashMap::new();
        for (member, role) in added {
            for email in emails(&resolver, ws, &member).await {
                if !existing.contains(&email) {
                    recipients.insert(email, role.clone());
                }
            }
        }
        let subject = format!("[Bytebase] You've been invited to workspace {title:?}");
        for (email, role) in recipients {
            let query = form_urlencoded::Serializer::new(String::new())
                .append_pair("workspace", ws)
                .append_pair("email", &email)
                .finish();
            let body = format!(
                "Hi,\n\nYou've been added to the Bytebase workspace {title:?} as {role}.\n\nSign in to get started:\n{external}?{query}\n\n— Bytebase"
            );
            let _ = smtp.send(&config, &email, &subject, &body).await;
        }
        Some(())
    }
}

async fn emails(resolver: &PrincipalResolver, ws: &str, member: &str) -> Vec<String> {
    if member.starts_with("groups/") {
        resolver
            .group_members(ws, member)
            .await
            .unwrap_or_default()
            .into_iter()
            .filter_map(|m| m.strip_prefix("users/").map(str::to_owned))
            .collect()
    } else {
        member
            .strip_prefix("users/")
            .map(str::to_owned)
            .into_iter()
            .collect()
    }
}
