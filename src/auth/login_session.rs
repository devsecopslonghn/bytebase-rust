//! Final session side effects shared by authenticated Login flows.
use super::{
    principal::{Principal, PrincipalKind, PrincipalResolver},
    session_policy::{SessionPolicy, now_seconds},
};
use crate::store::{metadata_json, request::RequestDb};
use connectrpc::ConnectError;
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub struct FinalizeLogin<'a> {
    pub user: &'a Principal,
    pub workspace: &'a str,
    pub context_workspace: &'a str,
    pub web: bool,
    pub origin: &'a str,
    pub token: String,
    pub require_reset_password: bool,
}

#[derive(Serialize)]
pub struct LoginSession {
    pub cookies: Vec<String>,
    pub response: Value,
}

pub(super) fn timestamp_now() -> prost_reflect::DynamicMessage {
    let mut timestamp =
        metadata_json::decode("google.protobuf.Timestamp", r#""1970-01-01T00:00:00Z""#)
            .expect("timestamp");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    timestamp.set_field_by_name("seconds", prost_reflect::Value::I64(now.as_secs() as i64));
    timestamp.set_field_by_name(
        "nanos",
        prost_reflect::Value::I32(now.subsec_nanos() as i32),
    );
    timestamp
}

impl SessionPolicy {
    pub async fn finalize_login(
        &self,
        login: FinalizeLogin<'_>,
    ) -> Result<LoginSession, ConnectError> {
        let mut response = json!({});
        if login.require_reset_password {
            response["requireResetPassword"] = Value::Bool(true);
        }
        let user = login.user;
        let cookies = if login.web {
            let ns = self
                .durations(login.workspace, now_seconds())
                .await
                .refresh_ns;
            let expires = SystemTime::now() + Duration::from_nanos(ns as u64);
            self.issue_session_cookies(
                login.origin,
                &user.email,
                login.workspace,
                &login.token,
                expires,
            )
            .await?
            .into()
        } else {
            if !login.token.is_empty() {
                response["token"] = Value::String(login.token);
            }
            Vec::new()
        };
        if user.kind == PrincipalKind::EndUser {
            let mut profile = user.profile.clone();
            let timestamp = timestamp_now();
            profile.set_field_by_name("last_login_time", prost_reflect::Value::Message(timestamp));
            profile.set_field_by_name(
                "last_login_workspace",
                prost_reflect::Value::String(login.workspace.to_owned()),
            );
            if let Err(error) = PrincipalResolver::new(self.pool.clone())
                .update_login_profile(user, &profile)
                .await
            {
                eprintln!("failed to update user profile: {error}");
            }
            // Source converts the original snapshot, even after a successful update.
            response["user"] = self
                .login_user(user, login.context_workspace, login.workspace)
                .await
                .map_err(|e| ConnectError::internal(format!("failed to convert user: {e}")))?;
        }
        Ok(LoginSession { cookies, response })
    }

    pub(super) async fn login_user(
        &self,
        user: &Principal,
        context_workspace: &str,
        selected: &str,
    ) -> Result<Value, String> {
        let groups = self
            .user_groups(context_workspace, &HashSet::from([user.email.as_str()]))
            .await?;
        Self::public_user(
            user,
            selected,
            groups
                .get(&user.email)
                .map(Vec::as_slice)
                .unwrap_or_default(),
        )
    }

    pub(super) async fn user_groups(
        &self,
        context_workspace: &str,
        emails: &HashSet<&str>,
    ) -> Result<HashMap<String, Vec<String>>, String> {
        let mut groups = HashMap::<String, Vec<String>>::new();
        let rows=RequestDb::new(self.pool.clone(),self.deadline).query(
            "SELECT id,email,payload::text FROM user_group WHERE workspace=$1 ORDER BY email ASC,id ASC".into(),
            vec![Box::new(context_workspace.to_owned())]).await.map_err(|e|e.to_string())?;
        for row in rows {
            let payload = metadata_json::decode("bytebase.store.GroupPayload", row.get(2))
                .map_err(|e| e.to_string())?;
            let payload = serde_json::to_value(payload).map_err(|e| e.to_string())?;
            let id = row
                .get::<_, Option<&str>>(1)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| row.get(0));
            let mut seen = HashSet::new();
            for member in payload["members"].as_array().into_iter().flatten() {
                if let Some(email) = member["member"]
                    .as_str()
                    .and_then(|m| m.strip_prefix("users/"))
                    && emails.contains(email)
                    && seen.insert(email)
                {
                    groups
                        .entry(email.to_owned())
                        .or_default()
                        .push(format!("groups/{id}"));
                }
            }
        }
        Ok(groups)
    }

    pub(super) fn public_user(
        user: &Principal,
        selected: &str,
        groups: &[String],
    ) -> Result<Value, String> {
        let name = format!("users/{}", user.email);
        let mut profile = serde_json::to_value(&user.profile).map_err(|e| e.to_string())?;
        profile
            .as_object_mut()
            .unwrap()
            .remove("lastLoginWorkspace");
        let mut response = json!({"name":name,"state":if user.deleted{"DELETED"}else{"ACTIVE"},"email":user.email,"workspace":format!("workspaces/{selected}"),"profile":profile});
        if !user.name.is_empty() {
            response["title"] = json!(user.name);
        }
        if !user.phone.is_empty() {
            response["phone"] = json!(user.phone);
        }
        if !groups.is_empty() {
            response["groups"] = json!(groups);
        }
        if !user
            .mfa
            .get_field_by_name("otp_secret")
            .unwrap()
            .as_str()
            .unwrap()
            .is_empty()
        {
            response["mfaEnabled"] = json!(true);
        }
        Ok(response)
    }
}
