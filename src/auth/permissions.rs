//! Workspace-level IAM. Membership alone is insufficient for protected methods.
use super::{
    iam_condition,
    principal::{Principal, PrincipalKind, PrincipalResolver, ResolveError},
    validation::POOL,
};
use crate::store::metadata_json;
use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use connectrpc::{ConnectError, ErrorDetail};
use prost_reflect::{DynamicMessage, prost::Message};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    sync::LazyLock,
    time::SystemTime,
};

pub(super) static ROLES: LazyLock<HashMap<String, HashSet<String>>> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../resources/roles.json"))
        .expect("pinned role permissions")
});

impl PrincipalResolver {
    async fn grants(&self, ws: &str, role: &str, permission: &str) -> Result<bool, ResolveError> {
        let id = role.strip_prefix("roles/").unwrap_or(role);
        if let Some(perms) = ROLES.get(id) {
            return Ok(perms.contains(permission));
        }
        let Some(row) = self
            .pool
            .get()
            .await?
            .query_opt(
                "SELECT permissions::text FROM role WHERE workspace=$1 AND resource_id=$2",
                &[&ws, &id],
            )
            .await?
        else {
            return Ok(false);
        };
        let perms = metadata_json::decode("bytebase.store.RolePermissions", row.try_get(0)?)?;
        let value = serde_json::to_value(perms)?;
        Ok(value["permissions"]
            .as_array()
            .is_some_and(|v| v.iter().any(|p| p == permission)))
    }

    pub(super) async fn check_workspace_permission(
        &self,
        ws: &str,
        user: &Principal,
        saas: bool,
        permission: &str,
    ) -> Result<bool, ResolveError> {
        let policy = self.iam_policy(ws).await?;
        Ok(self
            .policy_grants(ws, user, saas, permission, &policy, false)
            .await)
    }

    /// Call only for projects returned by a workspace-scoped metadata read.
    pub(super) async fn project_grants(
        &self,
        ws: &str,
        user: &Principal,
        permission: &str,
        projects: &[crate::store::projects::Project],
    ) -> Result<HashSet<String>, ResolveError> {
        let mut allowed = HashSet::new();
        if projects.is_empty() {
            return Ok(allowed);
        }
        let resources: Vec<_> = projects
            .iter()
            .map(|p| format!("projects/{}", p.id))
            .collect();
        let sql="SELECT resource,payload::text FROM policy
                 WHERE workspace=$1 AND resource_type='PROJECT' AND resource=ANY($2) AND type='IAM'";
        let rows = self
            .pool
            .get()
            .await?
            .query(sql, &[&ws, &resources])
            .await?;
        for row in rows {
            let resource: &str = row.try_get(0)?;
            let policy = metadata_json::decode("bytebase.store.IamPolicy", row.try_get(1)?)?;
            // Project allUsers includes all authenticated workspace members, also on SaaS.
            if self
                .policy_grants(
                    ws,
                    user,
                    false,
                    permission,
                    &serde_json::to_value(policy)?,
                    false,
                )
                .await
            {
                allowed.insert(
                    resource
                        .strip_prefix("projects/")
                        .expect("queried project resource")
                        .to_owned(),
                );
            }
        }
        Ok(allowed)
    }

    pub(super) async fn project_wide_permission(
        &self,
        ws: &str,
        user: &Principal,
        saas: bool,
        permission: &str,
        project: Option<&str>,
    ) -> Result<bool, ResolveError> {
        let policy = self.iam_policy(ws).await?;
        if self
            .policy_grants(ws, user, saas, permission, &policy, true)
            .await
        {
            return Ok(true);
        }
        let Some(id) = project else { return Ok(false) };
        let sql = "SELECT payload::text FROM policy WHERE workspace=$1 AND resource_type='PROJECT' AND resource=$2 AND type='IAM'";
        let Some(row) = self
            .pool
            .get()
            .await?
            .query_opt(sql, &[&ws, &format!("projects/{id}")])
            .await?
        else {
            return Ok(false);
        };
        let policy = metadata_json::decode("bytebase.store.IamPolicy", row.try_get(0)?)?;
        Ok(self
            .policy_grants(
                ws,
                user,
                false,
                permission,
                &serde_json::to_value(policy)?,
                true,
            )
            .await)
    }

    async fn policy_grants(
        &self,
        ws: &str,
        user: &Principal,
        skip_all_users: bool,
        permission: &str,
        policy: &Value,
        wide: bool,
    ) -> bool {
        let prefix = match user.kind {
            PrincipalKind::EndUser => "users",
            PrincipalKind::ServiceAccount => "serviceAccounts",
            PrincipalKind::WorkloadIdentity => "workloadIdentities",
        };
        let member = format!("{prefix}/{}", user.email);

        for binding in policy["bindings"].as_array().into_iter().flatten() {
            let role = binding["role"].as_str().unwrap_or_default();
            let condition = binding["condition"]["expression"]
                .as_str()
                .unwrap_or_default();
            if !iam_condition::evaluate_binding(condition, SystemTime::now(), wide).unwrap_or(false)
                || !self.grants(ws, role, permission).await.unwrap_or(false)
            {
                continue;
            }
            if self
                .binding_matches(ws, &member, skip_all_users, binding)
                .await
            {
                return true;
            }
        }
        false
    }
    pub(super) async fn has_active_binding(&self, ws: &str, member: &str, policy: &Value) -> bool {
        for binding in policy["bindings"].as_array().into_iter().flatten() {
            let condition = binding["condition"]["expression"]
                .as_str()
                .unwrap_or_default();
            if iam_condition::evaluate(condition, SystemTime::now()).unwrap_or(false)
                && self.binding_matches(ws, member, false, binding).await
            {
                return true;
            }
        }
        false
    }
    pub(super) async fn approval_roles(
        &self,
        ws: &str,
        member: &str,
        policy: &Value,
    ) -> HashSet<String> {
        let mut result = HashSet::new();
        for binding in policy["bindings"].as_array().into_iter().flatten() {
            let condition = binding["condition"]["expression"]
                .as_str()
                .unwrap_or_default();
            if let Some(role) = binding["role"].as_str()
                && iam_condition::evaluate(condition, SystemTime::now()).unwrap_or(false)
                && self.binding_matches(ws, member, false, binding).await
            {
                result.insert(role.to_owned());
            }
        }
        result
    }

    async fn binding_matches(
        &self,
        ws: &str,
        member: &str,
        skip_all_users: bool,
        binding: &Value,
    ) -> bool {
        for name in binding["members"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            if name == member
                || (!skip_all_users && name == "allUsers")
                || (name.starts_with("groups/")
                    && self
                        .group_members(ws, name)
                        .await
                        .is_ok_and(|members| members.iter().any(|m| m == member)))
            {
                return true;
            }
        }
        false
    }
}

pub(super) fn denied(method: &str, permission: &str) -> ConnectError {
    denied_resources(method, permission, &[])
}

pub(super) fn denied_resources(
    method: &str,
    permission: &str,
    resources: &[String],
) -> ConnectError {
    let names = resources.join(" ");
    let error = ConnectError::permission_denied(format!(
        "permission denied for method {method:?}, user does not have permission {permission:?}, extra [{names}]"
    ));
    denied_detail(error, method, &[permission], resources)
}

pub(super) fn denied_detail(
    error: ConnectError,
    method: &str,
    permissions: &[&str],
    resources: &[String],
) -> ConnectError {
    let name = "bytebase.v1.PermissionDeniedDetail";
    let mut debug = json!({"method":method,"requiredPermissions":permissions});
    if !resources.is_empty() {
        debug["resources"] = json!(resources);
    }
    let Ok(detail) = DynamicMessage::deserialize(POOL.get_message_by_name(name).unwrap(), &debug)
    else {
        return error;
    };
    error.with_detail(ErrorDetail {
        type_url: name.into(),
        value: Some(STANDARD_NO_PAD.encode(detail.encode_to_vec())),
        debug: Some(debug),
    })
}
