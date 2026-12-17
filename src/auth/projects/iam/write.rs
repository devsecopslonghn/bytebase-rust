use super::{
    AuthService, ConnectError, IamPolicy, RequestContext, RequestDb, Response, ServiceResult,
    Value, convert, expression, json, member, ordered,
};
use crate::auth::{
    iam_condition,
    permissions::ROLES,
    principal::{PrincipalKind, PrincipalResolver},
    project_create::ProjectAudit,
    projects::SET_IAM_PATH,
    session_policy::{SessionPolicy, duration, now_seconds},
    wire::bytebase::v1::{SetIamPolicyRequest, State},
};
use crate::store::project_policy::{self, Replacement};
use bytebase_cel::{
    Timestamp,
    time::{format_timestamp, parse_timestamp},
};
use std::{collections::HashSet, time::Instant};

impl AuthService {
    pub(in crate::auth) async fn set_iam(
        &self,
        ctx: RequestContext,
        req: SetIamPolicyRequest,
        workspace: bool,
    ) -> ServiceResult<IamPolicy> {
        let started = Instant::now();
        let name = req.resource.clone();
        let (method, permission) = if workspace {
            (
                crate::auth::workspace::SET_IAM,
                "bb.workspaces.setIamPolicy",
            )
        } else {
            (SET_IAM_PATH, "bb.projects.setIamPolicy")
        };
        let access = self
            .authorize_projects(&ctx, method, permission, std::slice::from_ref(&name))
            .await?;
        let ws = &access.claims.workspace_id;
        let parent = access
            .rows
            .first()
            .map(|r| format!("projects/{}", r.id))
            .unwrap_or_else(|| format!("workspaces/{ws}"));
        let mut data = None;
        let outcome = match self
            .replace_iam(&ctx, ws, access.rows, &req, workspace)
            .await
        {
            Ok((policy, delta)) => {
                data = Some(delta);
                Ok(policy)
            }
            Err(e) => Err(e),
        };
        ProjectAudit {
            started,
            method,
            parent,
            resource: name,
            request: json!(req),
        }
        .write_with_data(
            self,
            &ctx,
            &access.user,
            access.claims,
            &outcome,
            data.map(crate::auth::project_create::AuditDetail::ServiceData),
        )
        .await;
        outcome.map(Response::new)
    }
    async fn replace_iam(
        &self,
        ctx: &RequestContext,
        ws: &str,
        rows: Vec<crate::store::projects::Project>,
        req: &SetIamPolicyRequest,
        workspace: bool,
    ) -> Result<(IamPolicy, Value), ConnectError> {
        let name = if workspace {
            let target = format!("workspaces/{ws}");
            if !req.resource.is_empty() && req.resource != "workspaces/-" && req.resource != target
            {
                return Err(ConnectError::invalid_argument(format!(
                    "resource {:?} is not the workspace this request is authenticated to",
                    req.resource
                )));
            }
            target
        } else {
            let name = &req.resource;
            let projects = ordered(rows, vec![name.clone()])?;
            if projects[0].state == State::DELETED {
                return Err(ConnectError::not_found(format!(
                    "project {name:?} has been deleted"
                )));
            }
            name.clone()
        };
        let policy = req
            .policy
            .as_option()
            .ok_or_else(|| ConnectError::invalid_argument("IAM Policy is required"))?;
        let expected = match (req.etag.as_str(), policy.etag.as_str()) {
            ("", p) => p,
            (r, p) if !p.is_empty() && r != p => {
                return Err(ConnectError::invalid_argument(format!(
                    "request etag {r:?} and policy etag {p:?} disagree"
                )));
            }
            (r, _) => r,
        };
        if policy.bindings.is_empty() {
            return Err(ConnectError::invalid_argument("IAM Binding is empty"));
        }
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let profile = SessionPolicy::new(self.pool.clone(), self.license.clone())
            .with_deadline(ctx.deadline())
            .optional_setting(
                ws,
                "WORKSPACE_PROFILE",
                "bytebase.store.WorkspaceProfileSetting",
            )
            .await
            .map_err(|_| ConnectError::internal("failed to get workspace profile setting"))?;
        let maximum = profile
            .filter(|p| p.has_field_by_name("maximum_role_expiration"))
            .map(|p| duration(&p, "maximum_role_expiration").1);
        let roles: HashSet<String> = db
            .query(
                "SELECT resource_id FROM role WHERE workspace=$1".into(),
                vec![Box::new(ws.to_string())],
            )
            .await
            .map_err(|e| ConnectError::internal(format!("failed to list roles: {e}")))?
            .iter()
            .map(|r| r.get(0))
            .collect();
        let payload = store_policy(policy)?;
        let saas = self.saas;
        let check = payload.clone();
        let seats = if workspace {
            let resolver = PrincipalResolver::new(self.pool.clone());
            if !has_admin(&resolver, ws, saas, &payload, None).await? {
                return Err(ConnectError::invalid_argument(
                    "workspace must have at least one admin",
                ));
            }
            let plan = SessionPolicy::new(self.pool.clone(), self.license.clone())
                .with_deadline(ctx.deadline())
                .effective(ws, now_seconds())
                .await;
            let client = self
                .pool
                .get()
                .await
                .map_err(|e| ConnectError::internal(e.to_string()))?;
            let count = PrincipalResolver::count_policy_users(&**client, ws, saas, &payload)
                .await
                .map_err(|e| {
                    ConnectError::internal(format!("failed to count users in IAM policy: {e}"))
                })?;
            (count > plan.user_limit()).then_some((ws.to_string(), count, plan.user_limit()))
        } else {
            None
        };
        let result = project_policy::replace(
            &db,
            ws.to_string(),
            name,
            expected.into(),
            payload.clone(),
            move |previous, tx| {
                Box::pin(async move {
                    let old = previous.clone();
                    let response = super::on_cel_stack(move || {
                        validate(&old, &check, &roles, saas, maximum)?;
                        convert(check, String::new())
                    })
                    .await?;
                    if let Some((ws, count, limit)) = seats {
                        let replaced =
                            PrincipalResolver::count_policy_users(tx, &ws, saas, &previous)
                                .await
                                .map_err(|e| {
                                    ConnectError::internal(format!(
                                        "failed to count users in current IAM policy: {e}"
                                    ))
                                })?;
                        if count > replaced {
                            return Err(ConnectError::resource_exhausted(format!(
                                "workspace has {count} users, exceeding the limit of {limit}"
                            )));
                        }
                    }
                    Ok(response)
                })
            },
        )
        .await
        .map_err(|e| ConnectError::internal(e.to_string()))?;
        match result {
            Replacement::Stale => Err(ConnectError::aborted(if workspace {
                "there is concurrent update to the workspace iam policy, please refresh and try again"
            } else {
                "there is concurrent update to the project iam policy, please refresh and try again"
            })),
            Replacement::Invalid(e) => Err(e),
            Replacement::Committed {
                previous,
                etag,
                mut prepared,
            } => {
                prepared.etag = etag;
                let delta = deltas(&previous, &payload);
                if workspace {
                    self.queue_workspace_invites(ws, previous, &delta);
                }
                Ok((prepared, delta))
            }
        }
    }
}

fn store_member(name: &str) -> Result<String, ConnectError> {
    if name == "allUsers" {
        return Ok(name.into());
    }
    for (prefix, kind) in [
        ("serviceAccount:", "serviceAccounts"),
        ("workloadIdentity:", "workloadIdentities"),
        ("user:", "users"),
        ("group:", "groups"),
    ] {
        if let Some(email) = name.strip_prefix(prefix) {
            return Ok(format!("{kind}/{email}"));
        }
    }
    Err(ConnectError::internal(format!(
        "failed to convert iam member with error: invalid_argument: unsupported member {name}"
    )))
}
fn store_policy(policy: &IamPolicy) -> Result<Value, ConnectError> {
    let mut bindings = vec![];
    for binding in &policy.bindings {
        let mut seen = HashSet::new();
        let members = binding
            .members
            .iter()
            .filter(|m| seen.insert(*m))
            .map(|m| store_member(m))
            .collect::<Result<Vec<_>, _>>()?;
        if members.is_empty() {
            continue;
        }
        let condition = binding
            .condition
            .as_option()
            .map(|c| json!(c))
            .unwrap_or_else(|| json!({}));
        bindings.push(json!({"role":binding.role,"members":members,"condition":condition}));
    }
    Ok(if bindings.is_empty() {
        json!({})
    } else {
        json!({"bindings":bindings})
    })
}

fn rows(policy: &Value) -> impl Iterator<Item = &Value> {
    policy["bindings"].as_array().into_iter().flatten()
}
fn members(binding: &Value) -> impl Iterator<Item = &str> {
    binding["members"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
}
fn key(binding: &Value) -> [&str; 4] {
    let c = &binding["condition"];
    [
        &binding["role"],
        &c["title"],
        &c["description"],
        &c["expression"],
    ]
    .map(|v| v.as_str().unwrap_or_default())
}
fn validate(
    previous: &Value,
    policy: &Value,
    roles: &HashSet<String>,
    saas: bool,
    maximum: Option<i64>,
) -> Result<(), ConnectError> {
    let stored: HashSet<_> = rows(previous)
        .flat_map(|b| members(b).map(move |m| (key(b), member(m))))
        .collect();
    let mut gaining = vec![];
    for b in rows(policy) {
        let mut added = false;
        for m in members(b) {
            if stored.contains(&(key(b), member(m))) {
                continue;
            }
            if saas && m == "allUsers" {
                return Err(ConnectError::invalid_argument(
                    "allUsers is not allowed in workspace IAM policy in SaaS mode, add members explicitly",
                ));
            }
            added = true;
        }
        if added {
            gaining.push(b)
        }
    }
    for b in gaining {
        let [role, _, _, expr] = key(b);
        if role.is_empty() {
            return Err(ConnectError::invalid_argument(
                "IAM Binding role is required",
            ));
        }
        if !role
            .strip_prefix("roles/")
            .is_some_and(|r| ROLES.contains_key(r) || roles.contains(r))
        {
            return Err(ConnectError::invalid_argument(format!(
                "IAM Binding role {role} does not exist"
            )));
        }
        if !expr.is_empty() {
            iam_condition::validate(expr).map_err(ConnectError::invalid_argument)?
        }
        if role != "roles/projectOwner"
            && let Some(limit) = maximum
        {
            validate_expiration(expr, limit).map_err(|e| {
                ConnectError::invalid_argument(format!(
                    "failed to validate expiration for binding {role}: {e}"
                ))
            })?;
        }
    }
    Ok(())
}
pub(in crate::auth) fn validate_expiration(expr: &str, limit: i64) -> Result<(), String> {
    if !expr.contains("request.time") {
        return Err("request.time is required".into());
    }
    expression::parse(expr).and_then(|tree| expiration(&tree, limit))
}

fn expiration(tree: &Value, limit: i64) -> Result<(), String> {
    let call = &tree["callExpr"];
    let args = &call["args"];
    match call["function"].as_str() {
        Some("_&&_" | "_||_") => {
            for a in args.as_array().into_iter().flatten() {
                expiration(a, limit)?
            }
        }
        Some("_<_") => {
            let mut value = "";
            for a in args.as_array().into_iter().flatten() {
                if let Some(field) = a["selectExpr"]["field"].as_str() {
                    let base = a["selectExpr"]["operand"]["identExpr"]["name"]
                        .as_str()
                        .unwrap_or_default();
                    if base != "request" || field != "time" {
                        return Err(format!("unexpected variable {base}.{field}"));
                    }
                }
                if let Some(f) = a["callExpr"]["function"].as_str() {
                    if f != "timestamp" {
                        return Err(format!("unexpected function {f}"));
                    }
                    value = a["callExpr"]["args"][0]["constExpr"]["stringValue"]
                        .as_str()
                        .ok_or("expected timestamp string")?;
                }
            }
            let t = parse_timestamp(value)?;
            let max = now_seconds() + limit as f64 / 1e9;
            if t.seconds as f64 + t.nanos as f64 / 1e9 > max {
                let display = |t: &Timestamp| {
                    format_timestamp(t)
                        .chars()
                        .take(19)
                        .collect::<String>()
                        .replace('T', " ")
                };
                return Err(format!(
                    "time {} exceeds maximum role expiration {}",
                    display(&t),
                    display(&Timestamp::from_seconds(max as i64))
                ));
            }
        }
        _ => {}
    }
    Ok(())
}

fn grants(policy: &Value) -> Vec<(&str, &str, &Value)> {
    rows(policy)
        .filter(|b| b["condition"].is_object())
        .flat_map(|b| members(b).map(move |m| (key(b)[0], m, &b["condition"])))
        .collect()
}
fn deltas(previous: &Value, policy: &Value) -> Value {
    let old = grants(previous);
    let new = grants(policy);
    let mut changes = vec![];
    for (action, from, to) in [("ADD", &new, &old), ("REMOVE", &old, &new)] {
        let present: HashSet<_> = to.iter().collect();
        let mut seen = HashSet::new();
        for grant @ (role, user, condition) in from {
            if !present.contains(grant) && seen.insert(grant) {
                changes
                    .push(json!({"action":action,"role":role,"member":user,"condition":condition}));
            }
        }
    }
    let delta = if changes.is_empty() {
        json!({})
    } else {
        json!({"bindingDeltas":changes})
    };
    json!({"@type":"type.googleapis.com/bytebase.v1.AuditData","policyDelta":delta})
}

pub(in crate::auth) async fn has_admin(
    resolver: &PrincipalResolver,
    ws: &str,
    saas: bool,
    policy: &Value,
    exclude: Option<&str>,
) -> Result<bool, ConnectError> {
    for binding in rows(policy).filter(|b| b["role"] == "roles/workspaceAdmin") {
        let expr = binding["condition"]["expression"]
            .as_str()
            .unwrap_or_default();
        if !iam_condition::evaluate(expr, std::time::SystemTime::now()).unwrap_or(false) {
            continue;
        }
        for member in members(binding) {
            if member == "allUsers" && !saas {
                let client = resolver
                    .pool
                    .get()
                    .await
                    .map_err(|e| ConnectError::internal(e.to_string()))?;
                let row = client
                    .query_one(
                        "SELECT EXISTS (SELECT FROM principal WHERE deleted=FALSE AND email<>$1)",
                        &[&exclude.unwrap_or_default()],
                    )
                    .await
                    .map_err(|e| ConnectError::internal(e.to_string()))?;
                return Ok(row.get(0));
            }
            let group;
            let names = if member.starts_with("groups/") {
                group = resolver.group_members(ws, member).await.unwrap_or_default();
                group.iter().map(String::as_str).collect()
            } else {
                vec![member]
            };
            for name in names {
                if let Some(email) = name.strip_prefix("users/")
                    && Some(email) != exclude
                    && let Ok(Some(account)) = resolver.account(email).await
                    && account.kind == PrincipalKind::EndUser
                    && !account.deleted
                    && account.email == email
                {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}
