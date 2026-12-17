use super::*;
use crate::auth::{
    project_create::{AuditDetail, ProjectAudit},
    session_policy::{SessionPolicy, now_seconds},
    wire::bytebase::v1::{CreatePolicyRequest, UpdatePolicyRequest},
};
use std::time::Instant;

fn redact(mut policy: Value) -> Value {
    if let Some(rules) = policy
        .pointer_mut("/maskingRulePolicy/rules")
        .and_then(Value::as_array_mut)
    {
        for rule in rules {
            for key in ["md5Mask", "sha256Mask"] {
                if let Some(mask) = rule
                    .get_mut("algorithm")
                    .and_then(|a| a.get_mut(key))
                    .and_then(Value::as_object_mut)
                {
                    mask.remove("salt");
                }
            }
        }
    }
    policy
}

fn permission(k: Kind, create: bool) -> &'static str {
    match (k.store, create) {
        ("MASKING_RULE", true) => "bb.policies.createMaskingRulePolicy",
        ("MASKING_RULE", false) => "bb.policies.updateMaskingRulePolicy",
        ("MASKING_EXEMPTION", true) => "bb.policies.createMaskingExemptionPolicy",
        ("MASKING_EXEMPTION", false) => "bb.policies.updateMaskingExemptionPolicy",
        (_, true) => "bb.policies.create",
        (_, false) => "bb.policies.update",
    }
}

#[derive(Default)]
struct Patch {
    enforce: Option<bool>,
    inherit: Option<bool>,
    payload: Option<Value>,
}

impl Patch {
    async fn apply_mask(
        &mut self,
        mask: Option<&[String]>,
        k: Kind,
        policy: &Value,
        old: &Value,
        plan: &crate::auth::session_policy::Subscription,
    ) -> Result<(), ConnectError> {
        let declared = policy["type"].as_str().unwrap_or("POLICY_TYPE_UNSPECIFIED");
        let paths =
            mask.ok_or_else(|| ConnectError::invalid_argument("update_mask must be set"))?;
        for path in paths {
            match path.as_str() {
                "inherit_from_parent" => self.inherit = Some(policy["inheritFromParent"] == true),
                "enforce" => self.enforce = Some(policy["enforce"] == true),
                _ => {
                    let target = match path.as_str() {
                        "rollout_policy" => "ROLLOUT",
                        "tag_policy" => "TAG",
                        "query_data_policy" => "QUERY_DATA",
                        "review_ai_policy" => "REVIEW_AI",
                        "review_rule_policy" => "REVIEW_RULE",
                        "masking_rule_policy" => "MASKING_RULE",
                        "masking_exemption_policy" => "MASKING_EXEMPTION",
                        _ => {
                            return Err(ConnectError::invalid_argument(format!(
                                "unexpected path {path}"
                            )));
                        }
                    };
                    if target != k.store {
                        return Err(ConnectError::invalid_argument(format!(
                            "invalid path {path} for policy type {}",
                            k.store
                        )));
                    }
                    if declared != k.api {
                        return Err(ConnectError::invalid_argument(format!(
                            "policy type {declared} does not match the policy's type {}",
                            k.store
                        )));
                    }
                    self.payload = Some(validate::payload(k, policy, old, plan).await?);
                }
            }
        }
        Ok(())
    }

    async fn persist(
        self,
        db: &RequestDb,
        ws: &str,
        parent: &str,
        resource: &str,
        k: Kind,
        create: bool,
    ) -> Result<Policy, ConnectError> {
        let sql = if create {
            "INSERT INTO policy(workspace,resource_type,resource,type,enforce,inherit_from_parent,payload,updated_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7::text::jsonb,now())
             ON CONFLICT(workspace,resource_type,resource,type) DO UPDATE SET
             enforce=excluded.enforce,inherit_from_parent=excluded.inherit_from_parent,payload=excluded.payload,updated_at=excluded.updated_at
             RETURNING enforce,inherit_from_parent,payload::text"
        } else {
            "UPDATE policy SET enforce=COALESCE($5,enforce),inherit_from_parent=COALESCE($6,inherit_from_parent),
             payload=COALESCE($7::text::jsonb,payload),updated_at=now()
             WHERE workspace=$1 AND resource_type=$2 AND resource=$3 AND type=$4
             RETURNING enforce,inherit_from_parent,payload::text"
        };
        let args: crate::store::request::Parameters = vec![
            Box::new(ws.to_owned()),
            Box::new(resource.to_owned()),
            Box::new(parent.to_owned()),
            Box::new(k.store.to_owned()),
            Box::new(self.enforce),
            Box::new(self.inherit),
            Box::new(self.payload.map(|p| p.to_string())),
        ];
        let rows = db.query(sql.into(), args).await.map_err(internal)?;
        let row = rows
            .first()
            .ok_or_else(|| ConnectError::not_found("policy not found"))?;
        convert(
            k,
            resource,
            parent,
            row.get(0),
            row.get(1),
            serde_json::from_str(row.get(2)).map_err(internal)?,
        )
    }
}

impl AuthService {
    pub(in crate::auth) async fn create_policy(
        &self,
        ctx: RequestContext,
        req: CreatePolicyRequest,
    ) -> ServiceResult<Policy> {
        self.write_policy(ctx, CREATE, req.parent.clone(), json!(req), None)
            .await
    }
    pub(in crate::auth) async fn update_policy(
        &self,
        ctx: RequestContext,
        req: UpdatePolicyRequest,
    ) -> ServiceResult<Policy> {
        self.write_policy(
            ctx,
            UPDATE,
            req.policy.name.clone(),
            serde_json::to_value(&req).unwrap_or_else(|_| {
                let mut input=json!({"allowMissing":req.allow_missing,"_bytebase":"payload could not be encoded"});
                if let Some(policy)=req.policy.as_option() {input["policy"]=json!(policy)}
                input
            }),
            req.update_mask.as_option().map(|m| m.paths.as_slice()),
        )
        .await
    }
    async fn write_policy(
        &self,
        ctx: RequestContext,
        method: &'static str,
        name: String,
        mut request: Value,
        mask: Option<&[String]>,
    ) -> ServiceResult<Policy> {
        let started = Instant::now();
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, claims) = self.authenticate_access(&token).await?;
        let ws = &claims.workspace_id;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let (parent, key) = if method == CREATE {
            (name.as_str(), None)
        } else {
            name.split_once("/policies/")
                .map_or((name.as_str(), None), |(p, k)| (p, Some(k)))
        };
        if parent == "projects/-" {
            return Err(ConnectError::not_found(r#"project "-" not found"#));
        }
        let audit_parent = if parent.starts_with("projects/") {
            parent.to_owned()
        } else {
            format!("workspaces/{ws}")
        };
        let policy = &request["policy"];
        let declared = policy["type"].as_str().unwrap_or("POLICY_TYPE_UNSPECIFIED");
        let parsed = kind(key.unwrap_or(declared));
        let mut create = method == CREATE;
        let mut perm = permission(parsed.as_ref().copied().unwrap_or(KINDS[0]), create);
        let mut access = self
            .authorize_project_principal(&ctx, method, perm, &[parent.to_owned()], &user, &claims)
            .await;
        if let Err(e) = &access
            && (e.code != connectrpc::ErrorCode::PermissionDenied
                || e.message.as_deref() == Some("workspace mismatch"))
        {
            return Err(e.clone());
        }
        let mut detail = None;
        let result = async {
            if policy.is_null() {
                return Err(ConnectError::invalid_argument("policy must be set"));
            }
            let plan = SessionPolicy::new(self.pool.clone(), self.license.clone())
                .with_deadline(ctx.deadline())
                .effective(ws, now_seconds())
                .await;
            match declared {
                "DATA_QUERY" => validate::feature(&plan, "FEATURE_QUERY_POLICY", "TEAM")?,
                "REVIEW_AI" => validate::feature(&plan, "FEATURE_AI_SQL_REVIEW", "ENTERPRISE")?,
                _ => {}
            }
            if !create && key.is_none() {
                return Err(ConnectError::invalid_argument(format!(
                    "invalid request {name}"
                )));
            }
            let (resource, specific) = scope(parent)?;
            if specific.is_none() {
                return Err(ConnectError::invalid_argument(format!(
                    "resource for {resource} must be specific"
                )));
            }
            let mut k = parsed?;
            let mut old = Value::Null;
            if !create {
                let rows = db
                    .query(
                        "SELECT payload::text FROM policy WHERE workspace=$1
                         AND resource_type=$2 AND resource=$3 AND type=$4"
                            .into(),
                        vec![
                            Box::new(ws.clone()),
                            Box::new(resource.to_owned()),
                            Box::new(parent.to_owned()),
                            Box::new(k.store.to_owned()),
                        ],
                    )
                    .await
                    .map_err(internal)?;
                if let Some(row) = rows.first() {
                    old = serde_json::from_str(row.get(0)).map_err(internal)?
                } else if request["allowMissing"] == true {
                    create = true;
                    k = kind(declared)?;
                    perm = permission(k, true);
                    access = self
                        .authorize_project_principal(
                            &ctx,
                            method,
                            perm,
                            &[parent.to_owned()],
                            &user,
                            &claims,
                        )
                        .await;
                } else {
                    return Err(ConnectError::not_found(format!(
                        "policy {name:?} not found"
                    )));
                }
            }
            let inherit = policy["inheritFromParent"] == true;
            let mut patch = Patch::default();
            if create {
                if !k.scopes.contains(&resource) {
                    return Err(ConnectError::invalid_argument(format!(
                        "policy {} is not allowed in resource {resource}",
                        k.store
                    )));
                }
                patch.payload = Some(validate::payload(k, policy, &old, &plan).await?);
                patch.inherit = Some(inherit);
                patch.enforce = Some(true);
            }
            if let Err(error) = access {
                if error.code != connectrpc::ErrorCode::PermissionDenied {
                    return Err(error);
                }
                detail = Some(AuditDetail::PolicyDenial(perm));
                return Err(permissions::denied_detail(
                    ConnectError::permission_denied(format!(
                        "user does not have permission {perm:?}"
                    )),
                    method,
                    &[perm],
                    &[],
                ));
            }
            if !create {
                patch.apply_mask(mask, k, policy, &old, &plan).await?;
            }
            patch.persist(&db, ws, parent, resource, k, create).await
        }
        .await;
        if result.as_ref().is_err_and(|e| {
            e.code == connectrpc::ErrorCode::Internal
                && e.message.as_deref() == Some("internal error")
        }) {
            return result.map(Response::new);
        }
        if let Some(marker) = request.get("_bytebase") {
            request = json!({"_bytebase":marker});
        } else if let Some(p) = request.get_mut("policy") {
            *p = redact(p.take())
        }
        let audited = result
            .as_ref()
            .map(|p| redact(json!(p)))
            .map_err(Clone::clone);
        ProjectAudit {
            started,
            method,
            parent: audit_parent,
            resource: name,
            request,
        }
        .write_with_data(self, &ctx, &user, claims, &audited, detail)
        .await;
        result.map(Response::new)
    }
}
