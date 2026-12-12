pub(super) const GET: &str = "/bytebase.v1.OrgPolicyService/GetPolicy";
pub(super) const LIST: &str = "/bytebase.v1.OrgPolicyService/ListPolicies";
use super::{
    headers, permissions,
    projects::resource_ids,
    service::AuthService,
    wire::bytebase::v1::{GetPolicyRequest, ListPoliciesRequest, ListPoliciesResponse, Policy},
};
use crate::store::request::RequestDb;
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::{Value, json};

#[derive(Clone, Copy)]
struct Kind {
    store: &'static str,
    api: &'static str,
    field: &'static str,
    scopes: &'static [&'static str],
}
const KINDS: [Kind; 7] = [
    Kind {
        store: "TAG",
        api: "TAG",
        field: "tagPolicy",
        scopes: &["ENVIRONMENT", "PROJECT"],
    },
    Kind {
        store: "ROLLOUT",
        api: "ROLLOUT_POLICY",
        field: "rolloutPolicy",
        scopes: &["ENVIRONMENT"],
    },
    Kind {
        store: "QUERY_DATA",
        api: "DATA_QUERY",
        field: "queryDataPolicy",
        scopes: &["WORKSPACE", "PROJECT"],
    },
    Kind {
        store: "REVIEW_RULE",
        api: "REVIEW_RULE",
        field: "reviewRulePolicy",
        scopes: &["WORKSPACE", "PROJECT"],
    },
    Kind {
        store: "REVIEW_AI",
        api: "REVIEW_AI",
        field: "reviewAiPolicy",
        scopes: &["WORKSPACE", "PROJECT"],
    },
    Kind {
        store: "MASKING_RULE",
        api: "MASKING_RULE",
        field: "maskingRulePolicy",
        scopes: &["WORKSPACE"],
    },
    Kind {
        store: "MASKING_EXEMPTION",
        api: "MASKING_EXEMPTION",
        field: "maskingExemptionPolicy",
        scopes: &["PROJECT"],
    },
];

fn kind(name: &str) -> Result<Kind, ConnectError> {
    let name = if name.eq_ignore_ascii_case("POLICY_TYPE_UNSPECIFIED") {
        "POLICY_TYPE_UNSPECIFIED"
    } else {
        name
    };
    KINDS
        .iter()
        .find(|k| k.api.eq_ignore_ascii_case(name))
        .copied()
        .ok_or_else(|| ConnectError::invalid_argument(format!("invalid policy type {name}")))
}
fn scope(parent: &str) -> Result<(&'static str, Option<&str>), ConnectError> {
    let (prefix, resource) = match parent.split('/').next().unwrap_or("") {
        "workspaces" => ("workspaces", "WORKSPACE"),
        "projects" => ("projects", "PROJECT"),
        "environments" => ("environments", "ENVIRONMENT"),
        "" => {
            return Err(ConnectError::invalid_argument(
                "invalid_argument: policy parent resource name must not be empty",
            ));
        }
        _ => {
            return Err(ConnectError::invalid_argument(format!(
                "unknown request name {parent}"
            )));
        }
    };
    let [id] = resource_ids(parent, [prefix])?;
    Ok((
        resource,
        (id != "-" || resource == "WORKSPACE").then_some(parent),
    ))
}
fn internal(e: impl std::fmt::Display) -> ConnectError {
    ConnectError::internal(e.to_string())
}

fn convert(
    kind: Kind,
    scope: &str,
    parent: &str,
    enforce: bool,
    inherit: bool,
    mut payload: Value,
) -> Result<Policy, ConnectError> {
    if !kind.scopes.contains(&scope) {
        return Err(ConnectError::invalid_argument(format!(
            "invalid_argument: policy {} is not allowed in resource {scope}",
            kind.store
        )));
    }
    if kind.store == "QUERY_DATA"
        && let Some(obj) = payload.as_object_mut()
    {
        obj.remove("disableExport");
        obj.remove("disable_export");
    }
    if kind.store == "MASKING_EXEMPTION"
        && let Some(entries) = payload["exemptions"].as_array_mut()
    {
        entries.retain_mut(|item| {
            let Some(members) = item["members"].as_array_mut() else {
                return false;
            };
            members.retain_mut(|v| {
                let Some(name) = v.as_str().filter(|s| !s.is_empty()) else {
                    return false;
                };
                *v = json!(super::projects::iam::member(name));
                true
            });
            !members.is_empty()
        })
    }
    let name = format!("{parent}/policies/{}", kind.api.to_ascii_lowercase());
    serde_json::from_value(json!({"name":name,"type":kind.api,"resourceType":scope,"enforce":enforce,"inheritFromParent":inherit,(kind.field):payload})).map_err(internal)
}

async fn fetch(
    db: &RequestDb,
    ws: &str,
    scope: &str,
    parent: Option<&str>,
    filter: Option<Kind>,
    show_all: bool,
    single: bool,
) -> Result<Vec<Policy>, ConnectError> {
    let sql = "SELECT resource,type,enforce,inherit_from_parent,payload::text FROM policy WHERE workspace=$1 AND resource_type=$2 AND ($3::text IS NULL OR resource=$3) AND ($4::text IS NULL OR type=$4) AND ($5 OR enforce) ORDER BY resource,type";
    let rows = db
        .query(
            sql.into(),
            vec![
                Box::new(ws.to_owned()),
                Box::new(scope.to_owned()),
                Box::new(parent.map(str::to_owned)),
                Box::new(filter.map(|k| k.store.to_owned())),
                Box::new(show_all),
            ],
        )
        .await
        .map_err(internal)?;
    let mut policies = vec![];
    for row in rows {
        let Some(k) = KINDS.iter().find(|k| k.store == row.get::<_, &str>(1)) else {
            continue;
        };
        if !single && !k.scopes.contains(&scope) {
            continue;
        }
        let payload = serde_json::from_str(row.get(4)).map_err(internal)?;
        policies.push(convert(
            *k,
            scope,
            row.get(0),
            row.get(2),
            row.get(3),
            payload,
        )?);
    }
    Ok(policies)
}
impl AuthService {
    pub(super) async fn list_policies(
        &self,
        ctx: RequestContext,
        req: ListPoliciesRequest,
    ) -> ServiceResult<ListPoliciesResponse> {
        let access = self
            .authorize_projects(
                &ctx,
                LIST,
                "bb.policies.list",
                std::slice::from_ref(&req.parent),
            )
            .await?;
        let (resource, parent) = scope(&req.parent)?;
        let filter = req
            .policy_type
            .map(|t| match t.as_known() {
                Some(value) => kind(buffa::Enumeration::proto_name(&value)),
                None => Err(ConnectError::invalid_argument(format!(
                    "invalid policy type {}",
                    t.to_i32()
                ))),
            })
            .transpose()?;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let policies = fetch(
            &db,
            &access.claims.workspace_id,
            resource,
            parent,
            filter,
            req.show_deleted,
            false,
        )
        .await?;
        Ok(Response::new(ListPoliciesResponse {
            policies,
            ..Default::default()
        }))
    }
    pub(super) async fn get_policy(
        &self,
        ctx: RequestContext,
        req: GetPolicyRequest,
    ) -> ServiceResult<Policy> {
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, claims) = self.authenticate_access(&token).await?;
        let (parent, key) = req.name.split_once("/policies/").ok_or_else(|| {
            ConnectError::invalid_argument(format!("invalid request {}", req.name))
        })?;
        let (resource, one) = scope(parent)?;
        if parent == "projects/-" {
            return Err(ConnectError::not_found(r#"project "-" not found"#));
        }
        if one.is_none() {
            return Err(ConnectError::invalid_argument(format!(
                "resource for {resource} must be specific"
            )));
        }
        let k = kind(key)?;
        let permission = match k.store {
            "MASKING_RULE" => "bb.policies.getMaskingRulePolicy",
            "MASKING_EXEMPTION" => "bb.policies.getMaskingExemptionPolicy",
            _ => "bb.policies.get",
        };
        let ws = claims.workspace_id.clone();
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        if let Err(e) = self
            .authorize_project_principal(
                &ctx,
                GET,
                permission,
                &[parent.to_owned()],
                &user,
                &claims,
            )
            .await
        {
            if e.code != connectrpc::ErrorCode::PermissionDenied
                || e.message.as_deref() == Some("workspace mismatch")
            {
                return Err(e);
            }
            // GetPolicy reports missing records before custom IAM denial. Query
            // existence only so a denied principal never loads the stored payload.
            if k.store != "ROLLOUT" && !(k.store == "REVIEW_RULE" && resource == "WORKSPACE") {
                let sql = "SELECT 1 FROM policy WHERE workspace=$1 AND resource_type=$2 AND resource=$3 AND type=$4";
                let rows = db
                    .query(
                        sql.into(),
                        vec![
                            Box::new(ws),
                            Box::new(resource.to_owned()),
                            Box::new(parent.to_owned()),
                            Box::new(k.store.to_owned()),
                        ],
                    )
                    .await
                    .map_err(internal)?;
                if rows.is_empty() {
                    return Err(ConnectError::not_found(format!(
                        "cannot found the policy {}",
                        req.name
                    )));
                }
            }
            return Err(permissions::denied_detail(
                ConnectError::permission_denied(format!(
                    "user does not have permission {permission:?}"
                )),
                GET,
                &[permission],
                &[],
            ));
        }
        let policy = fetch(&db, &ws, resource, one, Some(k), true, true)
            .await?
            .pop();
        let policy = if let Some(p) = policy {
            p
        } else {
            let payload = match k.store {
                "ROLLOUT" => json!({}),
                "REVIEW_RULE" if resource == "WORKSPACE" => {
                    json!({"rules":["SYNTAX","WALK_THROUGH","ONLINE_MIGRATION","PRIOR_BACKUP","REQUIRE_IS_NULL","REQUIRE_WHERE","DISALLOW_DROP_OBJECT","DISALLOW_TRUNCATE","DISALLOW_DROP_CONSTRAINT","DISALLOW_RENAME","REQUIRE_PRIMARY_KEY"]})
                }
                _ => {
                    return Err(ConnectError::not_found(format!(
                        "cannot found the policy {}",
                        req.name
                    )));
                }
            };
            convert(k, resource, parent, true, false, payload)?
        };
        Ok(Response::new(policy))
    }
}

pub(super) const DELETE: &str = "/bytebase.v1.OrgPolicyService/DeletePolicy";

impl AuthService {
    pub(super) async fn delete_policy(
        &self,
        ctx: RequestContext,
        req: super::wire::bytebase::v1::DeletePolicyRequest,
    ) -> ServiceResult<buffa_types::google::protobuf::Empty> {
        use super::project_create::{AuditDetail, ProjectAudit};
        use buffa_types::google::protobuf::Empty;
        let started = std::time::Instant::now();
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, claims) = self.authenticate_access(&token).await?;
        let ws = &claims.workspace_id;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let parent = req
            .name
            .split_once("/policies/")
            .map_or(req.name.as_str(), |(name, _)| name);
        let audit_parent = if parent.starts_with("projects/") {
            parent.to_owned()
        } else {
            format!("workspaces/{ws}")
        };
        if parent == "projects/-" {
            return Err(ConnectError::not_found(r#"project "-" not found"#));
        }
        let key = req.name.split_once("/policies/").map(|(_, key)| key);
        let parsed = key.map(kind).transpose();
        let permission = match parsed.as_ref().ok().and_then(|k| *k).map(|k| k.store) {
            Some("MASKING_RULE") => "bb.policies.deleteMaskingRulePolicy",
            Some("MASKING_EXEMPTION") => "bb.policies.deleteMaskingExemptionPolicy",
            _ => "bb.policies.delete",
        };
        let access = self
            .authorize_project_principal(
                &ctx,
                DELETE,
                permission,
                &[parent.to_owned()],
                &user,
                &claims,
            )
            .await;
        if let Err(e) = &access
            && (e.code != connectrpc::ErrorCode::PermissionDenied
                || e.message.as_deref() == Some("workspace mismatch"))
        {
            return Err(e.clone());
        }
        let mut detail = None;
        let result = async {
            let k = parsed?.ok_or_else(|| {
                ConnectError::invalid_argument(format!("invalid request {}", req.name))
            })?;
            let (resource, specific) = scope(parent)?;
            if specific.is_none() {
                return Err(ConnectError::invalid_argument(format!(
                    "resource for {resource} must be specific"
                )));
            }
            let args: crate::store::request::Parameters = vec![
                Box::new(ws.clone()),
                Box::new(resource.to_owned()),
                Box::new(parent.to_owned()),
                Box::new(k.store.to_owned()),
            ];
            let condition = "workspace=$1 AND resource_type=$2 AND resource=$3 AND type=$4";
            let absent = || ConnectError::not_found(format!("policy {:?} not found", req.name));
            if access.is_err() {
                if db
                    .query(format!("SELECT 1 FROM policy WHERE {condition}"), args)
                    .await
                    .map_err(internal)?
                    .is_empty()
                {
                    return Err(absent());
                }
                detail = Some(AuditDetail::PolicyDenial(permission));
                return Err(permissions::denied_detail(
                    ConnectError::permission_denied(format!(
                        "user does not have permission {permission:?}"
                    )),
                    DELETE,
                    &[permission],
                    &[],
                ));
            }
            if db
                .query(
                    format!("DELETE FROM policy WHERE {condition} RETURNING 1"),
                    args,
                )
                .await
                .map_err(internal)?
                .is_empty()
            {
                return Err(absent());
            }
            Ok(Empty::default())
        }
        .await;
        ProjectAudit {
            started,
            method: DELETE,
            parent: audit_parent,
            resource: req.name.clone(),
            request: json!(req),
        }
        .write_with_data(self, &ctx, &user, claims, &result, detail)
        .await;
        result.map(Response::new)
    }
}

mod validate;
mod write;
pub(super) const CREATE: &str = "/bytebase.v1.OrgPolicyService/CreatePolicy";
pub(super) const UPDATE: &str = "/bytebase.v1.OrgPolicyService/UpdatePolicy";
