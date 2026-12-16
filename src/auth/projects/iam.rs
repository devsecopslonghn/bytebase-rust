use super::{
    AuthService, ConnectError, IAM_PATH, RequestContext, RequestDb, Response, ServiceResult,
    ordered,
};
use crate::auth::wire::bytebase::v1::{GetIamPolicyRequest, IamPolicy};
use crate::store::metadata_json;
use serde_json::{Value, json};

pub(in crate::auth) mod expression;
mod write;
pub(in crate::auth) use write::{has_admin, validate_expiration};

impl AuthService {
    pub(in crate::auth) async fn get_project_iam(
        &self,
        ctx: RequestContext,
        req: GetIamPolicyRequest,
    ) -> ServiceResult<IamPolicy> {
        let resource = req.resource;
        let access = self
            .authorize_projects(
                &ctx,
                IAM_PATH,
                "bb.projects.getIamPolicy",
                std::slice::from_ref(&resource),
            )
            .await?;
        ordered(access.rows, vec![resource.clone()])?;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        self.read_iam(&db, access.claims.workspace_id, resource, "PROJECT")
            .await
    }

    pub(in crate::auth) async fn read_iam(
        &self,
        db: &RequestDb,
        ws: String,
        resource: String,
        kind: &'static str,
    ) -> ServiceResult<IamPolicy> {
        let rows = db
            .query(
                "SELECT payload::text, floor(extract(epoch FROM updated_at)*1000)::bigint
            FROM policy WHERE workspace=$1 AND resource_type=$3 AND resource=$2 AND type='IAM'"
                    .into(),
                vec![Box::new(ws), Box::new(resource.clone()), Box::new(kind)],
            )
            .await
            .map_err(|e| ConnectError::internal(e.to_string()))?;
        let Some(row) = rows.first() else {
            return Ok(Response::new(IamPolicy::default()));
        };
        let raw = metadata_json::decode("bytebase.store.IamPolicy", row.get(0))
            .and_then(serde_json::to_value)
            .map_err(|e| {
                ConnectError::internal(format!(
                    "failed to unmarshal iam policy for {resource}: {e}"
                ))
            })?;
        let etag = row.get::<_, i64>(1).to_string();
        on_cel_stack(move || convert(raw, etag))
            .await
            .map(Response::new)
    }
}

pub(in crate::auth) async fn on_cel_stack<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, ConnectError> + Send + 'static,
) -> Result<T, ConnectError> {
    // Use the IAM evaluator's stack size for recursive CEL parsing.
    tokio::task::spawn_blocking(move || {
        std::thread::Builder::new()
            .name("project-iam-cel".into())
            .stack_size(16 * 1024 * 1024)
            .spawn(f)
            .map_err(|e| ConnectError::internal(e.to_string()))?
            .join()
            .map_err(|_| ConnectError::internal("IAM conversion failed"))?
    })
    .await
    .map_err(|_| ConnectError::internal("IAM conversion cancelled"))?
}

pub(in crate::auth) fn member(name: &str) -> String {
    for (prefix, kind) in [
        ("serviceAccounts/", "serviceAccount"),
        ("workloadIdentities/", "workloadIdentity"),
        ("users/", "user"),
        ("groups/", "group"),
    ] {
        if let Some(email) = name.strip_prefix(prefix) {
            return format!("{kind}:{email}");
        }
    }
    name.to_string()
}

fn convert(policy: Value, etag: String) -> Result<IamPolicy, ConnectError> {
    let mut bindings = Vec::new();
    for binding in policy["bindings"].as_array().into_iter().flatten() {
        let members: Vec<_> = binding["members"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(member)
            .collect();
        if members.is_empty() {
            continue;
        }
        let condition = binding
            .get("condition")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let mut item = json!({"members":members,"role":binding["role"].as_str().unwrap_or_default(),"condition":condition});
        if let Some(expr) = condition["expression"].as_str().filter(|s| !s.is_empty()) {
            item["parsedExpr"] = expression::parse(expr).map_err(ConnectError::internal)?;
        }
        bindings.push(item);
    }
    serde_json::from_value(json!({"bindings":bindings,"etag":etag}))
        .map_err(|e| ConnectError::internal(format!("failed to convert iam policy: {e}")))
}
