use super::{
    AuthService, ConnectError, PrincipalResolver, RequestContext, RequestDb, Response,
    SavedQueryBinding, SavedQueryPolicy, ServiceResult, headers, json, load, missing, policy,
    resolve,
};
use crate::auth::{
    project_create::{AuditDetail, ProjectAudit},
    validation::violation_details,
    wire::bytebase::v1::SetSavedQueryPolicyRequest,
};
use crate::store::request::Error;
use std::{collections::HashSet, time::Instant};

fn validate(bindings: &[SavedQueryBinding]) -> Result<(), ConnectError> {
    let mut errors = vec![];
    let mut violations = vec![];
    for (index, binding) in bindings.iter().enumerate() {
        if !binding.members.is_empty() {
            continue;
        }
        let reason = "must contain at least 1 item(s)";
        errors.push(format!("policy.bindings[{index}].members: {reason}"));
        violations.push(json!({
 "field":{"elements":[{"fieldNumber":2,"fieldName":"policy","fieldType":"TYPE_MESSAGE"},
 {"fieldNumber":1,"fieldName":"bindings","fieldType":"TYPE_MESSAGE","index":index.to_string()},
 {"fieldNumber":2,"fieldName":"members","fieldType":"TYPE_STRING"}]},
 "rule":{"elements":[{"fieldNumber":18,"fieldName":"repeated","fieldType":"TYPE_MESSAGE"},{"fieldNumber":1,"fieldName":"min_items","fieldType":"TYPE_UINT64"}]},
 "ruleId":"repeated.min_items","message":reason
 }));
    }
    let message = match errors.len() {
        0 => return Ok(()),
        1 => format!("validation error: {}", errors[0]),
        _ => format!("validation errors:\n - {}", errors.join("\n - ")),
    };
    violation_details(message, violations)
}

fn stored_names(bindings: &mut [SavedQueryBinding]) -> Result<(), ConnectError> {
    let mut levels = HashSet::new();
    let mut members = HashSet::new();
    for binding in bindings {
        let level = binding.level.to_string();
        if !matches!(binding.level.to_i32(), 1 | 2) {
            return Err(ConnectError::invalid_argument(format!(
                "invalid level {level:?}"
            )));
        }
        if !levels.insert(level.clone()) {
            return Err(ConnectError::invalid_argument(format!(
                "duplicate binding for level {level:?}"
            )));
        }
        for member in &mut binding.members {
            if !members.insert(member.clone()) {
                return Err(ConnectError::invalid_argument(format!(
                    "member {member:?} appears at more than one binding"
                )));
            }
            *member = match member.split_once(':') {
                Some(("user", id)) if !id.is_empty() => format!("users/{id}"),
                Some(("group", id)) if !id.is_empty() => format!("groups/{id}"),
                _ => {
                    return Err(ConnectError::invalid_argument(format!(
                        "invalid member {member:?}: only \"user:\" and \"group:\" are supported"
                    )));
                }
            }
        }
    }
    Ok(())
}

async fn replace(
    db: &RequestDb,
    project: String,
    id: String,
    mut input: SavedQueryPolicy,
) -> Result<SavedQueryPolicy, ConnectError> {
    stored_names(&mut input.bindings)?;
    let encoded = serde_json::to_string(&input.bindings).map_err(super::internal)?;
    let response = policy(input.bindings)?;
    const SELECT: &str = "SELECT bindings::text FROM saved_query
        WHERE resource_id=$1 AND project=$2 FOR UPDATE";
    const UPDATE: &str = "UPDATE saved_query SET bindings=$1::text::jsonb
        WHERE resource_id=$2 AND project=$3";
    db.run(move |client| {
        Box::pin(async move {
            let tx = client.transaction().await?;
            let Some(row) = tx.query_opt(SELECT, &[&id, &project]).await? else {
                return Ok(Err(missing()));
            };
            let existing =
                serde_json::from_str(row.get(0)).map_err(|e| Error::Other(e.to_string()))?;
            let current =
                policy(existing).map_err(|_| Error::Other("failed to build policy".into()))?;
            if current.etag != input.etag {
                return Ok(Err(ConnectError::aborted(
                    "the saved query policy was modified; refetch and retry",
                )));
            }
            tx.execute(UPDATE, &[&encoded, &id, &project])
                .await
                .map_err(|e| {
                    Error::Other(format!(
                        "failed to update bindings for saved query {id}: {}",
                        Error::from(e)
                    ))
                })?;
            tx.commit().await?;
            Ok(Ok(response))
        })
    })
    .await
    .map_err(|e| ConnectError::internal(format!("failed to set policy: {e}")))?
}

impl AuthService {
    pub(in crate::auth) async fn set_saved_policy(
        &self,
        ctx: RequestContext,
        req: SetSavedQueryPolicyRequest,
    ) -> ServiceResult<SavedQueryPolicy> {
        let started = Instant::now();
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, claims) = self.authenticate_access(&token).await?;
        let ws = &claims.workspace_id;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let [project, id] = resolve(&db, ws, &req.resource).await?;
        if let Some(p) = req.policy.as_option() {
            validate(&p.bindings)?
        }
        let audit = ProjectAudit {
            started,
            method: super::SET,
            parent: format!("projects/{project}"),
            resource: req.resource.clone(),
            request: json!(req),
        };
        let mut detail = None;
        let result = async {
            let input = req
                .policy
                .ok_or_else(|| ConnectError::invalid_argument("policy cannot be empty"))?;
            let stored = load(&db, ws, &user.email, project, id, false).await?;
            if stored.query.creator.strip_prefix("users/") != Some(user.email.as_str())
                && !PrincipalResolver::new(self.pool.clone())
                    .project_wide_permission(
                        ws,
                        &user,
                        self.saas,
                        "bb.savedQueries.setIamPolicy",
                        Some(project),
                    )
                    .await
                    .map_err(|e| {
                        ConnectError::internal(format!(
                            "failed to check permission with error: {e}"
                        ))
                    })?
            {
                detail = Some(AuditDetail::HiddenDenial);
                return Err(missing());
            }
            replace(&db, project.into(), id.into(), input).await
        }
        .await;
        audit
            .write_with_data(self, &ctx, &user, claims, &result, detail)
            .await;
        result.map(Response::new)
    }
}
