use super::{AuthService, Issue, SELECT, UPDATE, issue, issue_id, resource_ids};
use crate::auth::{project_create::ProjectAudit, wire::bytebase::v1::UpdateIssueRequest};
use crate::store::request::RequestDb;
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::{Value, json};
use std::time::Instant;

pub(in crate::auth) fn labels(values: &[String]) -> Vec<String> {
    let mut labels = values
        .iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>();
    labels.sort();
    labels.dedup();
    labels
}

#[derive(Default)]
pub(super) struct Patch {
    submit: bool,
    title: Option<String>,
    description: Option<String>,
    pub(super) labels: Option<Vec<String>>,
}

impl Patch {
    fn parse(input: &Issue, paths: &[String], draft: bool) -> Result<Self, ConnectError> {
        let mut patch = Self::default();
        let change_draft = paths.iter().any(|p| p == "draft") && input.draft != draft;
        if change_draft && input.draft {
            return Err(ConnectError::invalid_argument(
                "a submitted issue cannot be changed back to draft",
            ));
        }
        for path in paths {
            match path.as_str() {
                "title" | "description" if draft => {
                    return Err(ConnectError::invalid_argument(format!(
                        "draft issue {} metadata must be updated through its Plan",
                        input.name
                    )));
                }
                "title" => {
                    let value = input.title.trim();
                    if value.is_empty() {
                        return Err(ConnectError::invalid_argument("title cannot be empty"));
                    }
                    patch.title = Some(value.to_owned())
                }
                "description" => patch.description = Some(input.description.clone()),
                "labels" => patch.labels = Some(labels(&input.labels)),
                "draft" => {}
                _ => {
                    return Err(ConnectError::invalid_argument(format!(
                        "unsupported update_mask \"{path}\""
                    )));
                }
            }
        }
        patch.submit = change_draft;
        Ok(patch)
    }
    pub(super) fn events(&mut self, old: &Issue) -> Vec<Value> {
        let mut events = Vec::new();
        if let Some(title) = &self.title
            && title != &old.title
        {
            events.push(json!({"issueUpdate":{"fromTitle":old.title,"toTitle":title}}))
        } else {
            self.title = None
        }
        if let Some(desc) = &self.description
            && desc != &old.description
        {
            events.push(
                json!({"issueUpdate":{"fromDescription":old.description,"toDescription":desc}}),
            )
        } else {
            self.description = None
        }
        let previous = labels(&old.labels);
        if let Some(next) = &self.labels
            && next != &previous
        {
            let mut event = json!({});
            if !previous.is_empty() {
                event["fromLabels"] = json!(previous)
            }
            if !next.is_empty() {
                event["toLabels"] = json!(next)
            }
            events.push(json!({"issueUpdate":event}))
        } else {
            self.labels = None
        }
        events
    }
}

impl AuthService {
    pub(crate) async fn update_issue(
        &self,
        ctx: RequestContext,
        req: UpdateIssueRequest,
    ) -> ServiceResult<Issue> {
        crate::auth::validation::issue_write(
            "bytebase.v1.UpdateIssueRequest",
            req.issue.as_option(),
        )?;
        let started = Instant::now();
        let input = req
            .issue
            .as_option()
            .ok_or_else(|| ConnectError::invalid_argument("issue is required"))?;
        let access = self
            .authorize_projects(
                &ctx,
                UPDATE,
                "bb.issues.update",
                std::slice::from_ref(&input.name),
            )
            .await?;
        let result = async {
            let paths = &req
                .update_mask
                .as_option()
                .ok_or_else(|| ConnectError::invalid_argument("update_mask must be set"))?
                .paths;
            let [project, raw] = resource_ids(&input.name, ["projects", "issues"])?;
            let id = issue_id(raw)?;
            let db = RequestDb::new(self.pool.clone(), ctx.deadline());
            let ws = access.claims.workspace_id.clone();
            let query = format!("{SELECT} WHERE p.workspace=$1 AND i.project=$2 AND i.id=$3");
            let rows = db
                .query(
                    query.clone(),
                    vec![
                        Box::new(ws.clone()),
                        Box::new(project.to_owned()),
                        Box::new(id),
                    ],
                )
                .await
                .map_err(|_| ConnectError::internal("failed to get issue"))?;
            let missing = format!("issue {id} not found in project {project}");
            let Some(row) = rows.first() else {
                if req.allow_missing {
                    let allowed = crate::auth::principal::PrincipalResolver::new(self.pool.clone())
                        .check_workspace_permission(
                            &ws,
                            &access.user,
                            self.saas,
                            "bb.issues.create",
                        )
                        .await
                        .map_err(|_| ConnectError::internal("failed to check permission"))?;
                    if !allowed {
                        return Err(ConnectError::permission_denied(
                            r#"user does not have permission "bb.issues.create""#,
                        ));
                    }
                    return self
                        .create_plan_issue(&ctx, &access, &format!("projects/{project}"), input)
                        .await;
                }
                return Err(ConnectError::not_found(missing));
            };
            let initial = issue(row)?;
            let mut patch = Patch::parse(input, paths, initial.draft)?;
            let p = project.to_owned();
            let mut approval = None;
            let (updated, events, reset) = if patch.submit {
                if self.approvals.is_none() {
                    return Err(ConnectError::unavailable("approval worker is unavailable"));
                }
                let outcome = super::submit::submit(&db, ws, p, id, row.get(10), patch).await?;
                approval = outcome.approval;
                (outcome.issue, outcome.events, None)
            } else {
                db.run(move |client| {
                    Box::pin(async move {
                        let tx = client.transaction().await?;
                        let Some(row) = tx
                            .query_opt(&format!("{query} FOR UPDATE OF i"), &[&ws, &p, &id])
                            .await?
                        else {
                            return Ok(Err(ConnectError::not_found(missing)));
                        };
                        let old = match issue(&row) {
                            Ok(v) => v,
                            Err(e) => return Ok(Err(e)),
                        };
                        if old.draft != initial.draft {
                            return Ok(Err(ConnectError::aborted(
                                "issue draft state changed while metadata was being updated",
                            )));
                        }
                        let events = patch.events(&old);
                        if events.is_empty() {
                            tx.commit().await?;
                            return Ok(Ok((old, events, None)));
                        }
                        let mut reset = None;
                        let mut replacement = None;
                        if patch.labels.is_some()
                            && !old.draft
                            && !old.plan.is_empty()
                            && row.get::<_, &str>(4) == "DATABASE_CHANGE"
                        {
                            let plan_id: i64 = row.get(10);
                            if let Some(plan) =
                                tx.query_opt(APPROVAL_NEEDED, &[&p, &plan_id]).await?
                                && plan.get::<_, bool>(0)
                            {
                                reset = Some(plan_id);
                                let version: i64 = plan.get(1);
                                replacement = Some(
                                    if version == 0 {
                                        json!({})
                                    } else {
                                        json!({"approvalInputVersion":version.to_string()})
                                    }
                                    .to_string(),
                                );
                            }
                        }
                        let value = patch.labels.as_ref().map(|v| {
                            if v.is_empty() {
                                "null".to_owned()
                            } else {
                                json!(v).to_string()
                            }
                        });
                        tx.execute(
                            PATCH,
                            &[
                                &p,
                                &id,
                                &patch.title,
                                &patch.description,
                                &value,
                                &replacement,
                            ],
                        )
                        .await?;
                        let result = issue(&tx.query_one(&query, &[&ws, &p, &id]).await?);
                        if result.is_ok() {
                            tx.commit().await?
                        }
                        Ok(result.map(|v| (v, events, reset)))
                    })
                })
                .await
                .map_err(|_| ConnectError::internal("failed to update issue metadata"))??
            };
            if let Some(plan) = reset
                && self
                    .recheck_approval(&db, &access.claims.workspace_id, project, plan)
                    .await
                    .is_err()
            {
                eprintln!("failed to recheck approval after label edit");
            }
            // Go appends the ordered activity batch after the metadata transaction.
            if !events.is_empty() {
                let result = db
                    .query(
                        ACTIVITY.into(),
                        vec![
                            Box::new(access.user.email.clone()),
                            Box::new(project.to_owned()),
                            Box::new(id),
                            Box::new(json!(events).to_string()),
                        ],
                    )
                    .await;
                if result.is_err() {
                    eprintln!("failed to append issue metadata events")
                }
            }
            if approval.is_some() {
                self.notify_issue_created(&db, &access, project, &updated)
                    .await;
            }
            if let (Some(sender), Some(job)) = (&self.approvals, approval)
                && sender.send(job).await.is_err()
            {
                eprintln!("failed to schedule issue approval");
            }
            Ok(updated)
        }
        .await;
        let project = input.name.split('/').nth(1).unwrap_or_default();
        ProjectAudit {
            started,
            method: UPDATE,
            parent: format!("projects/{project}"),
            resource: input.name.clone(),
            request: json!(req),
        }
        .write(self, &ctx, &access.user, access.claims, &result)
        .await;
        result.map(Response::new)
    }
}

const APPROVAL_NEEDED: &str = "SELECT NOT COALESCE((config->>'hasRollout')::boolean,false)
 AND EXISTS (SELECT 1 FROM jsonb_array_elements(config->'specs') s WHERE s ? 'changeDatabaseConfig'),COALESCE((config->>'approvalInputVersion')::bigint,0)
 FROM plan WHERE project=$1 AND id=$2 FOR UPDATE";

const PATCH:&str="UPDATE issue SET updated_at=clock_timestamp(),name=COALESCE($3::text,name),description=COALESCE($4::text,description),
 ts_vector=CASE WHEN $3::text IS NULL AND $4::text IS NULL THEN ts_vector ELSE to_tsvector('simple',COALESCE($3,name)||' '||COALESCE($4,description)) END,
 payload=CASE WHEN $5::text IS NULL THEN payload ELSE payload||jsonb_build_object('labels',$5::text::jsonb) END
 || CASE WHEN $6::text IS NULL THEN '{}'::jsonb ELSE jsonb_build_object('approval',$6::text::jsonb) END WHERE project=$1 AND id=$2";

pub(super) const ACTIVITY:&str="INSERT INTO issue_comment(creator,project,issue_id,payload,created_at,updated_at)
 SELECT $1,$2,$3::bigint,e.data,t.at,t.at FROM jsonb_array_elements($4::text::jsonb) WITH ORDINALITY AS e(data,n),
 LATERAL(SELECT now()+(e.n-1)*interval '1 microsecond' AS at)t";

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn equivalent_labels_do_not_generate_history() {
        let old = Issue {
            labels: vec!["old".into()],
            ..Default::default()
        };
        let input = Issue {
            labels: vec![" old".into(), "old".into(), " ".into()],
            ..Default::default()
        };
        let mut patch = Patch::parse(&input, &["labels".into()], false).unwrap();
        assert!(patch.events(&old).is_empty());
        assert!(patch.labels.is_none());
    }
}
