use super::{AuthService, CREATE, Scope, issue_id, resource_ids};
use crate::auth::{
    project_create::ProjectAudit,
    wire::bytebase::v1::{CreateIssueCommentRequest, IssueComment},
};
use crate::store::request::RequestDb;
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::{Value, json};
use std::time::Instant;

impl AuthService {
    pub(crate) async fn create_issue_comment(
        &self,
        ctx: RequestContext,
        req: CreateIssueCommentRequest,
    ) -> ServiceResult<IssueComment> {
        crate::auth::validation::issue_comment(
            "bytebase.v1.CreateIssueCommentRequest",
            req.issue_comment.as_option(),
        )?;
        let started = Instant::now();
        let access = self
            .authorize_projects(
                &ctx,
                CREATE,
                "bb.issueComments.create",
                std::slice::from_ref(&req.parent),
            )
            .await?;
        let request = json!(req);
        let result = self
            .insert_issue_comment(&ctx, &access, &req.parent, &request)
            .await;
        let project = req.parent.split('/').nth(1).unwrap_or_default();
        ProjectAudit {
            started,
            method: CREATE,
            parent: format!("projects/{project}"),
            resource: req.parent,
            request,
        }
        .write(self, &ctx, &access.user, access.claims, &result)
        .await;
        result.map(Response::new)
    }
    pub(super) async fn insert_issue_comment(
        &self,
        ctx: &RequestContext,
        access: &crate::auth::projects::ResolvedProjects,
        parent: &str,
        request: &Value,
    ) -> Result<IssueComment, ConnectError> {
        let c = &request["issueComment"];
        let text = c["comment"]
            .as_str()
            .filter(|t| !t.is_empty())
            .ok_or_else(|| ConnectError::invalid_argument("issue comment is empty"))?;
        if [
            "approval",
            "issueUpdate",
            "planUpdate",
            "reviewSubmission",
            "reviewRunCompletion",
        ]
        .iter()
        .any(|k| c.get(*k).is_some())
        {
            return Err(ConnectError::invalid_argument(
                "events cannot be created through CreateIssueComment",
            ));
        }
        let [p, i] = resource_ids(parent, ["projects", "issues"])?;
        let scope = Scope {
            db: RequestDb::new(self.pool.clone(), ctx.deadline()),
            workspace: access.claims.workspace_id.clone(),
            project: p.into(),
            issue: issue_id(i)?,
            parent: parent.to_owned(),
        };
        scope.check(false).await?;
        scope.create(c, text, &access.user.email).await
    }
}

fn invalid(reason: impl Into<String>) -> ConnectError {
    ConnectError::invalid_argument(reason.into())
}

impl Scope {
    async fn create(
        &self,
        c: &Value,
        text: &str,
        email: &str,
    ) -> Result<IssueComment, ConnectError> {
        let root = if let Some(name) = c["root"].as_str() {
            let bad = || invalid("root must name a comment in the same issue");
            let [project, issue, id] =
                resource_ids(name, ["projects", "issues", "issueComments"]).map_err(|_| bad())?;
            if project != self.project || issue.parse::<i64>() != Ok(self.issue) {
                return Err(bad());
            }
            Some(id.to_owned())
        } else {
            None
        };
        let state = c["threadState"].as_str();
        if !matches!(state, None | Some("RESOLVED" | "OPEN")) {
            return Err(invalid("thread_state must be OPEN or RESOLVED"));
        }
        let mut payload = json!({"comment":text});
        let mut anchor = c.get("statementAnchor").cloned();
        if let Some(a) = &mut anchor {
            self.validate_anchor(a, root.is_some()).await?;
            if let Some(spec) = a.as_object_mut().and_then(|m| m.remove("spec")) {
                a["specId"] = spec
            }
        }
        if state.is_some() && root.is_some() {
            return Err(invalid("replies carry no thread state"));
        }
        if state == Some("RESOLVED") {
            return Err(invalid("only a comment can start a thread, in OPEN state"));
        }
        if let Some(a) = &anchor {
            validate_range(a)?;
            if let Some(id) = &root {
                let rows = self.read(Some(id.clone()), None, 1, 0).await?;
                let row = rows.first().ok_or_else(|| {
                    invalid(format!(
                        "thread root {id} not found in issue {}",
                        self.issue
                    ))
                })?;
                let parent: Value = serde_json::from_str(row.get(4))
                    .map_err(|_| ConnectError::internal("invalid thread root"))?;
                if !within(a, &parent["statementAnchor"]) {
                    return Err(invalid(format!(
                        "a reply anchor must lie within the spec, sheet, and range of thread root {id}"
                    )));
                }
            }
            payload["statementAnchor"] = a.clone();
        }
        let thread = root.is_none() && (state.is_some() || anchor.is_some());
        // Repeat the target predicates in the insert. Replying does not reopen a resolved thread.
        let rows = self
            .db
            .query(
                "INSERT INTO issue_comment(creator,project,issue_id,payload,parent_id,thread_state)
 SELECT $4,i.project,i.id,$5::text::jsonb,$6,CASE WHEN $7 THEN 'OPEN' END
 FROM issue i JOIN project p ON i.project=p.resource_id
 WHERE p.workspace=$1 AND i.project=$2 AND i.id=$3 AND ($6::text IS NULL OR EXISTS(
 SELECT 1 FROM issue_comment r WHERE r.project=i.project AND r.issue_id=i.id AND r.resource_id=$6
 AND r.parent_id IS NULL AND r.thread_state IS NOT NULL))
 RETURNING resource_id,creator,parent_id,thread_state,payload::text,
 to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
 to_char(updated_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')"
                    .into(),
                vec![
                    Box::new(self.workspace.clone()),
                    Box::new(self.project.clone()),
                    Box::new(self.issue),
                    Box::new(email.to_owned()),
                    Box::new(payload.to_string()),
                    Box::new(root.clone()),
                    Box::new(thread),
                ],
            )
            .await
            .map_err(|_| ConnectError::internal("failed to insert issue comment"))?;
        if let Some(row) = rows.first() {
            return self.convert(row);
        }
        let Some(id) = root else {
            return Err(ConnectError::not_found("issue not found"));
        };
        let rows=self.db.query("SELECT issue_id::bigint,parent_id IS NOT NULL,thread_state IS NOT NULL FROM issue_comment WHERE project=$1 AND resource_id=$2".into(),vec![Box::new(self.project.clone()),Box::new(id.clone())]).await.map_err(|_|ConnectError::internal("failed to read reply target"))?;
        let row = rows.first().ok_or_else(|| {
            invalid(format!(
                "comment {id} not found in project {}",
                self.project
            ))
        })?;
        if row.get::<_, i64>(0) != self.issue {
            return Err(invalid(format!(
                "comment {id} not found in issue {}",
                self.issue
            )));
        }
        if row.get::<_, bool>(1) {
            return Err(invalid(format!(
                "comment {id} is a reply; a reply must name the thread root"
            )));
        }
        if row.get::<_, bool>(2) {
            return Err(ConnectError::failed_precondition(format!(
                "comment {id} changed concurrently; retry the reply"
            )));
        }
        Err(invalid(format!(
            "comment {id} is not a thread root and cannot be replied to"
        )))
    }

    async fn validate_anchor(&self, a: &Value, reply: bool) -> Result<(), ConnectError> {
        let spec = a["spec"].as_str().unwrap_or_default();
        if !reply {
            let rows=self.db.query("SELECT pl.config::text FROM issue i JOIN plan pl ON (pl.project,pl.id)=(i.project,i.plan_id) WHERE i.project=$1 AND i.id=$2".into(),vec![Box::new(self.project.clone()),Box::new(self.issue)]).await.map_err(|_|ConnectError::internal("failed to get plan"))?;
            let row = rows
                .first()
                .ok_or_else(|| invalid("statement_anchor requires an issue with a plan"))?;
            let config: Value = serde_json::from_str(row.get(0))
                .map_err(|_| ConnectError::internal("invalid plan"))?;
            let entry = config["specs"]
                .as_array()
                .and_then(|v| v.iter().find(|e| e["id"] == spec))
                .ok_or_else(|| {
                    invalid(format!(
                        "statement_anchor.spec {spec:?} is not a spec of the issue's plan"
                    ))
                })?;
            if !entry["changeDatabaseConfig"].is_object() {
                return Err(invalid(format!(
                    "statement_anchor.spec {spec:?} does not have a statement-bearing configuration"
                )));
            }
        }
        let hash = a["sheetSha256"].as_str().unwrap_or_default();
        let rows=self.db.query("SELECT content FROM sheet_blob JOIN sheet_blob_ref USING(sha256) WHERE project=$1 AND encode(sha256,'hex')=lower($2)".into(),vec![Box::new(self.project.clone()),Box::new(hash.to_owned())]).await.map_err(|_|ConnectError::internal("failed to get anchor sheet"))?;
        let row = rows.first().ok_or_else(|| {
            invalid(format!(
                "statement_anchor.sheet_sha256 {hash:?} is not a sheet of project {}",
                self.project
            ))
        })?;
        validate_bounds(a, row.get(0))
    }
}

type Point = (i64, i64);
fn points(a: &Value) -> [Point; 2] {
    ["startPosition", "endPosition"].map(|k| {
        (
            a[k]["line"].as_i64().unwrap_or_default(),
            a[k]["column"].as_i64().unwrap_or_default(),
        )
    })
}
fn validate_bounds(a: &Value, sql: &str) -> Result<(), ConnectError> {
    let ends = points(a);
    if ends.iter().any(|&(l, c)| l < 1 || c < 0) {
        return Err(invalid(
            "statement_anchor requires valid start and end positions",
        ));
    }
    let mut count = 0;
    for line in sql.replace("\r\n", "\n").replace('\r', "\n").split('\n') {
        count += 1;
        for (l, c) in ends {
            if l == count {
                let max = line.chars().count() as i64 + 1;
                if c > max {
                    return Err(invalid(format!(
                        "statement_anchor column {c} exceeds line {l}'s last position {max}"
                    )));
                }
            }
        }
        if count >= ends[0].0.max(ends[1].0) {
            return Ok(());
        }
    }
    Err(invalid(format!(
        "statement_anchor range exceeds the sheet's {count} lines"
    )))
}
fn validate_range(a: &Value) -> Result<(), ConnectError> {
    if a["specId"].as_str().unwrap_or_default().is_empty() {
        return Err(invalid("a statement anchor requires a spec id"));
    }
    let sha = a["sheetSha256"].as_str().unwrap_or_default();
    if sha.len() != 64
        || !sha
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(invalid(
            "a statement anchor requires the sheet sha256 as 64 lowercase hex characters",
        ));
    }
    let [(l, c), (r, d)] = points(a);
    match (c, d) {
        (0, 0) if r < l => Err(invalid(format!("invalid whole-line anchor range {l}-{r}"))),
        (0, 0) => Ok(()),
        (0, _) | (_, 0) => Err(invalid("an anchor range must set both columns or neither")),
        _ if (l, c) >= (r, d) => Err(invalid(format!("invalid anchor range {l}:{c}-{r}:{d}"))),
        _ => Ok(()),
    }
}
fn within(a: &Value, root: &Value) -> bool {
    let bounds = |v: &Value| match points(v) {
        [(l, 0), (r, 0)] => [(l, 1), (r + 1, 1)],
        other => other,
    };
    let [start, end] = bounds(a);
    let [first, last] = bounds(root);
    a["specId"] == root["specId"]
        && a["sheetSha256"] == root["sheetSha256"]
        && first <= start
        && end <= last
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn columns_count_unicode_scalars_and_lines_include_final_empty_line() {
        let mut anchor =
            json!({"startPosition":{"line":1,"column":2},"endPosition":{"line":1,"column":3}});
        let sql = "a😀\r\nb\rc\n";
        assert!(validate_bounds(&anchor, sql).is_ok());
        anchor["endPosition"]["column"] = json!(4);
        assert!(validate_bounds(&anchor, sql).is_err());
        anchor["endPosition"] = json!({"line":4,"column":1});
        assert!(validate_bounds(&anchor, sql).is_ok());
        anchor["endPosition"]["line"] = json!(5);
        assert!(validate_bounds(&anchor, sql).is_err());
    }

    #[test]
    fn whole_line_anchor_ends_at_first_column_of_next_line() {
        let root = json!({"specId":"spec","sheetSha256":"sha","startPosition":{"line":1},"endPosition":{"line":2}});
        let mut reply = root.clone();
        reply["startPosition"]["column"] = json!(2);
        reply["endPosition"] = json!({"line":3,"column":1});
        assert!(within(&reply, &root));
        reply["endPosition"]["column"] = json!(2);
        assert!(!within(&reply, &root));
        reply["endPosition"]["column"] = json!(1);
        reply["specId"] = json!("different");
        assert!(!within(&reply, &root));
    }
}
