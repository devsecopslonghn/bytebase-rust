pub(super) mod completion;
mod run;
mod worker;
pub(super) const RUN: &str = "/bytebase.v1.IssueService/RunReview";
use super::{
    issue_comments::issue_id,
    projects::resource_ids,
    service::AuthService,
    wire::bytebase::v1::{GetReviewRunRequest, ReviewRun},
};
use crate::store::request::RequestDb;
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::json;

pub(super) const GET: &str = "/bytebase.v1.IssueService/GetReviewRun";

// google.rpc.Code is persisted as a proto JSON enum name or number.
// Failed executions without a specific failure code are UNKNOWN.
fn failure_code(code: &str) -> i32 {
    const CODES: [&str; 17] = [
        "OK",
        "CANCELLED",
        "UNKNOWN",
        "INVALID_ARGUMENT",
        "DEADLINE_EXCEEDED",
        "NOT_FOUND",
        "ALREADY_EXISTS",
        "PERMISSION_DENIED",
        "RESOURCE_EXHAUSTED",
        "FAILED_PRECONDITION",
        "ABORTED",
        "OUT_OF_RANGE",
        "UNIMPLEMENTED",
        "INTERNAL",
        "UNAVAILABLE",
        "DATA_LOSS",
        "UNAUTHENTICATED",
    ];
    code.parse()
        .ok()
        .or_else(|| CODES.iter().position(|v| *v == code).map(|i| i as i32))
        .filter(|v| *v != 0)
        .unwrap_or(2)
}

impl AuthService {
    pub(super) async fn get_review_run(
        &self,
        ctx: RequestContext,
        req: GetReviewRunRequest,
    ) -> ServiceResult<ReviewRun> {
        let access = self
            .authorize_projects(
                &ctx,
                GET,
                "bb.reviewRuns.get",
                std::slice::from_ref(&req.name),
            )
            .await?;
        let parent = req.name.strip_suffix("/reviewRun").ok_or_else(|| {
            ConnectError::invalid_argument(format!("invalid review run name {:?}", req.name))
        })?;
        let [project, id] = resource_ids(parent, ["projects", "issues"])?;
        let issue = issue_id(id)?;
        // Read the run and plan in one snapshot so a concurrent plan edit
        // cannot pair an old run with a newer plan version from a later query.
        let rows=RequestDb::new(self.pool.clone(),ctx.deadline()).query(
 "SELECT r.status,to_char(r.created_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
 to_char(r.updated_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
 COALESCE(r.payload->>'code',''),COALESCE(r.payload->>'error',''),
 pl.id IS NOT NULL AND COALESCE((pl.config->>'approvalInputVersion')::bigint,0)
 <> COALESCE((r.payload->>'approvalInputVersion')::bigint,0)
 FROM review_run r JOIN issue i ON (i.project,i.id)=(r.project,r.issue_id)
 JOIN project p ON p.resource_id=i.project
 LEFT JOIN plan pl ON (pl.project,pl.id)=(i.project,i.plan_id)
 WHERE p.workspace=$1 AND r.project=$2 AND r.issue_id=$3".into(),
 vec![Box::new(access.claims.workspace_id),Box::new(project.to_owned()),Box::new(issue)]).await.map_err(|_|ConnectError::internal("failed to get review run"))?;
        let r = rows.first().ok_or_else(|| {
            ConnectError::not_found(format!("review run {:?} not found", req.name))
        })?;
        let status: &str = r.get(0);
        let state = match status {
            "AVAILABLE" | "RUNNING" => "RUNNING",
            "DONE" => "SUCCEEDED",
            "FAILED" => "FAILED",
            _ => "STATE_UNSPECIFIED",
        };
        let mut v = json!({"name":format!("projects/{project}/issues/{issue}/reviewRun"),"state":state,"createTime":r.get::<_,&str>(1),"outdated":r.get::<_,bool>(5)});
        if matches!(status, "DONE" | "FAILED") {
            v["endTime"] = json!(r.get::<_, &str>(2));
        }
        if status == "FAILED" {
            v["error"] = json!({"code":failure_code(r.get(3)),"message":r.get::<_,&str>(4)});
        }
        serde_json::from_value(v)
            .map(Response::new)
            .map_err(|_| ConnectError::internal("failed to convert review run"))
    }
}

#[cfg(test)]
mod tests {
    use super::failure_code;
    #[test]
    fn failed_run_never_reports_success() {
        for code in ["", "0", "OK", "UNKNOWN"] {
            assert_eq!(failure_code(code), 2);
        }
        assert_eq!(failure_code("FAILED_PRECONDITION"), 9);
        assert_eq!(failure_code("14"), 14);
    }
}
