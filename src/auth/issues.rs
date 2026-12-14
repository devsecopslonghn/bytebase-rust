use super::{
    issue_comments::issue_id,
    projects::resource_ids,
    service::AuthService,
    wire::bytebase::v1::{GetIssueRequest, Issue},
};
use crate::store::request::RequestDb;
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::{Value, json};

pub(super) const RETRY: &str = "/bytebase.v1.IssueService/RetryIssueApproval";
pub(super) const GET: &str = "/bytebase.v1.IssueService/GetIssue";

pub(super) fn approval_status(approval: &Value) -> &'static str {
    if approval["approvalFindingDone"] != true {
        return "CHECKING";
    }
    let template = &approval["approvalTemplate"];
    if !template.is_object() {
        return "SKIPPED";
    }
    let decisions = approval["approvers"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    if decisions
        .iter()
        .any(|a| a["status"] == "REJECTED" || a["status"] == 3)
    {
        return "REJECTED";
    }
    let steps = template["flow"]["roles"].as_array().map_or(0, Vec::len);
    if !decisions.is_empty()
        && decisions.len() >= steps
        && decisions
            .iter()
            .all(|a| a["status"] == "APPROVED" || a["status"] == 2)
    {
        "APPROVED"
    } else {
        "PENDING"
    }
}

fn issue(row: &tokio_postgres::Row) -> Result<Issue, ConnectError> {
    let project: &str = row.get(0);
    let id: i64 = row.get(1);
    let kind = match row.get::<_, &str>(4) {
        t @ ("DATABASE_CHANGE" | "ACCESS_GRANT" | "ROLE_GRANT") => t,
        _ => "TYPE_UNSPECIFIED",
    };
    let payload: Value = serde_json::from_str(row.get(9))
        .map_err(|_| ConnectError::internal("invalid issue payload"))?;
    let approval = &payload["approval"];
    let mut v = json!({"name":format!("projects/{project}/issues/{id}"),"title":row.get::<_,&str>(2),"description":row.get::<_,&str>(3),"type":kind,"status":row.get::<_,&str>(5),"creator":format!("users/{}",row.get::<_,&str>(6)),"createTime":row.get::<_,&str>(7),"updateTime":row.get::<_,&str>(8),"approvalStatus":approval_status(approval)});
    if let Some(plan) = row.get::<_, Option<i64>>(10) {
        v["plan"] = json!(format!("projects/{project}/plans/{plan}"))
    }
    if let Some(grant) = payload["accessGrantId"].as_str().filter(|s| !s.is_empty()) {
        v["accessGrant"] = json!(format!("projects/{project}/accessGrants/{grant}"))
    }
    for key in ["roleGrant", "labels", "draft", "riskLevel"] {
        if let Some(value) = payload.get(key) {
            v[key] = value.clone()
        }
    }
    for key in ["approvalTemplate", "approvers"] {
        if let Some(value) = approval.get(key) {
            v[key] = value.clone()
        }
    }
    serde_json::from_value(v).map_err(|_| ConnectError::internal("failed to convert to issue"))
}

impl AuthService {
    pub(crate) async fn get_issue(
        &self,
        ctx: RequestContext,
        req: GetIssueRequest,
    ) -> ServiceResult<Issue> {
        let access = self
            .authorize_projects(&ctx, GET, "bb.issues.get", std::slice::from_ref(&req.name))
            .await?;
        let [project, i] = resource_ids(&req.name, ["projects", "issues"])?;
        let id = issue_id(i)?;
        let rows = RequestDb::new(self.pool.clone(), ctx.deadline())
            .query(
                format!("{SELECT} WHERE p.workspace=$1 AND i.project=$2 AND i.id=$3"),
                vec![
                    Box::new(access.claims.workspace_id),
                    Box::new(project.to_owned()),
                    Box::new(id),
                ],
            )
            .await
            .map_err(|_| ConnectError::internal("failed to get issue"))?;
        let row = rows.first().ok_or_else(|| {
            ConnectError::not_found(format!("issue {id} not found in project {project}"))
        })?;
        issue(row).map(Response::new)
    }
}

const SELECT: &str = "SELECT i.project,i.id,i.name,i.description,i.type,i.status,i.creator,
 to_char(i.created_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
 to_char(i.updated_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
 i.payload::text,i.plan_id FROM issue i JOIN project p ON p.resource_id=i.project
";
mod batch;
mod create;
mod decisions;
mod grants;
pub(super) use create::{LOCK_PROJECT as LOCK_ISSUE_PROJECT, NEXT_ID as NEXT_ISSUE_ID};

pub(super) async fn complete_access_request(
    db: &RequestDb,
    ws: &str,
    project: &str,
    issue_id: i64,
    creator: &str,
    payload: Value,
) -> Option<()> {
    grants::Completion::new("ACCESS_GRANT", "OPEN".into(), payload)?
        .complete(db, ws, project, issue_id, creator)
        .await?;
    Some(())
}
mod list;
mod retry;
pub(super) const APPROVE: &str = "/bytebase.v1.IssueService/ApproveIssue";
pub(super) const REJECT: &str = "/bytebase.v1.IssueService/RejectIssue";
pub(super) const REQUEST: &str = "/bytebase.v1.IssueService/RequestIssue";
pub(super) const BATCH_STATUS: &str = "/bytebase.v1.IssueService/BatchUpdateIssuesStatus";
mod submit;
mod update;
pub(super) use update::labels as canonical_labels;
pub(super) const CREATE: &str = "/bytebase.v1.IssueService/CreateIssue";
pub(super) const UPDATE: &str = "/bytebase.v1.IssueService/UpdateIssue";
pub(super) const LIST: &str = "/bytebase.v1.IssueService/ListIssues";
pub(super) const SEARCH: &str = "/bytebase.v1.IssueService/SearchIssues";

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn incomplete_approval_and_rejection() {
        let mut a = json!({"approvalFindingDone":true,"approvalTemplate":{"flow":{"roles":["one","two"]}},"approvers":[{"status":"APPROVED"}]});
        assert_eq!(approval_status(&a), "PENDING");
        a["approvers"]
            .as_array_mut()
            .unwrap()
            .push(json!({"status":"REJECTED"}));
        assert_eq!(approval_status(&a), "REJECTED");
    }
}
