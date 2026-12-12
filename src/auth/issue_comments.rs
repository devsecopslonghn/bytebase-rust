use super::{
    projects::resource_ids,
    service::AuthService,
    wire::bytebase::v1::{
        GetIssueCommentRequest, IssueComment, ListIssueCommentsRequest, ListIssueCommentsResponse,
    },
};
use crate::store::{issue_comment_filter::roots, pagination::Page, request::RequestDb};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::{Value, json};

pub(super) const GET: &str = "/bytebase.v1.IssueService/GetIssueComment";
pub(super) const LIST: &str = "/bytebase.v1.IssueService/ListIssueComments";
const PERMISSION: &str = "bb.issueComments.list";

pub(super) fn issue_id(id: &str) -> Result<i64, ConnectError> {
    id.parse()
        .map_err(|_| ConnectError::invalid_argument(format!("invalid issue ID {id:?}")))
}

struct Scope {
    db: RequestDb,
    workspace: String,
    project: String,
    issue: i64,
    parent: String,
}

impl Scope {
    async fn check(&self, list: bool) -> Result<(), ConnectError> {
        let rows=self.db.query("SELECT 1 FROM issue i JOIN project p ON p.resource_id=i.project WHERE p.workspace=$1 AND i.project=$2 AND i.id=$3".into(),vec![Box::new(self.workspace.clone()),Box::new(self.project.clone()),Box::new(self.issue)]).await.map_err(|_|ConnectError::internal("failed to get issue"))?;
        if rows.is_empty() {
            return Err(ConnectError::not_found(if list {
                format!("issue {:?} not found", self.parent)
            } else {
                format!("issue {} not found in project {}", self.issue, self.project)
            }));
        }
        Ok(())
    }
    async fn read(
        &self,
        id: Option<String>,
        roots: Option<Vec<String>>,
        limit: i32,
        offset: i32,
    ) -> Result<Vec<tokio_postgres::Row>, ConnectError> {
        self.db
            .query(
                "SELECT c.resource_id,c.creator,c.parent_id,c.thread_state,c.payload::text,
 to_char(c.created_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
 to_char(c.updated_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
 FROM issue_comment c JOIN project p ON p.resource_id=c.project
 WHERE p.workspace=$1 AND c.project=$2 AND c.issue_id=$3::bigint
 AND CASE WHEN $4::text IS NOT NULL THEN c.resource_id=$4
 WHEN $5::text[] IS NULL THEN c.parent_id IS NULL ELSE c.parent_id=ANY($5) END
 ORDER BY c.created_at,c.resource_id LIMIT $6::int OFFSET $7::int"
                    .into(),
                vec![
                    Box::new(self.workspace.clone()),
                    Box::new(self.project.clone()),
                    Box::new(self.issue),
                    Box::new(id),
                    Box::new(roots),
                    Box::new(limit),
                    Box::new(offset),
                ],
            )
            .await
            .map_err(|_| ConnectError::internal("failed to list issue comments"))
    }
    fn convert(&self, row: &tokio_postgres::Row) -> Result<IssueComment, ConnectError> {
        let name = |id: &str| format!("{}/issueComments/{id}", self.parent);
        let payload: Value = serde_json::from_str(row.get(4))
            .map_err(|_| ConnectError::internal("invalid issue comment"))?;
        let mut out = json!({"name":name(row.get(0)),"createTime":row.get::<_,&str>(5),"updateTime":row.get::<_,&str>(6)});
        if let Some(email) = row.get::<_, Option<&str>>(1).filter(|s| !s.is_empty()) {
            out["creator"] = json!(format!("users/{email}"))
        }
        if let Some(id) = row.get::<_, Option<&str>>(2) {
            out["root"] = json!(name(id))
        }
        if let Some(state) = row.get::<_, Option<&str>>(3) {
            out["threadState"] = json!(state)
        }
        for field in [
            "comment",
            "approval",
            "issueUpdate",
            "reviewSubmission",
            "reviewRunCompletion",
            "planUpdate",
        ] {
            if let Some(value) = payload.get(field) {
                out[field] = value.clone()
            }
        }
        if let Some(metadata) = payload["reviewMetadata"].as_object() {
            out["reviewMetadata"] = json!({});
            for field in [
                "ruleType",
                "priority",
                "targets",
                "superseded",
                "attempt",
                "codes",
                "title",
            ] {
                if let Some(value) = metadata.get(field) {
                    out["reviewMetadata"][field] = value.clone();
                }
            }
        }
        if let Some(anchor) = payload.get("statementAnchor") {
            let mut anchor = anchor.clone();
            if let Some(spec) = anchor.as_object_mut().and_then(|m| m.remove("specId")) {
                anchor["spec"] = spec
            }
            out["statementAnchor"] = anchor;
        }
        for side in ["fromSpecs", "toSpecs"] {
            if let Some(specs) = out
                .get_mut("planUpdate")
                .and_then(|v| v.get_mut(side))
                .and_then(Value::as_array_mut)
            {
                for spec in specs {
                    if let Some(config) = spec
                        .get_mut("changeDatabaseConfig")
                        .and_then(Value::as_object_mut)
                        && let Some(sha) = config.remove("sheetSha256")
                        && let Some(sha) = sha.as_str().filter(|s| !s.is_empty())
                    {
                        config.insert(
                            "sheet".into(),
                            json!(format!("projects/{}/sheets/{sha}", self.project)),
                        );
                    }
                }
            }
        }
        serde_json::from_value(out)
            .map_err(|_| ConnectError::internal("failed to convert issue comment"))
    }
}

impl AuthService {
    pub(super) async fn get_issue_comment(
        &self,
        ctx: RequestContext,
        req: GetIssueCommentRequest,
    ) -> ServiceResult<IssueComment> {
        let access = self
            .authorize_projects(&ctx, GET, PERMISSION, std::slice::from_ref(&req.name))
            .await?;
        let invalid = |e: ConnectError| {
            ConnectError::invalid_argument(format!(
                "invalid comment name {:?}: {}",
                req.name,
                e.message.unwrap_or_default()
            ))
        };
        let [p, i, id] =
            resource_ids(&req.name, ["projects", "issues", "issueComments"]).map_err(invalid)?;
        let issue = issue_id(i).map_err(invalid)?;
        let scope = Scope {
            db: RequestDb::new(self.pool.clone(), ctx.deadline()),
            workspace: access.claims.workspace_id,
            project: p.to_owned(),
            issue,
            parent: format!("projects/{p}/issues/{issue}"),
        };
        scope.check(false).await?;
        let rows = scope.read(Some(id.to_owned()), None, 1, 0).await?;
        let row = rows.first().ok_or_else(|| {
            ConnectError::not_found(format!("issue comment {:?} not found", req.name))
        })?;
        scope.convert(row).map(Response::new)
    }
    pub(super) async fn list_issue_comments(
        &self,
        ctx: RequestContext,
        req: ListIssueCommentsRequest,
    ) -> ServiceResult<ListIssueCommentsResponse> {
        let access = self
            .authorize_projects(&ctx, LIST, PERMISSION, std::slice::from_ref(&req.parent))
            .await?;
        if req.page_size < 0 {
            return Err(ConnectError::invalid_argument(format!(
                "page size must be non-negative: {}",
                req.page_size
            )));
        }
        let [p, i] = resource_ids(&req.parent, ["projects", "issues"])?;
        let issue = issue_id(i)?;
        let roots = roots(&req.filter, p, issue).map_err(ConnectError::invalid_argument)?;
        let scope = Scope {
            db: RequestDb::new(self.pool.clone(), ctx.deadline()),
            workspace: access.claims.workspace_id,
            project: p.to_owned(),
            issue,
            parent: req.parent,
        };
        scope.check(true).await?;
        let page = Page::parse(req.page_size, &req.page_token, 1000)
            .map_err(ConnectError::invalid_argument)?;
        let rows = scope.read(None, roots, page.limit + 1, page.offset).await?;
        let next_page_token = if rows.len() > page.limit as usize {
            page.next_token()
        } else {
            String::new()
        };
        let issue_comments = rows
            .iter()
            .take(page.limit as usize)
            .map(|r| scope.convert(r))
            .collect::<Result<_, _>>()?;
        Ok(Response::new(ListIssueCommentsResponse {
            issue_comments,
            next_page_token,
            ..Default::default()
        }))
    }
}

mod create;
pub(super) const CREATE: &str = "/bytebase.v1.IssueService/CreateIssueComment";
mod update;
pub(super) const UPDATE: &str = "/bytebase.v1.IssueService/UpdateIssueComment";
