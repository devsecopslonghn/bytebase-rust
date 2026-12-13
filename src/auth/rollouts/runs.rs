mod rollback;
pub(crate) use rollback::ROLLBACK;
mod session;
pub(crate) use session::SESSION;
mod batch;
pub(crate) use batch::RUN;
pub(super) use batch::pending;
pub(super) mod skip;
pub(crate) use skip::SKIP;
mod cancel;
pub(crate) use cancel::CANCEL;
mod log;
use super::{AuthService, Page, RequestDb, resource_ids};
use crate::auth::wire::bytebase::v1::{
    GetTaskRunRequest, ListTaskRunsRequest, ListTaskRunsResponse, TaskRun,
};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
pub(crate) use log::LOG;
use serde_json::{Value, json};

pub(crate) const GET: &str = "/bytebase.v1.RolloutService/GetTaskRun";
pub(crate) const LIST: &str = "/bytebase.v1.RolloutService/ListTaskRuns";

const RUNS: &str = "SELECT r.id,COALESCE(r.creator,''),r.status,t.id,COALESCE(t.environment,''),
 to_char(r.created_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
 to_char(r.updated_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
 to_char(r.started_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
 to_char(r.run_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
 r.result::text,r.payload::text
 FROM task_run r JOIN task t ON t.project=r.project AND t.id=r.task_id
 JOIN project p ON p.resource_id=r.project
 WHERE p.workspace=$1 AND r.project=$2 AND t.plan_id=$3
 AND ($4::text IS NULL OR t.environment=$4)
 AND ($5::bigint IS NULL OR t.id=$5)
 AND ($6::bigint IS NULL OR r.id=$6)
 ORDER BY r.id LIMIT $7::int OFFSET $8::int";

struct Path<'a> {
    project: &'a str,
    plan: i64,
    environment: Option<&'a str>,
    task: Option<i64>,
    run: Option<i64>,
}

fn numeric(raw: &str, kind: &str) -> Result<i64, ConnectError> {
    raw.parse()
        .map_err(|_| ConnectError::invalid_argument(format!("invalid {kind} ID {raw:?}")))
}

impl<'a> Path<'a> {
    fn parse(name: &'a str, single: bool) -> Result<Self, ConnectError> {
        let kind = if single { "task run" } else { "task" };
        let mut parts = name.split("/rollout");
        let prefix = parts.next().unwrap_or_default();
        let suffix = parts
            .next()
            .filter(|_| parts.next().is_none())
            .ok_or_else(|| {
                ConnectError::invalid_argument(format!("invalid rollout {kind} name {name:?}"))
            })?;
        let [project, id] = resource_ids(prefix, ["projects", "plans"])?;
        let plan = numeric(id, "plan")?;
        let segments = suffix
            .strip_prefix('/')
            .unwrap_or(suffix)
            .split('/')
            .collect::<Vec<_>>();
        let invalid =
            || ConnectError::invalid_argument(format!("invalid {kind} suffix {suffix:?}"));
        let ["stages", env, "tasks", task, rest @ ..] = segments.as_slice() else {
            return Err(invalid());
        };
        if single {
            let ["taskRuns", run] = rest else {
                return Err(invalid());
            };
            // The pinned handler validates the task ID, then looks up by project,
            // plan and run ID. Return the canonical path from the joined task.
            numeric(task, "task")?;
            return Ok(Self {
                project,
                plan,
                environment: Some(env),
                task: None,
                run: Some(numeric(run, "task run")?),
            });
        }
        if !rest.is_empty() {
            return Err(invalid());
        }
        Ok(Self {
            project,
            plan,
            environment: (*env != "-").then_some(*env),
            task: if *task == "-" {
                None
            } else {
                Some(numeric(task, "task")?)
            },
            run: None,
        })
    }

    async fn page(
        &self,
        db: &RequestDb,
        ws: &str,
        size: i32,
        token: &str,
    ) -> Result<ListTaskRunsResponse, ConnectError> {
        let project = self.project;
        let plan = self.plan;
        let sql = "SELECT 1 FROM plan pl JOIN project p ON p.resource_id=pl.project
                 WHERE p.workspace=$1 AND pl.project=$2 AND pl.id=$3";
        let args: crate::store::request::Parameters = vec![
            Box::new(ws.to_owned()),
            Box::new(project.to_owned()),
            Box::new(plan),
        ];
        let rows = db
            .query(sql.into(), args)
            .await
            .map_err(|_| ConnectError::internal("failed to get rollout"))?;
        if rows.is_empty() {
            return Err(ConnectError::not_found(format!(
                "rollout {plan} not found in project {project}"
            )));
        }
        let page = Page::parse(if size <= 0 { 1000 } else { size }, token, 1000)
            .map_err(ConnectError::invalid_argument)?;
        let params: crate::store::request::Parameters = vec![
            Box::new(ws.to_owned()),
            Box::new(project.to_owned()),
            Box::new(plan),
            Box::new(
                self.environment
                    .filter(|_| self.run.is_none())
                    .map(str::to_owned),
            ),
            Box::new(self.task),
            Box::new(self.run),
            Box::new(page.limit + 1),
            Box::new(page.offset),
        ];
        let mut rows = db.query(RUNS.into(), params).await.map_err(|_| {
            ConnectError::internal(if self.run.is_some() {
                "failed to get task run"
            } else {
                "failed to list task runs"
            })
        })?;
        let mut result = ListTaskRunsResponse::default();
        if rows.len() > page.limit as usize {
            rows.pop();
            result.next_page_token = page.next_token()
        }
        for row in &rows {
            result.task_runs.push(self.convert(row)?)
        }
        Ok(result)
    }

    fn convert(&self, row: &tokio_postgres::Row) -> Result<TaskRun, ConnectError> {
        let project = self.project;
        let plan = self.plan;
        let id: i64 = row.get(0);
        let task: i64 = row.get(3);
        let env: &str = row.get(4);
        let stage = if env.is_empty() { "-" } else { env };
        let invalid = |_| ConnectError::internal("failed to convert task run");
        let data: Value =
            super::stored("bytebase.store.TaskRunResult", row.get(9)).map_err(invalid)?;
        let payload: Value =
            super::stored("bytebase.store.TaskRunPayload", row.get(10)).map_err(invalid)?;
        let mut out = json!({"name":format!("projects/{project}/plans/{plan}/rollout/stages/{stage}/tasks/{task}/taskRuns/{id}"),
     "creator":format!("users/{}",row.get::<_,&str>(1)),
     "status":row.get::<_,&str>(2)});
        for (i, key) in [
            (5, "createTime"),
            (6, "updateTime"),
            (7, "startTime"),
            (8, "runTime"),
        ] {
            if let Some(t) = row.get::<_, Option<&str>>(i) {
                out[key] = json!(t)
            }
        }
        for key in ["detail", "hasPriorBackup"] {
            if let Some(v) = data.get(key) {
                out[key] = v.clone()
            }
        }
        if let Some(info) = payload.get("schedulerInfo") {
            let mut scheduler = json!({});
            if let Some(t) = info.get("reportTime") {
                scheduler["reportTime"] = t.clone()
            }
            if let Some(limit) = info["waitingCause"].get("parallelTasksLimit") {
                scheduler["waitingCause"] = json!({"parallelTasksLimit":limit})
            }
            out["schedulerInfo"] = scheduler;
        }
        serde_json::from_value(out).map_err(invalid)
    }
}

impl AuthService {
    pub(crate) async fn get_task_run(
        &self,
        ctx: RequestContext,
        req: GetTaskRunRequest,
    ) -> ServiceResult<TaskRun> {
        let access = self
            .authorize_projects(
                &ctx,
                GET,
                "bb.taskRuns.list",
                std::slice::from_ref(&req.name),
            )
            .await?;
        let path = Path::parse(&req.name, true)?;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let mut result = path.page(&db, &access.claims.workspace_id, 1, "").await?;
        let run = result.task_runs.pop().ok_or_else(|| {
            ConnectError::not_found(format!(
                "task run {} not found in rollout {}",
                path.run.unwrap_or_default(),
                path.plan
            ))
        })?;
        Ok(Response::new(run))
    }
    pub(crate) async fn list_task_runs(
        &self,
        ctx: RequestContext,
        req: ListTaskRunsRequest,
    ) -> ServiceResult<ListTaskRunsResponse> {
        let access = self
            .authorize_projects(
                &ctx,
                LIST,
                "bb.taskRuns.list",
                std::slice::from_ref(&req.parent),
            )
            .await?;
        let path = Path::parse(&req.parent, false)?;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let result = path
            .page(
                &db,
                &access.claims.workspace_id,
                req.page_size,
                &req.page_token,
            )
            .await?;
        Ok(Response::new(result))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stage_and_task_wildcards_are_independent() {
        let path = Path::parse("projects/alpha/plans/12/rollout/stages/-/tasks/4", false).unwrap();
        assert_eq!(path.environment, None);
        assert_eq!(path.task, Some(4));
        let path =
            Path::parse("projects/alpha/plans/12/rollout/stages/test/tasks/-", false).unwrap();
        assert_eq!(path.environment, Some("test"));
        assert_eq!(path.task, None);
    }
}
