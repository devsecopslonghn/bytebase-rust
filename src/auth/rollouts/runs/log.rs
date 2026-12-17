use super::{AuthService, Path, RequestDb};
use crate::auth::wire::bytebase::v1::{GetTaskRunLogRequest, TaskRunLog};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::{Value, json};
use std::collections::HashMap;

pub(crate) const LOG: &str = "/bytebase.v1.RolloutService/GetTaskRunLog";

// Preserve the distinction between a missing plan, a missing attempt and a run
// without logs. ctid orders ties on the append-only log just as in Go.
const LOGS: &str = "SELECT r.id,
 to_char(l.created_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'), l.payload::text
 FROM plan pl JOIN project p ON p.resource_id=pl.project
 LEFT JOIN (task_run r JOIN task t ON t.project=r.project AND t.id=r.task_id)
 ON r.project=pl.project AND t.plan_id=pl.id AND r.id=$4
 LEFT JOIN task_run_log l ON l.project=r.project AND l.task_run_id=r.id
 WHERE p.workspace=$1 AND pl.project=$2 AND pl.id=$3
 ORDER BY l.created_at,l.ctid";

#[derive(Default)]
struct Events {
    entries: Vec<Value>,
    open: HashMap<&'static str, Vec<usize>>,
}

impl Events {
    fn append(&mut self, time: &str, event: Value) {
        let Some(kind) = event["type"].as_str() else {
            return;
        };
        let base = kind
            .strip_suffix("_START")
            .or_else(|| kind.strip_suffix("_END"))
            .unwrap_or(kind);
        let key = match base {
            "SCHEMA_DUMP" => "schemaDump",
            "DATABASE_SYNC" => "databaseSync",
            "PRIOR_BACKUP" => "priorBackup",
            "COMPUTE_DIFF" => "computeDiff",
            "GHOST_MIGRATION" => "ghostMigration",
            "COMMAND_EXECUTE" | "COMMAND_RESPONSE" => "commandExecute",
            "TRANSACTION_CONTROL" => "transactionControl",
            "RETRY_INFO" => "retryInfo",
            "RELEASE_FILE_EXECUTE" => "releaseFileExecute",
            _ => return,
        };
        // Responses can interleave or nest. Only close the latest unfinished
        // operation of this kind, ignoring orphan responses.
        if kind.ends_with("_END") || kind == "COMMAND_RESPONSE" {
            let Some(i) = self.open.get_mut(key).and_then(Vec::pop) else {
                return;
            };
            let prev = &mut self.entries[i][key];
            if kind == "COMMAND_RESPONSE" {
                let mut response = event["commandResponse"].clone();
                response["logTime"] = json!(time);
                prev["response"] = response;
            } else {
                prev["endTime"] = json!(time);
                let end = &event[format!("{key}End")];
                for field in ["error", "priorBackupDetail"] {
                    if let Some(v) = end.get(field) {
                        prev[field] = v.clone()
                    }
                }
            }
            return;
        }
        let mut payload = event[key].clone();
        if kind.ends_with("_START") || kind == "COMMAND_EXECUTE" {
            self.open.entry(key).or_default().push(self.entries.len());
            if kind == "COMMAND_EXECUTE" {
                payload["logTime"] = json!(time)
            } else {
                payload = json!({"startTime":time})
            }
        }
        let mut entry = json!({"type":base,"logTime":time,"replicaId":event["replicaId"].as_str().unwrap_or_default()});
        entry[key] = payload;
        self.entries.push(entry);
    }
}

impl AuthService {
    pub(crate) async fn get_task_run_log(
        &self,
        ctx: RequestContext,
        req: GetTaskRunLogRequest,
    ) -> ServiceResult<TaskRunLog> {
        let access = self
            .authorize_projects(
                &ctx,
                LOG,
                "bb.taskRuns.list",
                std::slice::from_ref(&req.parent),
            )
            .await?;
        let path = Path::parse(&req.parent, true).map_err(|e| {
            ConnectError::invalid_argument(format!(
                "failed to get task run uid: {}",
                e.message.as_deref().unwrap_or_default()
            ))
        })?;
        let project = path.project;
        let plan = path.plan;
        let run = path.run.unwrap_or_default();
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let rows = db
            .query(
                LOGS.into(),
                vec![
                    Box::new(access.claims.workspace_id),
                    Box::new(project.to_owned()),
                    Box::new(plan),
                    Box::new(run),
                ],
            )
            .await
            .map_err(|_| ConnectError::invalid_argument("failed to list task run logs"))?;
        let Some(first) = rows.first() else {
            return Err(ConnectError::not_found(format!(
                "plan {plan} not found in project {project}"
            )));
        };
        if first.get::<_, Option<i64>>(0).is_none() {
            return Err(ConnectError::not_found(format!(
                "task run {run} not found in plan {plan}"
            )));
        }
        let mut events = Events::default();
        let invalid =
            |_| ConnectError::invalid_argument("failed to list task run logs: failed to unmarshal");
        for row in rows {
            if let Some(time) = row.get::<_, Option<&str>>(1) {
                events.append(
                    time,
                    super::super::stored("bytebase.store.TaskRunLog", row.get(2))
                        .map_err(invalid)?,
                )
            }
        }
        let log = serde_json::from_value(
            json!({"name":format!("{}/log",req.parent),"entries":events.entries}),
        )
        .map_err(invalid)?;
        Ok(Response::new(log))
    }
}
