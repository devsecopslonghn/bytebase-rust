use super::{
    AuthService, ConnectError, Path, RequestContext, RequestDb, Response, ServiceResult, Value,
    json,
};
use crate::auth::{
    instances::preview,
    wire::bytebase::v1::{GetTaskRunSessionRequest, TaskRunSession},
};
use std::time::Duration;
use tokio_postgres::{Config, NoTls, config::SslMode};

pub(crate) const SESSION: &str = "/bytebase.v1.RolloutService/GetTaskRunSession";
const TARGET: &str = "SELECT t.instance,i.metadata::text,t.type
 FROM plan pl JOIN project p ON p.resource_id=pl.project
 LEFT JOIN task t ON t.project=pl.project AND t.plan_id=pl.id AND t.id=$4
 LEFT JOIN instance i ON i.resource_id=t.instance AND i.workspace=p.workspace
 WHERE p.workspace=$1 AND pl.project=$2 AND pl.id=$3";

// Match the pinned Activity reader: direct neighbors only, ordered by PID.
// The last matching backend is the target when a run has several sessions.
const ACTIVITY: &str = r#"WITH target AS (
 SELECT pid FROM pg_catalog.pg_stat_activity WHERE application_name=$1 LIMIT 1
)
SELECT a.pid,pg_blocking_pids(a.pid),a.application_name,
 json_strip_nulls(json_build_object(
 'pid',a.pid::text,'query',a.query,'applicationName',a.application_name,
 'blockedByPids',pg_blocking_pids(a.pid)::text[],
 'state',a.state,'waitEventType',a.wait_event_type,'waitEvent',a.wait_event,
 'datname',a.datname,'usename',a.usename,'clientAddr',host(a.client_addr),
 'clientPort',a.client_port::text,
 'backendStart',to_char(a.backend_start AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
 'xactStart',to_char(a.xact_start AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
 'queryStart',to_char(a.query_start AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
 ))::text FROM pg_catalog.pg_stat_activity a
 WHERE a.application_name=$1 OR (SELECT pid FROM target)=ANY(pg_blocking_pids(a.pid))
 OR a.pid=ANY(pg_blocking_pids((SELECT pid FROM target))) ORDER BY a.pid"#;

async fn activity<T: tokio_postgres::tls::MakeTlsConnect<tokio_postgres::Socket>>(
    config: Config,
    tls: T,
    app: &str,
) -> Result<Value, ConnectError> {
    let (client, conn) = config.connect(tls).await.map_err(|_| {
        ConnectError::internal("failed to get driver: PostgreSQL connection failed")
    })?;
    let params: &[&(dyn tokio_postgres::types::ToSql + Sync)] = &[&app];
    let rows = tokio::select! {
        result=client.query(ACTIVITY,params)=>result.map_err(|_|ConnectError::internal("failed to get session: failed to query rows"))?,
        _=conn=>return Err(ConnectError::internal("PostgreSQL connection closed")),
    };
    let mut data = json!({});
    if let Some(target) = rows.iter().rfind(|r| r.get::<_, &str>(2) == app) {
        let pid: i32 = target.get(0);
        let parents: Vec<i32> = target.get(1);
        let mut blocked = Vec::new();
        let mut blocking = Vec::new();
        for row in rows {
            let other: i32 = row.get(0);
            let session: Value = serde_json::from_str(row.get(3))
                .map_err(|_| ConnectError::internal("invalid task session"))?;
            if other == pid {
                data["session"] = session
            } else if row.get::<_, Vec<i32>>(1).contains(&pid) {
                blocked.push(session)
            } else if parents.contains(&other) {
                blocking.push(session)
            }
        }
        data["blockedSessions"] = json!(blocked);
        data["blockingSessions"] = json!(blocking);
    }
    Ok(data)
}

impl AuthService {
    pub(crate) async fn get_task_run_session(
        &self,
        ctx: RequestContext,
        req: GetTaskRunSessionRequest,
    ) -> ServiceResult<TaskRunSession> {
        let access = self
            .authorize_projects(
                &ctx,
                SESSION,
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
        // GetTaskRun ignores the supplied task after validating it. The session
        // handler needs that ID to locate the admin connection.
        let task = super::numeric(req.parent.rsplit('/').nth(2).unwrap_or_default(), "task")?;
        let project = path.project;
        let plan = path.plan;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let rows = db
            .query(
                TARGET.into(),
                vec![
                    Box::new(access.claims.workspace_id),
                    Box::new(project.to_owned()),
                    Box::new(plan),
                    Box::new(task),
                ],
            )
            .await
            .map_err(|_| ConnectError::internal("failed to get task"))?;
        let row = rows.first().ok_or_else(|| {
            ConnectError::not_found(format!("plan {plan} not found in project {project}"))
        })?;
        let id = row.get::<_, Option<&str>>(0).ok_or_else(|| {
            ConnectError::not_found(format!("task {task} not found in plan {plan}"))
        })?;
        let kind: &str = row.get(2);
        if !matches!(
            kind,
            "DATABASE_CREATE" | "DATABASE_MIGRATE" | "TASK_TYPE_UNSPECIFIED"
        ) {
            return Err(ConnectError::internal(format!(
                "failed to get task: failed to list tasks: invalid task type string: {kind}"
            )));
        }
        let meta: Value = serde_json::from_str(row.get::<_, Option<&str>>(1).unwrap_or_default())
            .map_err(|_| ConnectError::internal("failed to get instance"))?;
        let source = meta["dataSources"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|s| s["type"] == "ADMIN")
            .ok_or_else(|| {
                ConnectError::internal(format!(
                    "failed to get driver: admin data source not found for instance {id:?}"
                ))
            })?;
        // The Go driver opens these password connections lazily and checks
        // ActivityReader before any session lookup.
        if matches!(meta["engine"].as_str(), Some("MYSQL" | "MARIADB" | "REDIS"))
            && source["useSsl"] != true
            && matches!(
                source["authenticationType"].as_str(),
                None | Some("PASSWORD")
            )
            && source.as_object().is_some_and(|fields| {
                fields.keys().all(|k| {
                    matches!(
                        k.as_str(),
                        "id" | "type"
                            | "host"
                            | "port"
                            | "username"
                            | "obfuscatedPassword"
                            | "authenticationType"
                            | "useSsl"
                    )
                })
            })
        {
            if meta["engine"] != "REDIS" {
                let host = source["host"].as_str().unwrap_or_default().trim();
                let missing = if source["username"].as_str().is_none_or(str::is_empty) {
                    Some("user")
                } else if host.is_empty() {
                    Some("host")
                } else if !host.starts_with('/')
                    && source["port"]
                        .as_str()
                        .unwrap_or_default()
                        .trim()
                        .is_empty()
                {
                    Some("port")
                } else {
                    None
                };
                if let Some(field) = missing {
                    return Err(ConnectError::internal(format!(
                        "failed to get driver: {field} must be set"
                    )));
                }
            }
            return Err(ConnectError::internal(
                "failed to get session: session monitoring is only supported for PostgreSQL and CockroachDB",
            ));
        }
        if meta["engine"] != "POSTGRES" {
            return Err(ConnectError::unimplemented(
                "session driver unavailable for this engine",
            ));
        }
        let config = preview::connection(source, &self.secret)?;
        let app = format!("bytebase-taskrun-{}", path.run.unwrap_or_default());
        let budget = ctx
            .deadline()
            .map(|end| end.saturating_duration_since(std::time::Instant::now()))
            .unwrap_or(Duration::from_secs(10))
            .min(Duration::from_secs(10));
        let data = tokio::time::timeout(budget, async {
            if config.get_ssl_mode() == SslMode::Require {
                activity(
                    config,
                    preview::connector(source, &self.secret).await?,
                    &app,
                )
                .await
            } else {
                activity(config, NoTls, &app).await
            }
        })
        .await
        .map_err(|_| ConnectError::deadline_exceeded("PostgreSQL connection timed out"))??;
        serde_json::from_value(json!({"name":format!("{}/session",req.parent),"postgres":data}))
            .map(Response::new)
            .map_err(|_| ConnectError::internal("failed to convert task run session"))
    }
}
