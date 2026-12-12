use super::{
    AuthService, DELETE, Instance, READ, SessionPolicy, UNDELETE, convert, headers, internal,
    now_seconds, resource_ids,
};
use crate::{
    auth::{
        project_create::ProjectAudit,
        session_policy::Subscription,
        wire::bytebase::v1::{DeleteInstanceRequest, UndeleteInstanceRequest},
    },
    store::request::{Error, RequestDb},
};
use buffa_types::google::protobuf::Empty;
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::{Value, json};
use std::time::Instant;

struct Change {
    name: String,
    restore: bool,
    force: bool,
    purge: bool,
}

struct Target {
    ws: String,
    id: String,
    owner: Option<String>,
}

// Keep descendant cleanup in the same transaction as the final archived-row check.
async fn purge(tx: &deadpool_postgres::Transaction<'_>, target: &Target) -> Result<(), Error> {
    let id = &target.id;
    // Match resource components literally, including any underscore in the instance ID.
    for sql in [
        "DELETE FROM query_history WHERE starts_with(database, 'instances/' || $1::text || '/databases/') OR
            (split_part(database,'/',1)='projects' AND split_part(database,'/',3)='instances' AND split_part(database,'/',4)=$1 AND split_part(database,'/',5)='databases')",
        "DELETE FROM task_run_log l USING task_run r,task t WHERE l.project=r.project AND l.task_run_id=r.id AND r.project=t.project AND r.task_id=t.id AND t.instance=$1",
        "DELETE FROM task_run r USING task t WHERE r.project=t.project AND r.task_id=t.id AND t.instance=$1",
        "DELETE FROM task WHERE instance=$1",
        "DELETE FROM changelog WHERE instance=$1",
        "DELETE FROM sync_history WHERE instance=$1",
        "DELETE FROM revision WHERE instance=$1",
        "DELETE FROM db_schema WHERE instance=$1",
        "DELETE FROM db WHERE instance=$1"
    ]{tx.execute(sql,&[id]).await?;}
    if tx
        .execute(
            "DELETE FROM instance WHERE resource_id=$1 AND workspace=$2 AND deleted",
            &[id, &target.ws],
        )
        .await?
        != 1
    {
        return Err(Error::Other(
            "archived instance changed during purge".into(),
        ));
    }
    Ok(())
}

impl Target {
    async fn execute(
        &self,
        tx: &deadpool_postgres::Transaction<'_>,
        change: &Change,
        plan: &Subscription,
    ) -> Result<Result<Option<tokio_postgres::Row>, ConnectError>, Error> {
        let id = &self.id;
        let ws = &self.ws;
        let name = &change.name;
        tx.query_one("SELECT pg_advisory_xact_lock(1009,hashtext($1))", &[ws])
            .await?;
        let sql = format!(
            "{READ} WHERE i.workspace=$1 AND i.resource_id=$2 AND i.project IS NOT DISTINCT FROM $3::text FOR NO KEY UPDATE OF i"
        );
        let Some(row) = tx.query_opt(&sql, &[ws, id, &self.owner]).await? else {
            return Ok(Err(ConnectError::not_found(format!(
                "instance {name:?} not found"
            ))));
        };
        let deleted: bool = row.get(2);
        if change.restore && !deleted {
            return Ok(Ok(Some(row)));
        }
        if change.restore && tx.query_opt(
            "SELECT 1 FROM sample_instance_setup WHERE workspace=$1 AND deleted_at IS NOT NULL
            AND (COALESCE(payload->>'instanceId',payload->>'instance_id')=$2 OR EXISTS(
                SELECT FROM jsonb_array_elements(payload->'instances') item
                WHERE COALESCE(item->>'instanceId',item->>'instance_id')=$2))",&[ws,id]
        ).await?.is_some(){
            return Ok(Err(ConnectError::failed_precondition("expired sample instance cannot be restored")))
        }
        if change.force && self.owner.is_some() {
            return Ok(Err(ConnectError::invalid_argument(
                "force deletion is only supported for workspace instances",
            )));
        }
        if change.purge {
            if !deleted {
                return Ok(Err(ConnectError::failed_precondition(format!(
                    "instance {name:?} must be archived before it can be deleted"
                ))));
            }
            purge(tx, self).await?;
            return Ok(Ok(None));
        }
        let default = format!("default-{ws}");
        let transfer = !change.restore && !deleted && self.owner.is_none();
        if transfer && !change.force && tx.query_opt("SELECT 1 FROM db WHERE instance=$1 AND NOT deleted AND project NOT IN ('default',$2) LIMIT 1",&[id,&default]).await?.is_some(){
            return Ok(Err(ConnectError::failed_precondition("all databases should be transferred to the unassigned project before deleting the instance")))
        }
        let running=tx.query("SELECT r.project,r.id FROM task_run r JOIN task t ON t.project=r.project AND t.id=r.task_id WHERE t.instance=$1 AND r.status IN ('PENDING','AVAILABLE','RUNNING') ORDER BY r.project,r.id FOR UPDATE OF r",&[id]).await?.len();
        if running > 0 {
            let operation = if change.restore {
                "restoring"
            } else {
                "archiving"
            };
            return Ok(Err(ConnectError::failed_precondition(format!(
                "instance {id} has {running} active task run(s); cancel them or wait for them to finish before {operation}"
            ))));
        }
        if change.restore {
            let usage=tx.query_one("SELECT count(*),count(*) FILTER(WHERE (metadata->>'activation')::boolean) FROM instance WHERE workspace=$1 AND NOT deleted",&[ws]).await?;
            let limit = plan.instance_limit();
            if limit >= 0 && usage.get::<_, i64>(0) >= limit {
                return Ok(Err(ConnectError::resource_exhausted(format!(
                    "reached the maximum instance count {limit}"
                ))));
            }
            let data: Value =
                serde_json::from_str(row.get(4)).map_err(|e| Error::Other(e.to_string()))?;
            if data["activation"] == true
                && !plan.unified_instances()
                && usage.get::<_, i64>(1) >= i64::from(plan.active_instances)
            {
                return Ok(Err(ConnectError::resource_exhausted(format!(
                    "activation instance count has reached the limit ({})",
                    plan.active_instances
                ))));
            }
        }
        if transfer && change.force {
            let destination=tx.query_opt("SELECT resource_id FROM project WHERE workspace=$1 AND resource_id IN ($2,'default') AND NOT deleted ORDER BY resource_id=$2 DESC LIMIT 1 FOR UPDATE",&[ws,&default]).await?.ok_or_else(||Error::Other(format!("project {default:?} not found")))?;
            let project: &str = destination.get(0);
            tx.execute(
                "UPDATE db SET project=$1 WHERE instance=$2",
                &[&project, id],
            )
            .await?;
        }
        tx.execute("UPDATE instance SET deleted=$1,metadata=CASE WHEN $1 AND project IS NULL THEN metadata - 'activation' ELSE metadata END WHERE resource_id=$2 AND workspace=$3",&[&!change.restore,id,ws]).await?;
        if change.restore {
            return Ok(Ok(Some(tx.query_one(&sql, &[ws, id, &self.owner]).await?)));
        }
        Ok(Ok(None))
    }
}

impl AuthService {
    async fn change_instance(
        &self,
        ctx: &RequestContext,
        change: Change,
        request: Value,
    ) -> Result<Option<Instance>, ConnectError> {
        let started = Instant::now();
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, claims) = self.authenticate_access(&token).await?;
        let ws = &claims.workspace_id;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let name = &change.name;
        let (method, permission) = if change.restore {
            (UNDELETE, "bb.instances.undelete")
        } else {
            (DELETE, "bb.instances.delete")
        };
        let address = if let Ok([id]) = resource_ids(name, ["instances"]) {
            Some((None, id))
        } else {
            resource_ids(name, ["projects", "instances"])
                .ok()
                .map(|[p, id]| (Some(p), id))
        };
        let target = if let Some((owner, id)) = address {
            let target = Target {
                ws: ws.clone(),
                id: id.into(),
                owner: owner.map(str::to_owned),
            };
            let rows=db.query("SELECT 1 FROM instance WHERE workspace=$1 AND resource_id=$2 AND project IS NOT DISTINCT FROM $3::text".into(),vec![Box::new(ws.clone()),Box::new(target.id.clone()),Box::new(target.owner.clone())]).await.map_err(internal)?;
            if rows.is_empty() {
                return Err(ConnectError::not_found(format!(
                    "instance {name:?} not found"
                )));
            }
            Some(target)
        } else {
            None
        };
        self.authorize_project_principal(
            ctx,
            method,
            permission,
            std::slice::from_ref(name),
            &user,
            &claims,
        )
        .await?;
        let audit = ProjectAudit {
            started,
            method,
            request,
            resource: name.clone(),
            parent: target
                .as_ref()
                .and_then(|t| t.owner.as_ref())
                .map(|p| format!("projects/{p}"))
                .unwrap_or_else(|| format!("workspaces/{ws}")),
        };
        let result = if let Some(target) = target {
            let plan = SessionPolicy::new(self.pool.clone(), self.license.clone())
                .with_deadline(ctx.deadline())
                .effective(ws, now_seconds())
                .await;
            let unified = plan.unified_instances();
            db.run(move |client| {
                Box::pin(async move {
                    let tx = client.transaction().await?;
                    let result = target.execute(&tx, &change, &plan).await?;
                    if result.is_ok() {
                        tx.commit().await?
                    }
                    Ok(result)
                })
            })
            .await
            .map_err(internal)
            .and_then(|r| r)
            .and_then(|row| row.map(|r| convert(&r, unified)).transpose())
        } else {
            Err(ConnectError::invalid_argument(format!(
                "invalid instance name {name:?}"
            )))
        };
        let data = result
            .as_ref()
            .map(|r| r.as_ref().map(|i| json!(i)).unwrap_or_else(|| json!({})))
            .map_err(Clone::clone);
        audit.write(self, ctx, &user, claims, &data).await;
        result
    }
    pub(in crate::auth) async fn delete_instance(
        &self,
        ctx: RequestContext,
        req: DeleteInstanceRequest,
    ) -> ServiceResult<Empty> {
        self.change_instance(
            &ctx,
            Change {
                name: req.name.clone(),
                force: req.force,
                purge: req.purge,
                restore: false,
            },
            json!(req),
        )
        .await?;
        Ok(Response::new(Empty::default()))
    }
    pub(in crate::auth) async fn undelete_instance(
        &self,
        ctx: RequestContext,
        req: UndeleteInstanceRequest,
    ) -> ServiceResult<Instance> {
        self.change_instance(
            &ctx,
            Change {
                name: req.name.clone(),
                force: false,
                purge: false,
                restore: true,
            },
            json!(req),
        )
        .await?
        .map(Response::new)
        .ok_or_else(|| ConnectError::internal("missing restored instance"))
    }
}
