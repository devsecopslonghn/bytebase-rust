use super::{
    ConnectError, DRAFT, Input, REQUIRED, RequestDb, STALE, Value, approved, json, pipeline::Task,
    version,
};
use crate::store::request::Error;
use std::collections::HashSet;
use tokio_postgres::Transaction;

type Linked = Option<(i64, String)>;
struct Created {
    issue: Linked,
    automatic: Vec<i64>,
}

// A manual request needs its exact precondition error. The same
// decision after an automatic claim is an expected hold, not a failure.
enum Hold {
    Stale,
    Draft,
    Required,
}

async fn persist(
    tx: &Transaction<'_>,
    input: Input,
    tasks: Vec<Task>,
) -> Result<Result<Created, Hold>, Error> {
    let Input {
        automatic,
        project,
        plan,
        required,
        config,
        issue,
        approval,
    } = input;
    let key = format!("{project}/{plan}");
    tx.query_one("SELECT pg_advisory_xact_lock(1005,hashtext($1))", &[&key])
        .await?;
    let stale = || Ok(Err(Hold::Stale));
    if let Some(guard) = automatic {
        let Some(id) = issue else { return stale() };
        // ELIGIBLE validated the observed row. Reject any replacement,
        // deletion or insertion while resolving the target databases.
        let check = "SELECT xmin::text::bigint FROM plan_check_run WHERE project=$1 AND plan_id=$2 FOR SHARE";
        let current = tx
            .query_opt(check, &[&project, &plan])
            .await?
            .map(|r| r.get::<_, i64>(0));
        if current != guard.generation {
            return stale();
        }
        if guard.review_v2 {
            // A re-review can replace DONE without changing the plan version.
            let review =
                "SELECT status='DONE' AND COALESCE((payload->>'approvalInputVersion')::bigint,0)=$3
                FROM review_run WHERE project=$1 AND issue_id=$2 FOR SHARE";
            let row = tx
                .query_opt(review, &[&project, &id, &version(&config)])
                .await?;
            if !row.map_or(!guard.needs_review, |r| r.get::<_, bool>(0)) {
                return stale();
            }
        }
    }
    let linked = tx
        .query_opt(
            "SELECT id,status,payload::text FROM issue WHERE project=$1 AND plan_id=$2 FOR UPDATE",
            &[&project, &plan],
        )
        .await?;
    let current = tx
        .query_one(
            "SELECT config::text FROM plan WHERE project=$1 AND id=$2 AND NOT deleted FOR UPDATE",
            &[&project, &plan],
        )
        .await?;
    let current: Value = super::super::stored("bytebase.store.PlanConfig", current.get(0))
        .map_err(|_| Error::Other("invalid plan".into()))?;
    if version(&current) != version(&config) || current["specs"] != config["specs"] {
        return stale();
    }
    if automatic.is_some() {
        let Some(row) = linked.as_ref() else {
            return stale();
        };
        let id: i64 = row.get(0);
        // An earlier event may already have created this rollout or a
        // rerun may have replaced the check during target resolution.
        if current["hasRollout"] == true || issue != Some(id) || row.get::<_, &str>(1) == "CANCELED"
        {
            return stale();
        }
        let open = "SELECT 1 FROM issue_comment WHERE project=$1 AND issue_id=$2::bigint
            AND thread_state='OPEN' LIMIT 1";
        if tx.query_opt(open, &[&project, &id]).await?.is_some() {
            return stale();
        }
    }
    let issue = if let Some(row) = linked {
        let payload: Value = super::super::stored("bytebase.store.Issue", row.get(2))
            .map_err(|_| Error::Other("invalid issue".into()))?;
        if payload["draft"] == true {
            return Ok(Err(Hold::Draft));
        }
        let id: i64 = row.get(0);
        if (required || automatic.is_some())
            && (issue.is_some_and(|i| i != id || approval != payload["approval"])
                || !approved(&payload["approval"], version(&current)).unwrap_or(false))
        {
            return stale();
        }
        Some((id, row.get(1)))
    } else {
        if required && !super::has_release(&current) {
            return Ok(Err(Hold::Required));
        }
        None
    };
    if current["hasRollout"] != true {
        tx.query_one("UPDATE plan SET config=jsonb_set(config,'{hasRollout}','true'),updated_at=clock_timestamp()
            WHERE project=$1 AND id=$2 RETURNING id",&[&project,&plan]).await?;
    }
    let rows = tx
        .query(
            "SELECT instance,COALESCE(db_name,''),COALESCE(payload->>'sheetSha256',payload->>'sheet_sha256','')
          FROM task WHERE project=$1 AND plan_id=$2",
            &[&project, &plan],
        )
        .await?;
    let existing = rows
        .iter()
        .map(|r| {
            (
                r.get::<_, &str>(0),
                r.get::<_, &str>(1),
                r.get::<_, &str>(2),
            )
        })
        .collect::<HashSet<_>>();
    let mut tasks = tasks
        .into_iter()
        .filter(|t| {
            !existing.contains(&(
                t.instance.as_str(),
                t.database.as_str(),
                t.payload["sheetSha256"].as_str().unwrap_or_default(),
            ))
        })
        .peekable();
    let mut automatic = Vec::new();
    if tasks.peek().is_some() {
        let row=tx.query_one("SELECT workspace FROM project WHERE resource_id=$1 AND NOT deleted FOR NO KEY UPDATE",&[&project]).await?;
        let ws: &str = row.get(0);
        let mut id: i64 = tx
            .query_one(
                "SELECT greatest(coalesce(max(id),0),100) FROM task WHERE project=$1",
                &[&project],
            )
            .await?
            .get(0);
        let policies=tx.query("SELECT resource FROM policy WHERE workspace=$1 AND resource_type='ENVIRONMENT' AND type='ROLLOUT'
            AND payload @> '{\"automatic\":true}'",&[&ws]).await?;
        for task in tasks {
            id += 1;
            tx.query_one(
                "INSERT INTO task(project,id,plan_id,instance,db_name,environment,type,payload)
              VALUES ($1,$2,$3,$4,$5,$6,$7,$8::text::jsonb) RETURNING id",
                &[
                    &project,
                    &id,
                    &plan,
                    &task.instance,
                    &task.database,
                    &task.environment,
                    &task.kind,
                    &task.payload.to_string(),
                ],
            )
            .await
            .map_err(|e| {
                Error::Other(format!(
                    "failed to create tasks: failed to query: {}",
                    Error::Database(e)
                ))
            })?;
            if !task.environment.is_empty()
                && policies
                    .iter()
                    .any(|r| r.get::<_, &str>(0) == format!("environments/{}", task.environment))
            {
                automatic.push(id)
            }
        }
    }
    Ok(Ok(Created { issue, automatic }))
}

pub(super) async fn commit(
    db: &RequestDb,
    input: Input,
    tasks: Vec<Task>,
    actor: &str,
) -> Result<bool, ConnectError> {
    let automatic = input.automatic.is_some();
    let project = input.project.clone();
    let created = db
        .run(move |client| {
            Box::pin(async move {
                let tx = client.transaction().await?;
                let result = persist(&tx, input, tasks).await?;
                if result.is_ok() {
                    tx.commit().await?;
                }
                Ok(result)
            })
        })
        .await
        .map_err(|e| ConnectError::internal(format!("failed to create rollout tasks: {e}")))?;
    let created = match created {
        Ok(value) => value,
        Err(Hold::Stale | Hold::Draft) if automatic => return Ok(false),
        Err(block) => {
            return Err(ConnectError::failed_precondition(match block {
                Hold::Stale => STALE,
                Hold::Draft => DRAFT,
                Hold::Required => REQUIRED,
            }));
        }
    };
    if let Some((issue, status)) = created.issue {
        db.query("UPDATE issue SET status='DONE',updated_at=clock_timestamp() WHERE project=$1 AND id=$2 RETURNING id".into(),
            vec![Box::new(project.clone()),Box::new(issue)]).await.map_err(|_|ConnectError::internal("failed to update issue status"))?;
        let event = json!({"issueUpdate":{"fromStatus":status,"toStatus":"DONE"}});
        db.query("INSERT INTO issue_comment(creator,project,issue_id,payload) VALUES ($1,$2,$3::bigint,$4::text::jsonb) RETURNING issue_id".into(),
            vec![Box::new(actor.to_owned()),Box::new(project.clone()),Box::new(issue),Box::new(event.to_string())]).await.map_err(|_|ConnectError::internal("failed to create issue comment after changing the issue status"))?;
    }
    for id in created.automatic {
        super::super::runs::pending(db, &project, vec![id], None, None, false)
            .await
            .map_err(|_| {
                ConnectError::internal(format!("failed to create pending task runs for task {id}"))
            })?
    }
    Ok(true)
}
