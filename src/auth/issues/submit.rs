//! Submit a database change draft under the same plan lock as creation.
use super::{
    ConnectError, Issue, RequestDb, SELECT, Value, create, issue, json,
    update::{Patch, labels},
};

pub(super) struct Submission {
    pub issue: Issue,
    pub events: Vec<Value>,
    pub approval: Option<crate::auth::plans::Completion>,
}

fn validate(config: &Value) -> Result<bool, ConnectError> {
    create::classify(config)?;
    let mut change = false;
    for (i, spec) in config["specs"].as_array().into_iter().flatten().enumerate() {
        let reference = spec["id"].as_str().filter(|s| !s.is_empty()).map_or_else(
            || format!("Plan spec at index {i}"),
            |id| format!("Plan spec {id:?}"),
        );
        let missing =
            |what| ConnectError::invalid_argument(format!("{reference} is missing {what}"));
        let db = &spec["createDatabaseConfig"];
        if db.is_object() {
            for (field, description) in [
                ("target", "create target"),
                ("database", "create database name"),
            ] {
                if db[field].as_str().unwrap_or_default().trim().is_empty() {
                    return Err(missing(description));
                }
            }
        } else {
            change = true;
            let db = &spec["changeDatabaseConfig"];
            if db["targets"].as_array().is_none_or(Vec::is_empty) {
                return Err(missing("change targets"));
            }
            if db["sheetSha256"].as_str().unwrap_or_default().is_empty() {
                return Err(missing("sheet"));
            }
        }
    }
    Ok(change)
}

const PLAN: &str = "SELECT pl.name,pl.deleted,pl.config::text,p.setting::text,
 EXISTS(SELECT FROM project_webhook WHERE project=pl.project)
 FROM plan pl JOIN project p ON p.resource_id=pl.project
 WHERE p.workspace=$1 AND pl.project=$2 AND pl.id=$3 FOR UPDATE OF pl";
const CHECK: &str = "SELECT status,result::text,xmin::text::bigint FROM plan_check_run
 WHERE project=$1 AND plan_id=$2 FOR UPDATE";
const SUBMIT: &str = "UPDATE issue SET updated_at=clock_timestamp(),
 payload=payload||jsonb_build_object('draft',false,'labels',$3::text::jsonb)
 WHERE project=$1 AND id=$2";

fn version(value: &Value) -> Result<i64, ConnectError> {
    let n = &value["approvalInputVersion"];
    if n.is_null() {
        return Ok(0);
    }
    n.as_i64()
        .or_else(|| n.as_str()?.parse().ok())
        .ok_or_else(|| ConnectError::internal("invalid approval version"))
}

fn check(
    plan: &Value,
    settings: &Value,
    status: &str,
    result: &Value,
) -> Result<i64, ConnectError> {
    let version_id = version(plan)?;
    if version_id != version(result)? {
        return Err(ConnectError::failed_precondition("Plan checks are stale"));
    }
    let enforce = settings["enforceSqlReview"] == true;
    let failed = || ConnectError::failed_precondition("Plan checks did not pass");
    match status {
        "AVAILABLE" | "RUNNING" => {
            return Err(ConnectError::failed_precondition(
                "Plan checks are still running",
            ));
        }
        "FAILED" | "CANCELED" if enforce => return Err(failed()),
        "FAILED" | "CANCELED" => {
            return Err(ConnectError::unimplemented(
                "submission after failed or canceled checks is pending",
            ));
        }
        "DONE" => {}
        _ => {
            return Err(ConnectError::failed_precondition(
                "Plan checks are not complete",
            ));
        }
    }
    if enforce
        && result["results"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|r| r["status"] == "ERROR" && r["type"] == "PLAN_CHECK_TYPE_STATEMENT_ADVISE")
    {
        return Err(failed());
    }
    Ok(version_id)
}

pub(super) async fn submit(
    db: &RequestDb,
    ws: String,
    p: String,
    id: i64,
    plan: Option<i64>,
    mut patch: Patch,
) -> Result<Submission, ConnectError> {
    let invalid =
        || ConnectError::failed_precondition("draft review issue must have a database Plan");
    let plan = plan.ok_or_else(invalid)?;
    db.run(move |client| {
        Box::pin(async move {
            let tx = client.transaction().await?;
            tx.query_one(create::PLAN_KEY, &[&format!("{p}/{plan}")])
                .await?;
            let query = format!(
                "{SELECT} WHERE p.workspace=$1 AND i.project=$2 AND i.id=$3 FOR UPDATE OF i"
            );
            let Some(row) = tx.query_opt(&query, &[&ws, &p, &id]).await? else {
                return Ok(Err(ConnectError::not_found(format!(
                    "issue {id} not found in project {p}"
                ))));
            };
            let old = match issue(&row) {
                Ok(item) => item,
                Err(e) => return Ok(Err(e)),
            };
            if !old.draft {
                return Ok(Ok(Submission {
                    issue: old,
                    events: vec![],
                    approval: None,
                }));
            }
            if row.get::<_, &str>(4) != "DATABASE_CHANGE"
                || row.get::<_, Option<i64>>(10) != Some(plan)
            {
                return Ok(Err(invalid()));
            }
            let Some(pl) = tx.query_opt(PLAN, &[&ws, &p, &plan]).await? else {
                return Ok(Err(ConnectError::not_found("plan not found")));
            };
            let (Ok(config), Ok(settings)) = (
                serde_json::from_str::<Value>(pl.get(2)),
                serde_json::from_str::<Value>(pl.get(3)),
            ) else {
                return Ok(Err(ConnectError::internal(
                    "invalid plan or project metadata",
                )));
            };
            let tags = patch.labels.clone().unwrap_or_else(|| labels(&old.labels));
            if row.get::<_, &str>(5) != "OPEN" {
                return Ok(Err(ConnectError::aborted(
                    "draft issue status changed while it was being submitted",
                )));
            }
            if old.title.trim().is_empty() || pl.get::<_, &str>(0).trim().is_empty() {
                return Ok(Err(ConnectError::invalid_argument(
                    "issue and Plan title are required",
                )));
            }
            if settings["forceIssueLabels"] == true && tags.is_empty() {
                return Ok(Err(ConnectError::invalid_argument("require issue labels")));
            }
            if pl.get::<_, bool>(1) {
                return Ok(Err(ConnectError::failed_precondition(
                    "cannot submit an issue for a closed Plan",
                )));
            }
            if config["hasRollout"] == true {
                return Ok(Err(ConnectError::failed_precondition(
                    "cannot submit an issue after rollout has started",
                )));
            }
            match validate(&config) {
                Err(e) => return Ok(Err(e)),
                Ok(false) => {
                    return Ok(Err(ConnectError::unimplemented(
                        "create database submission requires approval without checks",
                    )));
                }
                Ok(true) => {}
            }
            let Some(run) = tx.query_opt(CHECK, &[&p, &plan]).await? else {
                return Ok(Err(ConnectError::failed_precondition(
                    "Plan checks have not run",
                )));
            };
            let Ok(result) = serde_json::from_str::<Value>(run.get(1)) else {
                return Ok(Err(ConnectError::internal("invalid plan check result")));
            };
            let version = match check(&config, &settings, run.get(0), &result) {
                Ok(v) => v,
                Err(e) => return Ok(Err(e)),
            };
            if pl.get::<_, bool>(4) {
                return Ok(Err(ConnectError::unimplemented(
                    "issue creation webhook delivery is pending",
                )));
            }
            let mut events = patch.events(&old);
            events.push(json!({"reviewSubmission":{}}));
            let value = if tags.is_empty() {
                "null".to_owned()
            } else {
                json!(tags).to_string()
            };
            tx.execute(SUBMIT, &[&p, &id, &value]).await?;
            let updated = issue(&tx.query_one(&query, &[&ws, &p, &id]).await?);
            if updated.is_ok() {
                tx.commit().await?
            }
            Ok(updated.map(|issue| Submission {
                issue,
                events,
                approval: Some(crate::auth::plans::Completion {
                    project: p,
                    plan,
                    version,
                    generation: run.get(2),
                }),
            }))
        })
    })
    .await
    .map_err(|_| ConnectError::internal("failed to submit issue"))?
}
