//! Create a JIT request and persist the approval finding before starting the issue.
use super::*;
use crate::{
    auth::{
        issues::{LOCK_ISSUE_PROJECT, NEXT_ISSUE_ID, complete_access_request},
        project_create::ProjectAudit,
        projections::projection_statements,
        session_policy::{SessionPolicy, duration, now_seconds},
        wire::bytebase::v1::CreateAccessGrantRequest,
    },
    store::{metadata_json, request::Error},
};

fn unsupported() -> ConnectError {
    ConnectError::unimplemented("unsupported access grant query or approval rule")
}

// Evaluate the supported conditions in source order. Unknown expressions must
// never become a missing template and silently approve an access request.
fn finding(workflow: &Value, grant: &AccessGrant) -> Result<Value, ConnectError> {
    grant_finding(workflow, Some((grant.unmask, grant.export)))
}

// Access requests have two Boolean factors. For role requests only
// constant rules are supported here, including workspace fallbacks.
pub(in crate::auth) fn grant_finding(
    workflow: &Value,
    access: Option<(bool, bool)>,
) -> Result<Value, ConnectError> {
    let mut result = json!({"approvalFindingDone":true});
    let Some(rules) = workflow["rules"].as_array() else {
        return Ok(result);
    };
    let primary = if access.is_some() {
        "REQUEST_ACCESS"
    } else {
        "REQUEST_ROLE"
    };
    for source in [primary, "SOURCE_UNSPECIFIED"] {
        for rule in rules {
            if rule["source"].as_str().unwrap_or("SOURCE_UNSPECIFIED") != source {
                continue;
            }
            let condition = rule["condition"]["expression"].as_str().unwrap_or("");
            let applies = match condition {
                "" | "false" => false,
                "true" => true,
                "request.unmask" if source == "REQUEST_ACCESS" => access.ok_or_else(unsupported)?.0,
                "request.data_export" if source == "REQUEST_ACCESS" => {
                    access.ok_or_else(unsupported)?.1
                }
                _ => return Err(unsupported()),
            };
            if applies {
                let template = &rule["template"];
                if !template["flow"]["roles"]
                    .as_array()
                    .is_some_and(|v| !v.is_empty())
                {
                    return Err(unsupported());
                }
                result["approvalTemplate"] = template.clone();
                return Ok(result);
            }
        }
    }
    Ok(result)
}

fn cap(profile: &str, payload: &Value, expiry: Option<&str>) -> Result<(), ConnectError> {
    let profile = metadata_json::decode("bytebase.store.WorkspaceProfileSetting", profile)
        .map_err(internal)?;
    if !profile.has_field_by_name("maximum_request_expiration") {
        return Ok(());
    }
    let (_, ns) = duration(&profile, "maximum_request_expiration");
    let exceeds = if let Some(expiry) = expiry {
        let until = chrono::DateTime::parse_from_rfc3339(expiry).map_err(internal)?;
        until.signed_duration_since(chrono::Utc::now()) > chrono::Duration::nanoseconds(ns)
    } else {
        let grant =
            metadata_json::decode("bytebase.store.AccessGrantPayload", &payload.to_string())
                .map_err(internal)?;
        duration(&grant, "requested_duration").1 > ns
    };
    if exceeds {
        let seconds = ns / 1_000_000_000;
        if ns < 1_000_000_000 || ns % 1_000_000_000 != 0 {
            return Err(unsupported());
        }
        let mut display = String::new();
        if seconds >= 3600 {
            display.push_str(&format!("{}h", seconds / 3600));
        }
        if seconds >= 60 {
            display.push_str(&format!("{}m", seconds / 60 % 60));
        }
        display.push_str(&format!("{}s", seconds % 60));
        return Err(ConnectError::invalid_argument(format!(
            "expiration exceeds maximum access grant expiration {display}"
        )));
    }
    Ok(())
}

async fn validate_targets(
    db: &RequestDb,
    ws: &str,
    project: &str,
    targets: &[String],
) -> Result<(), ConnectError> {
    let rows=db.query_static(
        "SELECT setting::text FROM project WHERE workspace=$1 AND resource_id=$2 AND NOT deleted",
        vec![Box::new(ws.to_owned()),Box::new(project.to_owned())]).await.map_err(internal)?;
    let row = rows
        .first()
        .ok_or_else(|| ConnectError::not_found(format!("project {project:?} not found")))?;
    let setting: Value = serde_json::from_str(row.get(0)).map_err(internal)?;
    let mut supported = true;
    for name in targets {
        let (owner, instance, database) =
            if let Ok([i, d]) = resource_ids(name, ["instances", "databases"]) {
                (None, i, d)
            } else {
                let [p, i, d] = resource_ids(name, ["projects", "instances", "databases"])
                    .map_err(|err| {
                        ConnectError::invalid_argument(format!(
                            "invalid target {name:?}: {}",
                            err.message.unwrap_or_default()
                        ))
                    })?;
                (Some(p), i, d)
            };
        let missing = || {
            ConnectError::not_found(format!(
                "database {name:?} not found in project {project:?}"
            ))
        };
        if owner.is_some_and(|p| p != project) {
            return Err(missing());
        }
        let targets=db.query_static("SELECT i.project,i.deleted,i.metadata->>'engine'
            FROM db d JOIN instance i ON i.resource_id=d.instance
            WHERE i.workspace=$1 AND d.project=$2 AND d.instance=$3 AND d.name=$4 AND NOT d.deleted",
            vec![Box::new(ws.to_owned()),Box::new(project.to_owned()),Box::new(instance.to_owned()),Box::new(database.to_owned())]).await.map_err(internal)?;
        let target = targets.first().ok_or_else(missing)?;
        if target.get::<_, bool>(1) {
            return Err(ConnectError::not_found(format!(
                "instance {instance:?} not found"
            )));
        }
        if target.get::<_, Option<&str>>(0) != owner {
            return Err(ConnectError::invalid_argument(format!(
                "target {name:?} is not canonical for its instance"
            )));
        }
        supported &= target.get::<_, Option<&str>>(2) == Some("POSTGRES");
    }
    if setting["allowJustInTimeAccess"] != true {
        return Err(ConnectError::failed_precondition(format!(
            "just-in-time access is off for project {project:?}, so an access grant there would not apply; a project owner can turn on \"Allow access grants\" in the project settings"
        )));
    }
    if !supported {
        return Err(unsupported());
    }
    Ok(())
}

impl AuthService {
    pub(in crate::auth) async fn create_access_grant(
        &self,
        ctx: RequestContext,
        req: CreateAccessGrantRequest,
    ) -> ServiceResult<AccessGrant> {
        let started = std::time::Instant::now();
        let access = self
            .authorize_projects(
                &ctx,
                CREATE,
                "bb.accessGrants.create",
                std::slice::from_ref(&req.parent),
            )
            .await?;
        let ws = &access.claims.workspace_id;
        let result = async {
            let plan = SessionPolicy::new(self.pool.clone(), self.license.clone())
                .with_deadline(ctx.deadline())
                .effective(ws, now_seconds())
                .await;
            if !plan.feature_enabled("FEATURE_JIT") {
                return Err(ConnectError::permission_denied(
                    "feature FEATURE_JIT is a ENTERPRISE feature, please upgrade to access it",
                ));
            }
            let [project] = resource_ids(&req.parent, ["projects"])?;
            let grant = req
                .access_grant
                .as_option()
                .ok_or_else(|| ConnectError::invalid_argument("access_grant is required"))?;
            for (absent, field) in [
                (grant.targets.is_empty(), "targets"),
                (grant.query.is_empty(), "query"),
                (grant.reason.is_empty(), "reason"),
            ] {
                if absent {
                    return Err(ConnectError::invalid_argument(format!(
                        "{field} is required"
                    )));
                }
            }
            if grant.targets.len() > 64 || grant.query.len() > 65536 {
                return Err(unsupported());
            }
            let db = RequestDb::new(self.pool.clone(), ctx.deadline());
            validate_targets(&db, ws, project, &grant.targets).await?;
            if projection_statements(&grant.query).is_none() {
                return Err(unsupported());
            }
            persist(&db, ws, project, &access.user.email, grant).await
        }
        .await;
        ProjectAudit {
            started,
            method: CREATE,
            parent: req.parent.clone(),
            resource: req.parent.clone(),
            request: json!(req),
        }
        .write(self, &ctx, &access.user, access.claims, &result)
        .await;
        result.map(Response::new)
    }
}

async fn persist(
    db: &RequestDb,
    ws: &str,
    project: &str,
    creator: &str,
    grant: &AccessGrant,
) -> Result<AccessGrant, ConnectError> {
    let input = json!(grant);
    let expire = input["expireTime"].as_str().map(str::to_owned);
    let mut payload = json!({});
    for key in [
        "targets",
        "query",
        "unmask",
        "export",
        "reason",
        "schema",
        "container",
    ] {
        if let Some(value) = input.get(key) {
            payload[key] = value.clone();
        }
    }
    if let Some(ttl) = input.get("ttl") {
        payload["requestedDuration"] = ttl.clone();
    } else if expire.is_none() {
        return Err(ConnectError::invalid_argument(
            "expiration (expire_time or ttl) is required",
        ));
    }
    payload["queryHash"] = json!(query_hash(&grant.query));
    let settings = db
        .query_static(
            "SELECT
       (SELECT value::text FROM setting WHERE workspace=$1 AND name='WORKSPACE_PROFILE'),
       (SELECT value::text FROM setting WHERE workspace=$1 AND name='WORKSPACE_APPROVAL')",
            vec![Box::new(ws.to_owned())],
        )
        .await
        .map_err(internal)?;
    let profile = settings[0]
        .get::<_, Option<&str>>(0)
        .ok_or_else(|| ConnectError::internal("failed to get workspace profile setting"))?;
    cap(profile, &payload, expire.as_deref())?;
    let raw=settings[0].get::<_,Option<&str>>(1).ok_or_else(||ConnectError::internal("failed to evaluate the approval rules for this access grant: failed to get workspace approval setting: cannot find setting WORKSPACE_APPROVAL"))?;
    let workflow =
        metadata_json::decode("bytebase.store.WorkspaceApprovalSetting", raw).map_err(internal)?;
    let approval = finding(&json!(workflow), grant)?;
    let immediate = approval.get("approvalTemplate").is_none();

    // The pinned store commits the grant, issue and backlink separately.
    // A failure before the last write must never activate the pending row.
    let rows=db.query_static(
        "INSERT INTO access_grant(id,project,creator,status,expire_time,payload)
          VALUES(gen_random_uuid()::text,$1,$2,'PENDING',$3::text::timestamptz,$4::text::jsonb) RETURNING id",
        vec![Box::new(project.to_owned()),Box::new(creator.to_owned()),Box::new(expire),Box::new(payload.to_string())]
    ).await.map_err(|e|ConnectError::internal(format!("failed to create access grant: failed to insert access grant: {e}")))?;
    let id: String = rows[0].get(0);
    let data = json!({"approval":approval,"riskLevel":"LOW","accessGrantId":id});
    let issue_id = insert_issue(db, ws, project, creator, &grant.reason, &data).await?;
    payload["issueId"] = json!(issue_id.to_string());
    let args = || -> Parameters {
        vec![
            Box::new(project.to_owned()),
            Box::new(ws.to_owned()),
            Box::new(id.clone()),
        ]
    };
    let mut params = args();
    params.push(Box::new(payload.to_string()));
    let updated=db.query(format!("UPDATE access_grant SET updated_at=now(),payload=$4::text::jsonb WHERE {SCOPE} AND id=$3 RETURNING {FIELDS}"),params).await.map_err(internal)?;
    let rows = if immediate {
        complete_access_request(db, ws, project, issue_id, creator, data)
            .await
            .ok_or_else(|| ConnectError::internal("failed to complete access grant issue"))?;
        db.query(
            format!("SELECT {FIELDS} FROM access_grant WHERE {SCOPE} AND id=$3"),
            args(),
        )
        .await
        .map_err(internal)?
    } else {
        updated
    };
    render(
        project,
        rows.into_iter()
            .next()
            .ok_or_else(|| ConnectError::internal("created grant not found"))?,
    )
}

async fn insert_issue(
    db: &RequestDb,
    ws: &str,
    project: &str,
    creator: &str,
    reason: &str,
    data: &Value,
) -> Result<i64, ConnectError> {
    let ws = ws.to_owned();
    let project = project.to_owned();
    let title = format!("Access grant request by {creator}");
    let creator = creator.to_owned();
    let reason = reason.to_owned();
    let payload = data.to_string();
    db.run(move |client|Box::pin(async move {
        let tx=client.transaction().await?;
        tx.query_one(LOCK_ISSUE_PROJECT,&[&ws,&project]).await?;
        let id:i64=tx.query_one(NEXT_ISSUE_ID,&[&project]).await?.get(0);
        tx.execute("INSERT INTO issue(id,creator,project,name,status,type,description,payload,ts_vector)
            VALUES($1,$2,$3,$4,'OPEN','ACCESS_GRANT',$5,$6::text::jsonb,to_tsvector('simple',regexp_replace($4||' '||$5,'[^[:alnum:]]+',' ','g')))",
            &[&id,&creator,&project,&title,&reason,&payload]).await?;
        tx.commit().await?;
        Ok(id)
    })).await.map_err(|e:Error|ConnectError::internal(format!("failed to create issue: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn source_rules_precede_fallback_and_unknown_rules_never_auto_approve() {
        let rule = |source: &str, expr: &str, role: &str| {
            json!({"source":source,"condition":{"expression":expr},
            "template":{"flow":{"roles":[role]}}})
        };
        let mut grant = AccessGrant::default();
        let settings = json!({"rules":[rule("SOURCE_UNSPECIFIED","true","fallback"),rule("REQUEST_ACCESS","request.data_export","export")]});
        assert_eq!(
            finding(&settings, &grant).unwrap()["approvalTemplate"]["flow"]["roles"][0],
            "fallback"
        );
        grant.export = true;
        assert_eq!(
            finding(&settings, &grant).unwrap()["approvalTemplate"]["flow"]["roles"][0],
            "export"
        );
        assert!(
            finding(
                &json!({"rules":[rule("REQUEST_ACCESS","resource.foo","role")]}),
                &grant
            )
            .is_err()
        );
        assert_eq!(
            finding(&json!({}), &grant).unwrap(),
            json!({"approvalFindingDone":true})
        );
    }
}
