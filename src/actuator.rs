//! Authenticated workspace bootstrap for the browser.
use crate::store::metadata_connection::Pool;
use crate::{
    auth::{
        login_policy::LoginPolicy,
        principal::PrincipalResolver,
        session_policy::{LicenseVerifier, SessionPolicy, Subscription, duration, now_seconds},
        wire::bytebase::v1::{ActuatorInfo, MCPSetting, SampleInfo, sample_info},
    },
    store::{identity_provider::IdentityProviders, metadata_json},
};
use buffa_types::google::protobuf::Timestamp;
use connectrpc::ConnectError;
use prost_reflect::DynamicMessage;
use std::{
    collections::VecDeque,
    sync::Mutex,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

pub(crate) const PATH: &str = "/bytebase.v1.ActuatorService/GetActuatorInfo";
type Error = Box<dyn std::error::Error + Sync + Send>;
pub(crate) struct Snapshots {
    replicas: Mutex<(Instant, i32)>,
    vcs: Mutex<VecDeque<(String, Instant, i32)>>,
}

impl Default for Snapshots {
    fn default() -> Self {
        // NewLicenseService assumes a single replica for its first 30s.
        Self {
            replicas: Mutex::new((Instant::now(), 1)),
            vcs: Mutex::default(),
        }
    }
}

impl Snapshots {
    pub(crate) async fn replicas(&self, pool: &Pool) -> i32 {
        let (when, count) = *self.replicas.lock().unwrap();
        if when.elapsed().as_secs() < 30 {
            return count;
        }
        let Ok(client) = pool.get().await else {
            return 1;
        };
        let sql = "SELECT count(*)::int FROM replica_heartbeat WHERE last_heartbeat>now()-interval '30 seconds'";
        let Ok(row) = client.query_one(sql, &[]).await else {
            return 1;
        };
        let count = row.get::<_, i32>(0).max(1);
        *self.replicas.lock().unwrap() = (Instant::now(), count);
        count
    }

    async fn vcs(&self, pool: &Pool, ws: &str) -> Result<i32, Error> {
        {
            let mut cache = self.vcs.lock().unwrap();
            if let Some(index) = cache.iter().position(|e| e.0 == ws) {
                let entry = cache.remove(index).unwrap();
                if entry.1.elapsed().as_secs() < 60 {
                    let count = entry.2;
                    cache.push_back(entry);
                    return Ok(count);
                }
            }
        }
        let sql = "SELECT count(*)::int FROM vcs_provider_user WHERE workspace=$1 AND last_seen_at>=now()-interval '2160 hours'";
        let count = pool.get().await?.query_one(sql, &[&ws]).await?.get(0);
        let mut cache = self.vcs.lock().unwrap();
        cache.retain(|e| e.0 != ws);
        if cache.len() >= 1024 {
            cache.pop_front();
        }
        cache.push_back((ws.to_owned(), Instant::now(), count));
        Ok(count)
    }

    pub(crate) async fn info(
        &self,
        pool: &Pool,
        license: &LicenseVerifier,
        saas: bool,
        ws: &str,
        external: Option<&str>,
    ) -> Result<ActuatorInfo, ConnectError> {
        let now = now_seconds();
        let session = SessionPolicy::new(pool.clone(), license.clone());
        let mut info = ActuatorInfo {
            version: option_env!("BYTEBASE_VERSION")
                .unwrap_or("development")
                .into(),
            git_commit: option_env!("BYTEBASE_GIT_COMMIT")
                .unwrap_or("unknown")
                .into(),
            saas,
            last_active_time: Timestamp {
                seconds: now as i64,
                ..Default::default()
            }
            .into(),
            workspace: format!("workspaces/{ws}"),
            external_url_from_flag: external.is_some(),
            replica_count: self.replicas(pool).await,
            ..Default::default()
        };
        if let Ok(mcp) = session
            .optional_setting(ws, "MCP", "bytebase.store.MCPSetting")
            .await
        {
            let capability = mcp.map_or(4, |v| {
                v.get_field_by_name("capability")
                    .unwrap()
                    .as_enum_number()
                    .unwrap()
            });
            info.mcp_setting = MCPSetting {
                capability: capability.into(),
                ..Default::default()
            }
            .into();
        }
        if let Ok(Some(ai)) = session
            .optional_setting(ws, "AI", "bytebase.store.AISetting")
            .await
        {
            let enabled = |field| ai.get_field_by_name(field).unwrap().as_bool().unwrap();
            info.ai_enabled = enabled("enabled");
            info.ai_sql_review_enabled = enabled("sql_review_enabled");
        }
        let mut sample = SampleInfo::default();
        if !saas {
            sample.instances = sample_instances(pool, ws).await.unwrap_or_default();
        }
        info.sample = sample.into();
        info.default_project = default_project(pool, ws)
            .await
            .map_err(|e| ConnectError::internal(format!("failed to get default project: {e}")))?;
        let policy = LoginPolicy::new(session.clone(), saas);
        let profile = policy.profile(ws).await.map_err(|e| {
            ConnectError::internal(format!(
                "failed to get used features: failed to get workspace general setting: {e}"
            ))
        })?;
        let plan = session.effective(ws, now).await;
        info.unlicensed_features = features(pool, &session, ws, &profile, &plan)
            .await
            .map_err(|e| ConnectError::internal(format!("failed to get used features: {e}")))?;
        info.user_count_in_iam = PrincipalResolver::new(pool.clone())
            .count_iam_users(ws, saas)
            .await
            .map_err(|e| {
                ConnectError::internal(format!("failed to count users in IAM policy: {e}"))
            })? as i32;
        info.active_vcs_user_count = self.vcs(pool, ws).await.map_err(|e| {
            ConnectError::internal(format!(
                "failed to count active VCS users: failed to count active VCS provider users: {e}"
            ))
        })?;
        info.external_url = external.map(str::to_owned).unwrap_or_else(|| {
            profile
                .get_field_by_name("external_url")
                .unwrap()
                .as_str()
                .unwrap()
                .to_owned()
        });
        let client = pool
            .get()
            .await
            .map_err(|e| ConnectError::internal(e.to_string()))?;
        info.total_instance_count = client
            .query_one(
                "SELECT count(*)::int FROM instance WHERE workspace=$1 AND NOT deleted",
                &[&ws],
            )
            .await
            .map_err(|e| ConnectError::internal(format!("failed to count total instance: {e}")))?
            .get(0);
        info.activated_instance_count = if plan.unified_instances() {
            info.total_instance_count
        } else {
            let sql = "SELECT count(*)::int FROM instance WHERE workspace=$1 AND NOT deleted AND (metadata->>'activation')::boolean";
            client
                .query_one(sql, &[&ws])
                .await
                .map_err(|e| {
                    ConnectError::internal(format!("failed to count activated instance: {e}"))
                })?
                .get(0)
        };
        Ok(info)
    }
}

async fn default_project(pool: &Pool, ws: &str) -> Result<String, Error> {
    let id = format!("default-{ws}");
    let sql = "SELECT resource_id,setting::text FROM project WHERE workspace=$1 AND resource_id IN ($2,'default') ORDER BY resource_id=$2 DESC LIMIT 1";
    let row = pool.get().await?.query_opt(sql, &[&ws, &id]).await?;
    if let Some(row) = row {
        metadata_json::decode("bytebase.store.Project", row.get(1))?;
        return Ok(format!("projects/{}", row.get::<_, String>(0)));
    }
    Ok(format!("projects/{id}"))
}

async fn features(
    pool: &Pool,
    session: &SessionPolicy,
    ws: &str,
    profile: &DynamicMessage,
    plan: &Subscription,
) -> Result<Vec<String>, Error> {
    let mut output = Vec::new();
    let mut check = |condition: bool, name: &str| {
        if condition && !plan.feature_enabled(name) {
            output.push(name.to_owned());
        }
    };
    let idps = IdentityProviders::new(pool.clone())
        .list(Some(ws), None)
        .await
        .map_err(|e| format!("failed to list identity providers: {e}"))?;
    check(!idps.is_empty(), "FEATURE_ENTERPRISE_SSO");
    let flag = |name| profile.get_field_by_name(name).unwrap().as_bool().unwrap();
    check(
        flag("disallow_signup"),
        "FEATURE_DISALLOW_SELF_SERVICE_SIGNUP",
    );
    check(flag("require_2fa"), "FEATURE_TWO_FA");
    let seconds = duration(profile, "refresh_token_duration").0;
    check(
        seconds > 0 && seconds != 604800,
        "FEATURE_TOKEN_DURATION_CONTROL",
    );
    let settings = serde_json::to_value(profile)?;
    check(
        settings["announcement"]["text"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "FEATURE_DASHBOARD_ANNOUNCEMENT",
    );
    check(flag("watermark"), "FEATURE_WATERMARK");
    if let Ok(Some(row)) = pool
        .get()
        .await?
        .query_opt(
            "SELECT payload::text FROM workspace WHERE resource_id=$1 AND NOT deleted",
            &[&ws],
        )
        .await
        && let Ok(payload) = metadata_json::decode("bytebase.store.WorkspacePayload", row.get(0))
    {
        check(
            !payload
                .get_field_by_name("logo")
                .unwrap()
                .as_str()
                .unwrap()
                .is_empty(),
            "FEATURE_CUSTOM_LOGO",
        );
    }
    if let Some(env) = session
        .optional_setting(ws, "ENVIRONMENT", "bytebase.store.EnvironmentSetting")
        .await
        .map_err(|e| format!("failed to get environment setting: {e}"))?
    {
        let value = serde_json::to_value(env)?;
        check(
            value["environments"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|e| e["tags"]["protected"] == "protected"),
            "FEATURE_ENVIRONMENT_TIERS",
        );
    }
    let client = pool.get().await?;
    let projects = client
        .query(
            "SELECT resource_id,setting::text FROM project WHERE workspace=$1 AND NOT deleted",
            &[&ws],
        )
        .await
        .map_err(|e| format!("failed to list projects: {e}"))?;
    let mut ids = Vec::<String>::new();
    for row in projects {
        metadata_json::decode("bytebase.store.Project", row.get(1))
            .map_err(|e| format!("failed to list projects: {e}"))?;
        ids.push(row.get(0));
    }
    if !ids.is_empty() {
        let found = client
            .query_opt(
                "SELECT 1 FROM db_group WHERE project=ANY($1) LIMIT 1",
                &[&ids],
            )
            .await
            .map_err(|e| format!("failed to list database groups: {e}"))?;
        check(found.is_some(), "FEATURE_DATABASE_GROUPS");
    }
    Ok(output)
}

async fn sample_instances(pool: &Pool, ws: &str) -> Result<Vec<sample_info::Instance>, Error> {
    let client = pool.get().await?;
    let sql = "SELECT payload::text,CASE WHEN deleted_at IS NULL THEN expires_at END FROM sample_instance_setup WHERE workspace=$1";
    if let Some(row) = client.query_opt(sql, &[&ws]).await? {
        let payload = metadata_json::decode(
            "bytebase.store.SelfHostSampleInstanceSetupPayload",
            row.get(0),
        )?;
        let value = serde_json::to_value(payload)?;
        let Some([one]) = value["instances"].as_array().map(Vec::as_slice) else {
            return Ok(vec![]);
        };
        if [
            "projectId",
            "instanceId",
            "title",
            "databaseName",
            "roleName",
        ]
        .iter()
        .any(|k| one[k].as_str().unwrap_or_default().is_empty())
        {
            return Ok(vec![]);
        }
        let mut item = sample_info::Instance {
            instance: format!(
                "projects/{}/instances/{}",
                one["projectId"].as_str().unwrap(),
                one["instanceId"].as_str().unwrap()
            ),
            ..Default::default()
        };
        if let Some(expiry) = row.get::<_, Option<SystemTime>>(1) {
            let elapsed = expiry.duration_since(UNIX_EPOCH)?;
            item.expire_time = Timestamp {
                seconds: elapsed.as_secs() as i64,
                nanos: elapsed.subsec_nanos() as i32,
                ..Default::default()
            }
            .into();
        }
        return Ok(vec![item]);
    }
    let sql = "SELECT resource_id FROM instance WHERE workspace=$1 AND resource_id IN ('test-sample-instance','prod-sample-instance') ORDER BY resource_id DESC";
    let rows = client.query(sql, &[&ws]).await?;
    Ok(rows
        .into_iter()
        .map(|r| sample_info::Instance {
            instance: format!("instances/{}", r.get::<_, String>(0)),
            ..Default::default()
        })
        .collect())
}
