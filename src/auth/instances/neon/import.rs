//! An admitted batch is never retried as a unit. Preserve order across four workers.
use super::{
    AuthService, Client, Failure, ProjectAudit, RequestDb, admission, error, headers, internal,
    outcome, resource_ids,
};
use crate::auth::{
    database::redact,
    session_policy::SessionPolicy,
    wire::bytebase::v1::{
        CreateInstanceRequest, DataSource, DataSourceType, Engine,
        ImportInstancesRequest as Request, ImportInstancesResponse as Page, InstanceImport,
        InstanceImportResult as Entry, Vendor, instance_import::Source,
        instance_import_result::Outcome,
    },
};
use connectrpc::{ConnectError, ErrorCode, RequestContext, Response, ServiceResult};
use serde_json::{Value, json};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use super::super::IMPORT;

fn redact_request(req: &Request) -> Value {
    let mut data = json!(req);
    if let Some(fields) = data
        .get_mut("neonCredential")
        .and_then(Value::as_object_mut)
    {
        fields.remove("apiKey");
    }
    for item in data
        .get_mut("imports")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
    {
        // Explicit presence records that the caller supplied a password.
        // Match audit_redact.go actionBlank without retaining its contents.
        if let Some(password) = item.get_mut("password") {
            *password = Value::String(String::new());
        }
        *item = redact(item.take());
    }
    data
}

struct Batch {
    service: AuthService,
    workspace: String,
    project: Option<String>,
    deadline: Instant,
    client: Client,
    activation: bool,
}
impl Batch {
    async fn run(self, entries: Vec<InstanceImport>) -> Page {
        let shared = Arc::new(self);
        let mut results = vec![Entry::default(); entries.len()];
        let mut iter = entries.into_iter().enumerate();
        let mut queue = tokio::task::JoinSet::new();
        loop {
            while queue.len() < 4 {
                let Some((index, entry)) = iter.next() else {
                    break;
                };
                let batch = shared.clone();
                queue.spawn(async move { (index, batch.one(entry).await) });
            }
            let Some(result) = queue.join_next().await else {
                break;
            };
            if let Ok((index, outcome)) = result {
                results[index] = outcome;
            }
        }
        // A worker panic cannot prove that an in-flight INSERT rolled back.
        for result in &mut results {
            if result.outcome.is_none() {
                *result = outcome::uncertain(ErrorCode::Internal);
            }
        }
        Page {
            results,
            ..Default::default()
        }
    }
    async fn one(&self, entry: InstanceImport) -> Entry {
        let expired = || outcome::creation(ConnectError::deadline_exceeded(""), false);
        if Instant::now() >= self.deadline {
            return expired();
        }
        let Some(Source::NeonBranch(branch)) = entry.source else {
            return outcome::rejected(Failure::Response.connect());
        };
        let resolve = self.client.resolve(
            &branch.project_id,
            &branch.branch_id,
            &entry.username,
            &entry.connection_database,
            entry.password.as_deref(),
        );
        let (host, password) = match tokio::time::timeout_at(self.deadline.into(), resolve).await {
            Ok(Ok(pair)) => pair,
            Ok(Err(e)) => return outcome::rejected(e.connect()),
            Err(_) => return outcome::rejected(Failure::Timeout.connect()),
        };
        let mut instance = entry.instance.into_option().unwrap_or_default();
        instance.engine = Engine::POSTGRES.into();
        instance.vendor = Vendor::NEON.into();
        instance.activation = self.activation;
        instance.data_sources = vec![DataSource {
            id: "admin".into(),
            r#type: DataSourceType::ADMIN.into(),
            host,
            port: "5432".into(),
            username: entry.username,
            password,
            database: entry.connection_database,
            use_ssl: true,
            verify_tls_certificate: true,
            ..Default::default()
        }];
        let mut req = CreateInstanceRequest {
            parent: self.project.as_ref().map(|p| format!("projects/{p}")),
            instance_id: entry.instance_id,
            instance: instance.into(),
            validate_only: true,
            ..Default::default()
        };
        let create = |req| {
            self.service.create_checked(
                &self.workspace,
                Some(self.deadline),
                self.project.clone(),
                req,
                false,
            )
        };
        match tokio::time::timeout_at(self.deadline.into(), create(req.clone())).await {
            Ok(Ok(_)) => {}
            Ok(Err(err)) => return outcome::creation(err, false),
            Err(_) => return expired(),
        }
        if Instant::now() >= self.deadline {
            return expired();
        }
        req.validate_only = false;
        match create(req).await {
            Ok(instance) => Entry {
                outcome: Some(Outcome::Imported(Box::new(instance))),
                ..Default::default()
            },
            Err(err) => outcome::creation(err, true),
        }
    }
}
impl AuthService {
    pub(in crate::auth) async fn import_instances(
        &self,
        ctx: RequestContext,
        req: Request,
    ) -> ServiceResult<Page> {
        let started = Instant::now();
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, claims) = self.authenticate_access(&token).await?;
        let destination = req.parent.clone();
        let parent = destination.as_deref().unwrap_or_default();
        let ws = claims.workspace_id.as_str();
        let default_parent =
            parent == "projects/default" || parent == format!("projects/default-{ws}");
        let scope = if default_parent {
            String::new()
        } else {
            parent.to_owned()
        };
        self.authorize_project_principal(
            &ctx,
            IMPORT,
            "bb.instances.create",
            std::slice::from_ref(&scope),
            &user,
            &claims,
        )
        .await?;
        let project = resource_ids(parent, ["projects"])
            .ok()
            .filter(|[id]| *id != "-");
        let request = redact_request(&req);
        let audit = ProjectAudit {
            started,
            method: IMPORT,
            request,
            resource: parent.to_owned(),
            parent: if project.is_some() && !default_parent {
                parent.to_owned()
            } else {
                format!("workspaces/{ws}")
            },
        };
        let result = async {
            let key = admission::validate(&req)?;
            if req.parent.is_some() {
                let invalid = |message: String| {
                    error::invalid(vec![json!({"field":"parent","description":message})])
                };
                let Some([id]) = project else {
                    return Err(invalid(format!("invalid instance parent {parent:?}")));
                };
                if default_parent {
                    return Err(invalid(format!(
                        "default project {parent:?} cannot own instances"
                    )));
                }
                let db = RequestDb::new(self.pool.clone(), ctx.deadline());
                let sql =
                    "SELECT 1 FROM project WHERE workspace=$1 AND resource_id=$2 AND NOT deleted";
                let rows = db
                    .query_static(sql, vec![Box::new(ws.to_owned()), Box::new(id.to_owned())])
                    .await
                    .map_err(internal)?;
                if rows.is_empty() {
                    let err = ConnectError::not_found(format!("project {parent:?} not found"));
                    return Err(error::reason(err, "DESTINATION_NOT_FOUND", false));
                }
            }
            let limit = Instant::now() + Duration::from_secs(120);
            let deadline = ctx.deadline().unwrap_or(limit).min(limit);
            let plan = SessionPolicy::new(self.pool.clone(), self.license.clone())
                .with_deadline(Some(deadline))
                .effective(ws, super::super::now_seconds())
                .await;
            let client = match Client::new(key) {
                Ok(c) => c,
                Err(err) => {
                    return Ok(Page {
                        results: vec![outcome::rejected(err.connect()); req.imports.len()],
                        ..Default::default()
                    });
                }
            };
            let batch = Batch {
                service: self.clone(),
                workspace: ws.into(),
                project: project.map(|[id]| id.to_owned()),
                deadline,
                client,
                activation: plan.unified_instances() || plan.active_instances > 0,
            };
            Ok(batch.run(req.imports).await)
        }
        .await;
        let audited = result
            .as_ref()
            .map(|page| {
                let mut data = json!(page);
                for entry in data
                    .get_mut("results")
                    .and_then(Value::as_array_mut)
                    .into_iter()
                    .flatten()
                {
                    if let Some(fields) = entry
                        .pointer_mut("/failure/status")
                        .and_then(Value::as_object_mut)
                    {
                        fields.remove("details");
                    }
                    if let Some(instance) = entry.get_mut("imported") {
                        let mut safe = redact(json!({"instance":instance}));
                        *instance = safe["instance"].take();
                    }
                }
                data
            })
            .map_err(Clone::clone);
        audit.write(self, &ctx, &user, claims, &audited).await;
        result.map(Response::new)
    }
}
