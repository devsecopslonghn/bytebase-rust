use super::{
    headers,
    projects::resource_ids,
    service::AuthService,
    session_policy::{SessionPolicy, now_seconds},
    wire::bytebase::v1::{
        BatchGetDatabasesRequest, BatchGetDatabasesResponse, Database, GetDatabaseRequest,
    },
};
use crate::store::{metadata_json, request::RequestDb};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::{Value, json};

pub(super) const GET: &str = "/bytebase.v1.DatabaseService/GetDatabase";
pub(super) const BATCH: &str = "/bytebase.v1.DatabaseService/BatchGetDatabases";

fn project(data: &Value, keys: &[&str]) -> Value {
    let mut result = json!({});
    for &key in keys {
        if let Some(value) = data.get(key) {
            result[key] = value.clone();
        }
    }
    result
}

// Project public fields explicitly. New credential fields must remain
// private until the API contract says otherwise.
fn data_source(data: &Value) -> Value {
    let mut source = project(
        data,
        &[
            "id",
            "type",
            "username",
            "host",
            "port",
            "database",
            "srv",
            "authenticationDatabase",
            "sid",
            "serviceName",
            "sshHost",
            "sshPort",
            "sshUser",
            "authenticationType",
            "additionalAddresses",
            "replicaSet",
            "directConnection",
            "region",
            "warehouseId",
            "useSsl",
            "verifyTlsCertificate",
            "redisType",
            "cloudSqlIpType",
            "masterName",
            "masterUsername",
            "extraConnectionParameters",
            "projectId",
            "instanceId",
        ],
    );
    if let Some(secret) = data.get("externalSecret") {
        let mut value = project(
            secret,
            &[
                "secretType",
                "url",
                "authType",
                "engineName",
                "secretName",
                "passwordKeyName",
                "skipVaultTlsVerification",
            ],
        );
        if secret["authType"] == "TOKEN" {
            value["tokenType"] = secret
                .get("tokenType")
                .cloned()
                .unwrap_or_else(|| json!("PLAIN"));
            value["token"] = json!("");
        } else if secret["authType"] == "VAULT_APP_ROLE"
            && let Some(role) = secret.get("appRole")
        {
            let mut public = project(role, &["mountPath"]);
            public["type"] = role.get("type").cloned().unwrap_or_else(|| json!("PLAIN"));
            value["appRole"] = public;
        }
        source["externalSecret"] = value;
    }
    if let Some(sasl) = data.get("saslConfig") {
        let mut value = json!({});
        if let Some(krb) = sasl.get("krbConfig") {
            value["krbConfig"] = project(
                krb,
                &[
                    "primary",
                    "instance",
                    "realm",
                    "kdcHost",
                    "kdcPort",
                    "kdcTransportProtocol",
                ],
            );
        }
        source["saslConfig"] = value;
    }
    match data["authenticationType"].as_str() {
        None => source["authenticationType"] = json!("PASSWORD"),
        Some("AZURE_IAM") if data.get("azureCredential").is_some() => {
            source["azureCredential"] = project(&data["azureCredential"], &["tenantId", "clientId"])
        }
        Some("AWS_RDS_IAM") if data.get("awsCredential").is_some() => {
            source["awsCredential"] = json!({})
        }
        Some("GOOGLE_CLOUD_SQL_IAM") if data.get("gcpCredential").is_some() => {
            source["gcpCredential"] = json!({})
        }
        _ => {}
    }
    for key in [
        "SslCa",
        "SslCert",
        "SslKey",
        "SslCaPath",
        "SslCertPath",
        "SslKeyPath",
    ] {
        if data[format!("obfuscated{key}")]
            .as_str()
            .is_some_and(|s| !s.is_empty())
        {
            source[format!("s{}Set", &key[1..])] = json!(true);
        }
    }
    source
}

fn internal(e: impl std::fmt::Display) -> ConnectError {
    ConnectError::internal(e.to_string())
}
fn instance_name(owner: Option<&str>, id: &str) -> String {
    match owner {
        Some(p) => format!("projects/{p}/instances/{id}"),
        None => format!("instances/{id}"),
    }
}
fn environment(id: Option<&str>) -> Option<String> {
    id.filter(|s| !s.is_empty())
        .map(|id| format!("environments/{id}"))
}

pub(super) fn instance_resource(
    name: &str,
    metadata: &str,
    env: Option<&str>,
    unified: bool,
) -> Result<Value, ConnectError> {
    let record = metadata_json::decode("bytebase.store.Instance", metadata).map_err(internal)?;
    let data = json!(record);
    let sources = data["dataSources"]
        .as_array()
        .into_iter()
        .flatten()
        .map(data_source)
        .collect::<Vec<_>>();
    let mut result = project(&data, &["title", "engine"]);
    result["name"] = json!(name);
    result["dataSources"] = Value::Array(sources);
    result["activation"] = json!(unified || data["activation"] == true);
    if let Some(version) = data.get("version") {
        result["engineVersion"] = version.clone();
    }
    if let Some(env) = environment(env) {
        result["environment"] = json!(env);
    }
    Ok(result)
}

fn convert(row: &tokio_postgres::Row, unified: bool) -> Result<Database, ConnectError> {
    let owner: Option<&str> = row.get("owner");
    let instance = instance_name(owner, row.get("instance_id"));
    let instance_env: Option<&str> = row.get("instance_env");
    let env: Option<&str> = row.get("db_env");
    let name = format!("{instance}/databases/{}", row.get::<_, &str>("db_name"));
    let record = metadata_json::decode("bytebase.store.DatabaseMetadata", row.get("db_meta"))
        .map_err(internal)?;
    let data = json!(record);
    let mut database = project(
        &data,
        &["labels", "release", "backupAvailable", "syncError"],
    );
    database["name"] = json!(name);
    database["state"] = json!(if row.get("db_deleted") {
        "DELETED"
    } else {
        "ACTIVE"
    });
    database["project"] = json!(format!("projects/{}", row.get::<_, &str>("db_project")));
    database["instanceResource"] =
        instance_resource(&instance, row.get("instance_meta"), instance_env, unified)?;
    if let Some(v) = data.get("lastSyncTime") {
        database["successfulSyncTime"] = v.clone();
    }
    if let Some(id) = environment(env) {
        database["environment"] = json!(id);
    }
    if let Some(id) = environment(env.or(instance_env)) {
        database["effectiveEnvironment"] = json!(id);
    }
    match data["syncStatus"].as_str() {
        Some("SYNC_STATUS_OK") => database["syncStatus"] = json!("OK"),
        Some("SYNC_STATUS_FAILED") => database["syncStatus"] = json!("FAILED"),
        _ => {}
    }
    serde_json::from_value(database).map_err(internal)
}

const LOOKUP: &str =
    "SELECT i.resource_id AS instance_id,i.project AS owner,i.environment AS instance_env,
    i.metadata::text AS instance_meta,p.deleted AS owner_deleted,d.project AS db_project,
    d.name AS db_name,d.deleted AS db_deleted,d.environment AS db_env,d.metadata::text AS db_meta
    FROM instance i LEFT JOIN project p ON p.resource_id=i.project AND p.workspace=i.workspace
    LEFT JOIN db d ON d.instance=i.resource_id AND d.name=$3
    WHERE i.workspace=$1 AND i.resource_id=$2 AND i.project IS NOT DISTINCT FROM $4::text";

#[derive(Default)]
struct Parent<'a> {
    project: Option<&'a str>,
    instance: Option<&'a str>,
}
impl<'a> Parent<'a> {
    async fn resolve(db: &RequestDb, ws: &str, name: &'a str) -> Result<Self, ConnectError> {
        if name == "-" {
            return Ok(Self::default());
        }
        if let Ok([project]) = resource_ids(name, ["projects"]) {
            let rows = db
                .query(
                    "SELECT 1 FROM project WHERE workspace=$1 AND resource_id=$2".into(),
                    vec![Box::new(ws.to_owned()), Box::new(project.to_owned())],
                )
                .await
                .map_err(internal)?;
            if rows.is_empty() {
                return Err(ConnectError::not_found(format!(
                    "project {project:?} not found"
                )));
            }
            return Ok(Self {
                project: Some(project),
                instance: None,
            });
        }
        let (owner, id) = if let Ok([instance]) = resource_ids(name, ["instances"]) {
            (None, instance)
        } else if let Ok([project, instance]) = resource_ids(name, ["projects", "instances"]) {
            (Some(project), instance)
        } else {
            return Err(ConnectError::invalid_argument(format!(
                "invalid parent {name:?}"
            )));
        };
        let sql="SELECT p.deleted FROM instance i LEFT JOIN project p ON p.resource_id=i.project AND p.workspace=i.workspace
            WHERE i.workspace=$1 AND i.resource_id=$2 AND i.project IS NOT DISTINCT FROM $3::text";
        let row = db
            .query(
                sql.into(),
                vec![
                    Box::new(ws.to_owned()),
                    Box::new(id.to_owned()),
                    Box::new(owner.map(str::to_owned)),
                ],
            )
            .await
            .map_err(internal)?
            .pop()
            .ok_or_else(|| ConnectError::not_found(format!("instance {name:?} not found")))?;
        if let Some(p) = owner
            && row.get::<_, Option<bool>>(0) != Some(false)
        {
            return Err(ConnectError::not_found(format!("project {p:?} not found")));
        }
        Ok(Self {
            project: owner,
            instance: Some(id),
        })
    }
}
impl AuthService {
    async fn read_databases(
        &self,
        ctx: &RequestContext,
        parent: Option<&str>,
        names: &[String],
    ) -> Result<Vec<Database>, ConnectError> {
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, claims) = self.authenticate_access(&token).await?;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let ws = &claims.workspace_id;
        let scope = Parent::resolve(&db, ws, parent.unwrap_or("-")).await?;
        let unified = SessionPolicy::new(self.pool.clone(), self.license.clone())
            .with_deadline(ctx.deadline())
            .effective(ws, now_seconds())
            .await
            .unified_instances();
        let mut result = Vec::new();
        let mut authorized = std::collections::HashSet::new();
        for name in names {
            let (owner, instance, database) =
                if let Ok([i, d]) = resource_ids(name, ["instances", "databases"]) {
                    (None, i, d)
                } else {
                    let [p, i, d] = resource_ids(name, ["projects", "instances", "databases"])
                        .map_err(|e| {
                            ConnectError::invalid_argument(format!(
                                "failed to parse {name:?}: {}",
                                e.message.unwrap_or_default()
                            ))
                        })?;
                    (Some(p), i, d)
                };
            let missing = || ConnectError::not_found(format!("database {name:?} not found"));
            let row = db
                .query(
                    LOOKUP.into(),
                    vec![
                        Box::new(ws.clone()),
                        Box::new(instance.to_owned()),
                        Box::new(database.to_owned()),
                        Box::new(owner.map(str::to_owned)),
                    ],
                )
                .await
                .map_err(internal)?
                .pop()
                .ok_or_else(|| {
                    let id = owner
                        .map(|_| instance_name(owner, instance))
                        .unwrap_or_else(|| instance.to_owned());
                    ConnectError::not_found(format!("instance {id:?} not found"))
                })?;
            if let Some(p) = owner
                && row.get::<_, Option<bool>>("owner_deleted") != Some(false)
            {
                return Err(ConnectError::not_found(format!("project {p:?} not found")));
            }
            let project = row
                .get::<_, Option<&str>>("db_project")
                .ok_or_else(missing)?;
            if owner.is_some_and(|p| p != project) {
                return Err(missing());
            }
            if scope.instance.is_some_and(|id| id != instance) {
                return Err(ConnectError::invalid_argument(format!(
                    "database {database:?} does not belong to parent instance"
                )));
            }
            if scope.project.is_some_and(|p| p != project) {
                return Err(ConnectError::invalid_argument(format!(
                    "database {database:?} does not belong to parent project"
                )));
            }
            if authorized.insert(project.to_owned()) {
                let method = if parent.is_some() { BATCH } else { GET };
                if let Err(e) = self
                    .authorize_project_principal(
                        ctx,
                        method,
                        "bb.databases.get",
                        &[format!("projects/{project}")],
                        &user,
                        &claims,
                    )
                    .await
                {
                    if parent.is_some() && e.code == connectrpc::ErrorCode::PermissionDenied {
                        return Err(missing());
                    }
                    return Err(e);
                }
            }
            result.push(convert(&row, unified)?);
        }
        Ok(result)
    }
    pub(super) async fn get_database(
        &self,
        ctx: RequestContext,
        req: GetDatabaseRequest,
    ) -> ServiceResult<Database> {
        self.read_databases(&ctx, None, &[req.name])
            .await?
            .pop()
            .map(Response::new)
            .ok_or_else(|| ConnectError::internal("missing database"))
    }
    pub(super) async fn batch_get_databases(
        &self,
        ctx: RequestContext,
        req: BatchGetDatabasesRequest,
    ) -> ServiceResult<BatchGetDatabasesResponse> {
        let databases = self
            .read_databases(&ctx, Some(&req.parent), &req.names)
            .await?;
        Ok(Response::new(BatchGetDatabasesResponse {
            databases,
            ..Default::default()
        }))
    }
}
