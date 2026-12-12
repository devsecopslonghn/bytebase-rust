use super::{
    headers,
    project_create::ProjectAudit,
    projects::{ResolvedProjects, resource_ids},
    service::AuthService,
    wire::bytebase::v1::{
        DatabaseCatalog, GetDatabaseCatalogRequest, UpdateDatabaseCatalogRequest,
    },
};
use crate::store::request::RequestDb;
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::{Value, json};
use std::{collections::HashSet, time::Instant};

pub(super) const GET: &str = "/bytebase.v1.DatabaseCatalogService/GetDatabaseCatalog";
pub(super) const UPDATE: &str = "/bytebase.v1.DatabaseCatalogService/UpdateDatabaseCatalog";

const LOOKUP: &str = "SELECT d.project,d.deleted OR i.deleted, p.deleted FROM instance i
    LEFT JOIN project p ON p.resource_id=i.project AND p.workspace=i.workspace
    LEFT JOIN db d ON d.instance=i.resource_id AND d.name=$3
    WHERE i.workspace=$1 AND i.resource_id=$2
    AND i.project IS NOT DISTINCT FROM $4::text";
const READ_SCHEMA: &str = "SELECT s.metadata::text,s.config::text FROM db_schema s
    JOIN db d ON d.instance=s.instance AND d.name=s.db_name
    JOIN instance i ON i.resource_id=d.instance
    WHERE s.instance=$1 AND s.db_name=$2 AND d.project=$3 AND i.workspace=$4
    AND i.project IS NOT DISTINCT FROM $5::text";
const LOCK_SCHEMA: &str = "SELECT 1 FROM db_schema
    WHERE instance=$1 AND db_name=$2 FOR UPDATE";
const LOCK_DATABASE: &str = "SELECT 1 FROM db d JOIN instance i ON d.instance=i.resource_id
    WHERE d.instance=$1 AND d.name=$2 AND d.project=$3 AND i.workspace=$4
    AND i.project IS NOT DISTINCT FROM $5::text
    AND NOT d.deleted AND NOT i.deleted FOR UPDATE OF d";
const UPDATE_SCHEMA: &str = "UPDATE db_schema SET config=$3::text::jsonb
    WHERE instance=$1 AND db_name=$2";

const BUILTINS: [&str; 13] = [
    "bb.default",
    "bb.default-partial",
    "bb.email",
    "bb.phone",
    "bb.person_name",
    "bb.address",
    "bb.birth_date",
    "bb.national_id",
    "bb.credit_card",
    "bb.bank_account",
    "bb.ip_address",
    "bb.secret",
    "bb.sensitive",
];

fn internal(e: impl std::fmt::Display) -> ConnectError {
    ConnectError::internal(e.to_string())
}
fn items(value: &Value) -> &[Value] {
    value.as_array().map(Vec::as_slice).unwrap_or_default()
}
fn field<'a>(value: &'a Value, name: &str) -> &'a str {
    value[name].as_str().unwrap_or_default()
}

fn api_catalog(name: &str, mut config: Value) -> Result<DatabaseCatalog, ConnectError> {
    config["name"] = json!(name);
    if let Some(schemas) = config.get_mut("schemas").and_then(Value::as_array_mut) {
        for schema in schemas {
            if let Some(tables) = schema.get_mut("tables").and_then(Value::as_array_mut) {
                for table in tables {
                    let columns = table.as_object_mut().and_then(|t| t.remove("columns"));
                    if columns.as_ref().is_some_and(|v| !items(v).is_empty()) {
                        if let Some(t) = table.as_object_mut() {
                            t.remove("objectSchema");
                            t.remove("object_schema");
                        }
                        table["columns"] = json!({"columns":columns});
                    } else if table["objectSchema"].is_null() && table["object_schema"].is_null() {
                        table["columns"] = json!({});
                    }
                }
            }
        }
    }
    serde_json::from_value(config).map_err(internal)
}

fn validate_id(value: &Value, ids: &HashSet<&str>) -> Result<(), String> {
    let id = field(value, "semanticType");
    if !id.is_empty() && !ids.contains(id) {
        return Err(format!("semantic type id {id:?} not found"));
    }
    Ok(())
}
fn validate_object(value: &Value, ids: &HashSet<&str>) -> Result<(), String> {
    validate_id(value, ids)?;
    if let Some(properties) = value["structKind"]["properties"].as_object() {
        for (name, property) in properties {
            validate_object(property, ids)
                .map_err(|e| format!("invalid semantic type for object property {name:?}: {e}"))?;
        }
    }
    if let Some(kind) = value["arrayKind"].get("kind") {
        validate_object(kind, ids)
            .map_err(|e| format!("invalid semantic type for array element: {e}"))?;
    }
    Ok(())
}

fn store_config(
    catalog: &DatabaseCatalog,
    metadata: &Value,
    setting: &Value,
) -> Result<Value, String> {
    let mut config = json!(catalog);
    config.as_object_mut().unwrap().remove("name");
    let Some(schemas) = config.get_mut("schemas").and_then(Value::as_array_mut) else {
        return Ok(config);
    };
    let empty = |s: &Value| field(s, "name").is_empty();
    if schemas.iter().any(empty) && !items(&metadata["schemas"]).iter().any(empty) {
        return Err("schema name must not be empty for database ".into());
    }
    let mut ids = HashSet::from(BUILTINS);
    ids.extend(items(&setting["types"]).iter().map(|v| field(v, "id")));
    for schema in schemas {
        let Some(tables) = schema.get_mut("tables").and_then(Value::as_array_mut) else {
            continue;
        };
        for table in tables {
            let Some(t) = table.as_object_mut() else {
                continue;
            };
            if let Some(wrapper) = t.remove("columns") {
                let columns = items(&wrapper["columns"]);
                for column in columns {
                    let name = field(column, "name");
                    validate_id(column, &ids)
                        .map_err(|e| format!("invalid semantic type for column {name:?}: {e}"))?;
                    validate_object(&column["objectSchema"], &ids)
                        .map_err(|e| format!("invalid object schema for column {name:?}: {e}"))?;
                }
                if !columns.is_empty() {
                    t.insert("columns".into(), json!(columns));
                }
            }
            validate_object(&table["objectSchema"], &ids)?;
        }
    }
    Ok(config)
}

struct Target {
    db: RequestDb,
    access: ResolvedProjects,
    project: String,
    instance: String,
    database: String,
    deleted: bool,
    owner: Option<String>,
}
impl Target {
    async fn schema(&self) -> Result<Option<(Value, Value)>, ConnectError> {
        let rows = self
            .db
            .query(
                READ_SCHEMA.into(),
                vec![
                    Box::new(self.instance.clone()),
                    Box::new(self.database.clone()),
                    Box::new(self.project.clone()),
                    Box::new(self.access.claims.workspace_id.clone()),
                    Box::new(self.owner.clone()),
                ],
            )
            .await
            .map_err(internal)?;
        rows.first()
            .map(|row| {
                Ok((
                    serde_json::from_str(row.get(0)).map_err(internal)?,
                    serde_json::from_str(row.get(1)).map_err(internal)?,
                ))
            })
            .transpose()
    }

    async fn replace(&self, catalog: &DatabaseCatalog) -> Result<DatabaseCatalog, ConnectError> {
        if self.deleted {
            return Err(ConnectError::not_found(format!(
                "database {:?} not found",
                catalog.name
            )));
        }
        let (metadata, _) = self.schema().await?.ok_or_else(|| {
            ConnectError::failed_precondition("database schema metadata not found")
        })?;
        let ws = self.access.claims.workspace_id.clone();
        let rows = self
            .db
            .query(
                "SELECT value::text FROM setting WHERE workspace=$1 AND name='SEMANTIC_TYPES'"
                    .into(),
                vec![Box::new(ws.clone())],
            )
            .await
            .map_err(internal)?;
        let setting: Value = rows
            .first()
            .map(|row| serde_json::from_str(row.get(0)))
            .transpose()
            .map_err(internal)?
            .unwrap_or_default();
        let config =
            store_config(catalog, &metadata, &setting).map_err(ConnectError::invalid_argument)?;
        let encoded = config.to_string();
        let (instance, database, project) = (
            self.instance.clone(),
            self.database.clone(),
            self.project.clone(),
        );
        let owner = self.owner.clone();
        let changed = self
            .db
            .run(move |client| {
                Box::pin(async move {
                    let tx = client.transaction().await?;
                    // Lock the schema first, then recheck the database scope used for IAM.
                    if tx
                        .query_opt(LOCK_SCHEMA, &[&instance, &database])
                        .await?
                        .is_none()
                    {
                        return Ok(false);
                    }
                    if tx
                        .query_opt(
                            LOCK_DATABASE,
                            &[&instance, &database, &project, &ws, &owner],
                        )
                        .await?
                        .is_none()
                    {
                        return Ok(false);
                    }
                    tx.execute(UPDATE_SCHEMA, &[&instance, &database, &encoded])
                        .await?;
                    tx.commit().await?;
                    Ok(true)
                })
            })
            .await
            .map_err(internal)?;
        if !changed {
            return Err(ConnectError::not_found(format!(
                "database {:?} not found",
                catalog.name
            )));
        }
        api_catalog(&catalog.name, config)
    }
}

impl AuthService {
    async fn catalog_target(
        &self,
        ctx: &RequestContext,
        name: &str,
        method: &'static str,
    ) -> Result<Target, ConnectError> {
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, claims) = self.authenticate_access(&token).await?;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let path = name.strip_suffix("/catalog").ok_or_else(|| {
            ConnectError::invalid_argument(format!(
                "failed to parse {name:?}: invalid request {name:?} with suffix \"/catalog\""
            ))
        })?;
        let (owner, instance, database) =
            if let Ok([i, d]) = resource_ids(path, ["instances", "databases"]) {
                (None, i, d)
            } else {
                let [p, i, d] = resource_ids(path, ["projects", "instances", "databases"])
                    .map_err(|e| {
                        ConnectError::invalid_argument(format!(
                            "failed to parse {name:?}: {}",
                            e.message.unwrap_or_default()
                        ))
                    })?;
                (Some(p), i, d)
            };
        let rows = db
            .query(
                LOOKUP.into(),
                vec![
                    Box::new(claims.workspace_id.clone()),
                    Box::new(instance.to_owned()),
                    Box::new(database.to_owned()),
                    Box::new(owner.map(str::to_owned)),
                ],
            )
            .await
            .map_err(internal)?;
        let row = rows.first().ok_or_else(|| {
            let key = owner
                .map(|p| format!("projects/{p}/instances/{instance}"))
                .unwrap_or_else(|| instance.to_owned());
            ConnectError::not_found(format!("instance {key:?} not found"))
        })?;
        if let Some(p) = owner
            && row.get::<_, Option<bool>>(2) != Some(false)
        {
            return Err(ConnectError::not_found(format!("project {p:?} not found")));
        }
        let project: String = row
            .get::<_, Option<String>>(0)
            .ok_or_else(|| ConnectError::not_found(format!("database {path:?} not found")))?;
        if owner.is_some_and(|p| p != project) {
            return Err(ConnectError::not_found(format!(
                "database {path:?} not found"
            )));
        }
        let deleted = row.get(1);
        let perm = if method == GET {
            "bb.databaseCatalogs.get"
        } else {
            "bb.databaseCatalogs.update"
        };
        let rows = self
            .authorize_project_principal(
                ctx,
                method,
                perm,
                &[format!("projects/{project}")],
                &user,
                &claims,
            )
            .await?;
        Ok(Target {
            db,
            access: ResolvedProjects { user, claims, rows },
            project,
            instance: instance.into(),
            database: database.into(),
            deleted,
            owner: owner.map(str::to_owned),
        })
    }
    pub(super) async fn get_database_catalog(
        &self,
        ctx: RequestContext,
        req: GetDatabaseCatalogRequest,
    ) -> ServiceResult<DatabaseCatalog> {
        let target = self.catalog_target(&ctx, &req.name, GET).await?;
        let config = target
            .schema()
            .await?
            .map(|(_, config)| config)
            .unwrap_or_else(|| json!({}));
        api_catalog(&req.name, config).map(Response::new)
    }
    pub(super) async fn update_database_catalog(
        &self,
        ctx: RequestContext,
        req: UpdateDatabaseCatalogRequest,
    ) -> ServiceResult<DatabaseCatalog> {
        let started = Instant::now();
        let target = self.catalog_target(&ctx, &req.catalog.name, UPDATE).await?;
        let result = target.replace(&req.catalog).await;
        ProjectAudit {
            started,
            method: UPDATE,
            parent: format!("projects/{}", target.project),
            resource: req.catalog.name.clone(),
            request: json!(req),
        }
        .write(
            self,
            &ctx,
            &target.access.user,
            target.access.claims,
            &result,
        )
        .await;
        result.map(Response::new)
    }
}
