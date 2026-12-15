use super::{
    ADD_DATA_SOURCE, AuthService, Instance, REMOVE_DATA_SOURCE, SessionPolicy, UPDATE_DATA_SOURCE,
    headers, internal, now_seconds, sources,
    update::{Target, vendor},
};
use crate::{
    auth::{
        database::redact,
        project_create::ProjectAudit,
        session_policy::Subscription,
        wire::bytebase::v1::{
            AddDataSourceRequest, RemoveDataSourceRequest, UpdateDataSourceRequest,
        },
    },
    store::request::RequestDb,
};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::{Value, json};
use std::time::Instant;

struct Change {
    method: &'static str,
    name: String,
    source: Option<Value>,
    paths: Option<Vec<String>>,
    allow_missing: bool,
    validate_only: bool,
}

pub(in crate::auth) fn permit_reader(
    plan: &Subscription,
    active: bool,
    id: &str,
) -> Result<(), ConnectError> {
    if !plan.feature_enabled("FEATURE_INSTANCE_READ_ONLY_CONNECTION") {
        return Err(ConnectError::permission_denied(
            "feature FEATURE_INSTANCE_READ_ONLY_CONNECTION is a TEAM feature, please upgrade to access it",
        ));
    }
    if !plan.unified_instances() && !active {
        return Err(ConnectError::permission_denied(format!(
            "feature \"FEATURE_INSTANCE_READ_ONLY_CONNECTION\" requires an activated instance under the current license: {id}"
        )));
    }
    Ok(())
}

fn patch(
    stored: &mut Value,
    fields: &Value,
    paths: &[String],
    secret: &str,
) -> Result<(), ConnectError> {
    // Updating an endpoint with a stored keytab needs the full retention checks.
    if stored["saslConfig"].is_object()
        || stored["externalSecret"].is_object()
        || !matches!(
            stored["authenticationType"].as_str(),
            None | Some("PASSWORD")
        )
        || stored.as_object().is_some_and(|m| {
            m.keys().any(|k| {
                k.starts_with("obfuscated")
                    && !matches!(
                        k.as_str(),
                        "obfuscatedPassword"
                            | "obfuscatedSslCa"
                            | "obfuscatedSslCert"
                            | "obfuscatedSslKey"
                    )
            })
        })
    {
        return Err(ConnectError::unimplemented(
            "advanced connection settings are pending",
        ));
    }
    for path in paths {
        let key = match path.as_str() {
            "host" | "port" | "database" | "username" => path.as_str(),
            "ssl_ca" | "ssl_cert" | "ssl_key" => continue,
            "use_ssl" => "useSsl",
            "verify_tls_certificate" => "verifyTlsCertificate",
            "password" => {
                let mut input = json!({});
                if let Some(password) = fields.get("password") {
                    input["password"] = password.clone()
                }
                let value = sources::store_source(&input, secret)?;
                if let Some(v) = value.get("obfuscatedPassword") {
                    stored["obfuscatedPassword"] = v.clone()
                } else if let Some(m) = stored.as_object_mut() {
                    m.remove("obfuscatedPassword");
                }
                continue;
            }
            "id" | "type" => {
                return Err(ConnectError::invalid_argument(format!(
                    "unsupported update_mask {path:?}"
                )));
            }
            _ => {
                return Err(ConnectError::unimplemented(
                    "unsupported data source update field",
                ));
            }
        };
        if let Some(value) = fields.get(key) {
            stored[key] = value.clone()
        } else if let Some(m) = stored.as_object_mut() {
            m.remove(key);
        }
    }
    patch_tls(stored, fields, paths, secret)
}

// Evaluate the final TLS configuration, independent of the order of mask paths.
// In particular, a certificate and key may be supplied in either order.
fn patch_tls(
    stored: &mut Value,
    fields: &Value,
    paths: &[String],
    secret: &str,
) -> Result<(), ConnectError> {
    const TLS_FIELDS: [(&str, &str, &str); 3] = [
        ("ssl_ca", "sslCa", "obfuscatedSslCa"),
        ("ssl_cert", "sslCert", "obfuscatedSslCert"),
        ("ssl_key", "sslKey", "obfuscatedSslKey"),
    ];
    let mut input = json!({"useSsl":stored["useSsl"]==true});
    if stored["useSsl"] == true {
        for (path, wire, storage) in TLS_FIELDS {
            if paths.iter().any(|p| p == path) {
                if let Some(value) = fields.get(wire) {
                    input[wire] = value.clone()
                }
            } else if let Some(encoded) = stored[storage].as_str() {
                let bytes = super::preview::decode(encoded, secret)?;
                let pem = String::from_utf8(bytes)
                    .map_err(|_| ConnectError::internal("invalid stored TLS material"))?;
                input[wire] = json!(pem);
            }
        }
    }
    let merged = sources::store_source(&input, secret)?;
    let result = stored
        .as_object_mut()
        .ok_or_else(|| ConnectError::internal("invalid stored data source"))?;
    for (_, _, storage) in TLS_FIELDS {
        if let Some(value) = merged.get(storage) {
            result.insert(storage.to_owned(), value.clone());
        } else {
            result.remove(storage);
        }
    }
    Ok(())
}

impl Change {
    fn validate(&self) -> Result<(), ConnectError> {
        let Some(source) = &self.source else {
            return Err(ConnectError::invalid_argument(
                if self.method == UPDATE_DATA_SOURCE {
                    "datasource is required"
                } else {
                    "data sources is required"
                },
            ));
        };
        if self.method == UPDATE_DATA_SOURCE && self.paths.is_none() {
            return Err(ConnectError::invalid_argument("update_mask must be set"));
        }
        if self.method == ADD_DATA_SOURCE && source["type"] != "READ_ONLY" {
            return Err(ConnectError::invalid_argument(
                "only support adding read-only data source",
            ));
        }
        Ok(())
    }
    fn apply(
        &self,
        metadata: &mut Value,
        plan: &Subscription,
        instance: &str,
        secret: &str,
    ) -> Result<(), ConnectError> {
        let fields = self
            .source
            .as_ref()
            .ok_or_else(|| ConnectError::invalid_argument("data sources is required"))?;
        let id = fields["id"].as_str().unwrap_or_default();
        let mut list = metadata["dataSources"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let index = list.iter().position(|s| s["id"] == id);
        if self.method == REMOVE_DATA_SOURCE {
            let i = index.ok_or_else(|| ConnectError::not_found("data source not found"))?;
            if list[i]["type"] != "READ_ONLY" {
                return Err(ConnectError::invalid_argument(
                    "only support remove read-only data source",
                ));
            }
            list.remove(i);
            metadata["dataSources"] = Value::Array(list);
            return Ok(());
        }
        let adding = self.method == ADD_DATA_SOURCE || (self.allow_missing && index.is_none());
        if adding {
            if fields["type"] != "READ_ONLY" {
                return Err(ConnectError::invalid_argument(
                    "only support adding read-only data source",
                ));
            }
            if index.is_some() {
                return Err(ConnectError::not_found(
                    "data source already exists with the same name",
                ));
            }
            if id.is_empty() {
                return Err(ConnectError::invalid_argument("data source id is required"));
            }
            list.push(sources::store_source(fields, secret)?);
        } else {
            let i = index.ok_or_else(|| {
                ConnectError::not_found(format!("cannot found data source {id:?}"))
            })?;
            if list[i]["type"] == "READ_ONLY" {
                permit_reader(plan, metadata["activation"] == true, instance)?
            }
            patch(
                &mut list[i],
                fields,
                self.paths.as_deref().unwrap_or_default(),
                secret,
            )?;
        }
        metadata["dataSources"] = Value::Array(list);
        vendor(metadata)?;
        sources::validate(
            metadata["dataSources"]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_default(),
        )?;
        if adding {
            permit_reader(plan, metadata["activation"] == true, instance)?
        }
        if !(matches!(metadata["engine"].as_str(), Some("POSTGRES" | "MYSQL"))
            || self.validate_only && metadata["engine"] == "MARIADB")
        {
            return Err(ConnectError::unimplemented(
                "live connection validation and other instance engines are pending",
            ));
        }
        Ok(())
    }
}
impl AuthService {
    async fn change_data_source(
        &self,
        ctx: RequestContext,
        change: Change,
        request: Value,
    ) -> ServiceResult<Instance> {
        let started = Instant::now();
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, claims) = self.authenticate_access(&token).await?;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let ws = claims.workspace_id.clone();
        let target = Target::resolve(&db, &ws, &change.name, false).await?;
        self.authorize_project_principal(
            &ctx,
            change.method,
            "bb.instances.update",
            std::slice::from_ref(&change.name),
            &user,
            &claims,
        )
        .await?;
        let audit = ProjectAudit {
            started,
            method: change.method,
            resource: change.name.clone(),
            request: redact(request),
            parent: target
                .as_ref()
                .and_then(|t| t.owner.as_ref())
                .map(|p| format!("projects/{p}"))
                .unwrap_or_else(|| format!("workspaces/{ws}")),
        };
        let validate_only = change.validate_only;
        let result = async {
            change.validate()?;
            let target = target.ok_or_else(|| {
                ConnectError::invalid_argument(format!("invalid instance name {:?}", change.name))
            })?;
            let plan = SessionPolicy::new(self.pool.clone(), self.license.clone())
                .with_deadline(ctx.deadline())
                .effective(&ws, now_seconds())
                .await;
            let secret = self.secret.clone();
            let (instance, preview) = db
                .run(move |client| {
                    Box::pin(async move {
                        let tx = client.transaction().await?;
                        let Some(row) = target.lock(&tx, &ws).await? else {
                            return Ok(Err(ConnectError::not_found(format!(
                                "instance {:?} not found",
                                change.name
                            ))));
                        };
                        if let Err(e) = target.check_live(&row, &change.name) {
                            return Ok(Err(e));
                        }
                        let mut metadata: Value = serde_json::from_str(row.get(4))
                            .map_err(|e| crate::store::request::Error::Other(e.to_string()))?;
                        if let Err(e) = change.apply(&mut metadata, &plan, &target.id, &secret) {
                            return Ok(Err(e));
                        }
                        if validate_only {
                            let id = change.source.as_ref().and_then(|source| source.get("id"));
                            let Some(source) = metadata["dataSources"]
                                .as_array()
                                .into_iter()
                                .flatten()
                                .find(|v| v.get("id") == id)
                            else {
                                return Ok(Err(ConnectError::not_found("data source not found")));
                            };
                            let output = super::render(
                                &change.name,
                                &metadata,
                                row.get(3),
                                false,
                                plan.unified_instances(),
                            );
                            return Ok(output.map(|instance| {
                                (instance, Some((metadata["engine"].clone(), source.clone())))
                            }));
                        }
                        let result = target
                            .persist(&tx, &ws, row.get(3), &metadata, &plan)
                            .await?;
                        if result.is_ok() {
                            tx.commit().await?
                        }
                        Ok(result.map(|instance| (instance, None)))
                    })
                })
                .await
                .map_err(internal)??;
            if let Some((engine, source)) = preview {
                super::preview::validate(&engine, &source, &self.secret).await?;
            }
            Ok(instance)
        }
        .await;
        let data = result.as_ref().map(|i| json!(i)).map_err(Clone::clone);
        if !validate_only || result.is_err() {
            audit.write(self, &ctx, &user, claims, &data).await;
        }
        result.map(Response::new)
    }
    pub(in crate::auth) async fn add_data_source(
        &self,
        ctx: RequestContext,
        req: AddDataSourceRequest,
    ) -> ServiceResult<Instance> {
        let change = Change {
            method: ADD_DATA_SOURCE,
            name: req.name.clone(),
            source: req.data_source.as_option().map(|d| json!(d)),
            paths: None,
            allow_missing: false,
            validate_only: req.validate_only,
        };
        self.change_data_source(ctx, change, json!(req)).await
    }
    pub(in crate::auth) async fn remove_data_source(
        &self,
        ctx: RequestContext,
        req: RemoveDataSourceRequest,
    ) -> ServiceResult<Instance> {
        let change = Change {
            method: REMOVE_DATA_SOURCE,
            name: req.name.clone(),
            source: req.data_source.as_option().map(|d| json!(d)),
            paths: None,
            allow_missing: false,
            validate_only: false,
        };
        self.change_data_source(ctx, change, json!(req)).await
    }
    pub(in crate::auth) async fn update_data_source(
        &self,
        ctx: RequestContext,
        req: UpdateDataSourceRequest,
    ) -> ServiceResult<Instance> {
        let change = Change {
            method: UPDATE_DATA_SOURCE,
            name: req.name.clone(),
            source: req.data_source.as_option().map(|d| json!(d)),
            paths: req.update_mask.as_option().map(|m| m.paths.clone()),
            allow_missing: req.allow_missing,
            validate_only: req.validate_only,
        };
        self.change_data_source(ctx, change, json!(req)).await
    }
}
