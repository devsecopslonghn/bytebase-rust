use super::{AuthService, PREVIEW, READ, headers, internal, resource_ids, sources, update::vendor};
use crate::auth::wire::bytebase::v1::{ListInstanceDatabaseRequest, ListInstanceDatabaseResponse};
use crate::store::request::RequestDb;
use base64::{Engine, engine::general_purpose::STANDARD};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::{Value, json};
use std::time::Duration;
use tokio_postgres::{Config, NoTls, config::SslMode};

pub(in crate::auth) fn connection(source: &Value, secret: &str) -> Result<Config, ConnectError> {
    let unsupported = || {
        ConnectError::unimplemented(
            "expected verified PostgreSQL TLS or a plaintext loopback address",
        )
    };
    let tls = source["useSsl"] == true;
    if tls != (source["verifyTlsCertificate"] == true)
        || (!tls
            && ["obfuscatedSslCa", "obfuscatedSslCert", "obfuscatedSslKey"]
                .iter()
                .any(|key| source.get(*key).is_some()))
        || !matches!(
            source["authenticationType"].as_str(),
            None | Some("PASSWORD")
        )
        || source.as_object().is_none_or(|fields| {
            fields.keys().any(|key| {
                !matches!(
                    key.as_str(),
                    "id" | "type"
                        | "host"
                        | "port"
                        | "database"
                        | "username"
                        | "authenticationType"
                        | "useSsl"
                        | "verifyTlsCertificate"
                        | "obfuscatedPassword"
                        | "obfuscatedSslCa"
                        | "obfuscatedSslCert"
                        | "obfuscatedSslKey"
                )
            })
        })
    {
        return Err(unsupported());
    }
    let mut config = Config::new();
    let host = source["host"]
        .as_str()
        .filter(|host| {
            if tls {
                rustls::pki_types::ServerName::try_from(*host).is_ok()
            } else {
                host.parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
            }
        })
        .ok_or_else(unsupported)?;
    let port = source["port"]
        .as_str()
        .filter(|p| !p.is_empty())
        .ok_or_else(unsupported)?
        .parse::<u16>()
        .map_err(|_| ConnectError::invalid_argument("invalid PostgreSQL port"))?;
    let database = source["database"]
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or("postgres");
    let username = source["username"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(unsupported)?;
    config
        .host(host)
        .port(port)
        .user(username)
        .dbname(database)
        .ssl_mode(if tls {
            SslMode::Require
        } else {
            SslMode::Disable
        })
        .connect_timeout(Duration::from_secs(5));
    if let Some(encoded) = source["obfuscatedPassword"].as_str() {
        config.password(decode(encoded, secret)?);
    }
    Ok(config)
}

pub(super) fn decode(encoded: &str, secret: &str) -> Result<Vec<u8>, ConnectError> {
    if secret.is_empty() {
        return Err(ConnectError::internal("server auth secret is missing"));
    }
    let mut password = STANDARD
        .decode(encoded)
        .map_err(|_| ConnectError::internal("invalid stored credential"))?;
    for (b, k) in password.iter_mut().zip(secret.bytes().cycle()) {
        *b ^= k
    }
    Ok(password)
}

pub(super) fn roots(pem: &[u8]) -> Result<rustls::RootCertStore, ConnectError> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let mut roots = rustls::RootCertStore::empty();
    let (count, _) = roots.add_parsable_certificates(CertificateDer::pem_slice_iter(pem).flatten());
    if count == 0 {
        return Err(ConnectError::invalid_argument(
            "invalid ssl_ca PEM: no valid CERTIFICATE PEM block found",
        ));
    }
    Ok(roots)
}

pub(super) fn client_identity(
    cert: &[u8],
    key: &[u8],
) -> Result<Option<rustls::sign::CertifiedKey>, ConnectError> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    if cert.is_empty() && key.is_empty() {
        return Ok(None);
    }
    if cert.is_empty() || key.is_empty() {
        return Err(ConnectError::invalid_argument(
            "ssl_cert and ssl_key must be both set or unset",
        ));
    }
    let invalid = || ConnectError::invalid_argument("invalid ssl_cert or ssl_key PEM");
    let chain = CertificateDer::pem_slice_iter(cert)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| invalid())?;
    let private = PrivateKeyDer::from_pem_slice(key).map_err(|_| invalid())?;
    #[allow(deprecated, reason = "use the same ring provider as the connector")]
    let provider = rustls::crypto::ring::default_provider();
    let identity =
        rustls::sign::CertifiedKey::from_der(chain, private, &provider).map_err(|_| invalid())?;
    identity.keys_match().map_err(|_| invalid())?;
    Ok(Some(identity))
}

pub(in crate::auth) async fn connector(
    source: &Value,
    secret: &str,
) -> Result<tokio_postgres_rustls::MakeRustlsConnect, ConnectError> {
    Ok(tokio_postgres_rustls::MakeRustlsConnect::new(
        tls_config(source, secret).await?,
    ))
}

pub(super) async fn tls_config(
    source: &Value,
    secret: &str,
) -> Result<rustls::ClientConfig, ConnectError> {
    let roots = if let Some(ca) = source["obfuscatedSslCa"].as_str() {
        roots(&decode(ca, secret)?)?
    } else {
        tokio::task::spawn_blocking(|| {
            let mut roots = rustls::RootCertStore::empty();
            roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
            roots
        })
        .await
        .map_err(|_| ConnectError::internal("failed to load TLS roots"))?
    };
    #[allow(deprecated, reason = "use the same ring provider as SMTP")]
    let provider = rustls::crypto::ring::default_provider();
    let config = rustls::ClientConfig::builder_with_provider(provider.into())
        .with_safe_default_protocol_versions()
        .map_err(|_| ConnectError::internal("invalid TLS configuration"))?
        .with_root_certificates(roots);
    let cert = decode(
        source["obfuscatedSslCert"].as_str().unwrap_or_default(),
        secret,
    )?;
    let key = decode(
        source["obfuscatedSslKey"].as_str().unwrap_or_default(),
        secret,
    )?;
    let config = match client_identity(&cert, &key)? {
        Some(identity) => config.with_client_cert_resolver(std::sync::Arc::new(
            rustls::sign::SingleCertAndKey::from(identity),
        )),
        None => config.with_no_client_auth(),
    };
    Ok(config)
}

fn failure(error: tokio_postgres::Error, ping: bool) -> ConnectError {
    let category = match error.code().map(|c| c.code()) {
        // PostgreSQL also uses invalid_authorization_specification when
        // the server requires a client certificate and none was provided.
        Some("28000")
            if error
                .as_db_error()
                .is_some_and(|db| db.message().to_ascii_lowercase().contains("certificate")) =>
        {
            "ssl_tls_failed"
        }
        Some("28P01" | "28000") => "auth_failed",
        Some("42501") => "permission_denied",
        Some(_) => "unknown",
        // tokio-postgres exposes no public TLS error kind. Its outer Display
        // string describes the phase and contains no server diagnostics.
        None if error.to_string() == "error performing TLS handshake" => "ssl_tls_failed",
        None => "network_unreachable",
    };
    let mut result = if ping {
        ConnectError::invalid_argument("failed to connect to database")
    } else {
        ConnectError::internal("failed to inspect PostgreSQL databases")
    };
    result.response_headers_mut().insert(
        "bytebase-connection-failure-category",
        axum::http::HeaderValue::from_static(category),
    );
    result
}

pub(in crate::auth) fn admin_source<'a>(
    meta: &'a Value,
    instance: &str,
) -> Result<&'a Value, ConnectError> {
    meta["dataSources"]
        .as_array()
        .and_then(|sources| sources.iter().find(|s| s["type"] == "ADMIN"))
        .ok_or_else(|| {
            ConnectError::unknown(format!(
                "admin data source not found for instance {:?}",
                instance
            ))
        })
}

pub(in crate::auth) async fn sync_client(
    meta: &Value,
    secret: &str,
    instance: &str,
    database: Option<&str>,
) -> Result<tokio_postgres::Client, ConnectError> {
    let source = admin_source(meta, instance)?;
    if meta["engine"] != "POSTGRES" {
        return Err(ConnectError::unimplemented("unsupported database engine"));
    }
    let application = if database.is_some() {
        "bytebase-schema-sync"
    } else {
        "bytebase-instance-sync"
    };
    source_client(source, secret, database, application).await
}

pub(in crate::auth) async fn source_client(
    source: &Value,
    secret: &str,
    database: Option<&str>,
    application: &str,
) -> Result<tokio_postgres::Client, ConnectError> {
    let mut config = connection(source, secret)?;
    if let Some(name) = database {
        config.dbname(name);
    }
    config.application_name(application);
    let failed = |_| ConnectError::unknown("PostgreSQL connection failed");
    let client = if config.get_ssl_mode() == SslMode::Require {
        let tls = connector(source, secret).await?;
        let (client, conn) = config.connect(tls).await.map_err(failed)?;
        tokio::spawn(conn);
        client
    } else {
        let (client, conn) = config.connect(NoTls).await.map_err(failed)?;
        tokio::spawn(conn);
        client
    };
    Ok(client)
}

pub(in crate::auth) async fn set_database_owner(
    client: &tokio_postgres::Client,
) -> Result<(), String> {
    let failure =
        |step: String, error| format!("{step}: {}", crate::store::request::Error::Database(error));
    let owner: String = client.query_one(
        "SELECT r.rolname FROM pg_catalog.pg_roles r JOIN pg_catalog.pg_database d ON d.datdba=r.oid WHERE d.datname=pg_catalog.current_database()",
        &[],
    ).await.map_err(|err|failure("failed to get database owner".into(),err))?.get(0);
    let role = owner.replace('"', "\"\"");
    client
        .batch_execute(&format!("SET ROLE \"{role}\";"))
        .await
        .map_err(|err| {
            failure(
                format!("failed to set role to database owner {owner:?}"),
                err,
            )
        })
}

// Constant projections do not execute the submitted SQL. The PostgreSQL
// tenant driver still opens a connection and checks role membership.
pub(in crate::auth) async fn report_driver(
    engine: &str,
    source: &Value,
    secret: &str,
    database: &str,
    standard: bool,
) -> Option<Result<(), String>> {
    if source["type"] != "ADMIN" || source["useSsl"] == true {
        return None;
    }
    match engine {
        "MYSQL" | "MARIADB" => {
            // Both drivers open lazily and ignore the PostgreSQL tenant flag.
            super::mysql::options(source, secret).ok()?;
            return Some(Ok(()));
        }
        "POSTGRES" if standard => {
            connection(source, secret).ok()?;
            return Some(Ok(()));
        }
        "POSTGRES" => {}
        _ => return None,
    }
    tokio::time::timeout(Duration::from_secs(10), async {
        let client = source_client(source, secret, Some(database), "bytebase-report")
            .await
            .ok()?;
        Some(set_database_owner(&client).await)
    })
    .await
    .ok()?
}

pub(super) async fn databases(
    client: &tokio_postgres::Client,
) -> Result<Vec<String>, ConnectError> {
    let rows = client
        .query(
            "SELECT datname FROM pg_catalog.pg_database ORDER BY datname",
            &[],
        )
        .await
        .map_err(|e| failure(e, false))?;
    Ok(rows
        .into_iter()
        .map(|r| r.get::<_, String>(0))
        .filter(|name| {
            !matches!(
                name.as_str(),
                "template0"
                    | "template1"
                    | "rdsadmin"
                    | "cloudsql"
                    | "cloudsqladmin"
                    | "alloydbadmin"
                    | "alloydbmetadata"
            )
        })
        .collect())
}

async fn query<T: tokio_postgres::tls::MakeTlsConnect<tokio_postgres::Socket>>(
    config: Config,
    ping: bool,
    tls: T,
) -> Result<Vec<String>, ConnectError> {
    let (client, connection) = config.connect(tls).await.map_err(|e| failure(e, ping))?;
    // Poll the connection only while the request is alive.
    let work = async {
        if ping {
            client
                .simple_query("SELECT 1")
                .await
                .map_err(|e| failure(e, true))?;
            return Ok(Vec::new());
        }
        databases(&client).await
    };
    tokio::select! {
        result=work=>result,
        _=connection=>Err(ConnectError::internal("PostgreSQL connection closed")),
    }
}

pub(super) async fn validate(
    engine: &Value,
    source: &Value,
    secret: &str,
) -> Result<(), ConnectError> {
    match engine.as_str() {
        Some("REDIS") => return super::redis::ping(source, secret).await,
        Some("MYSQL" | "MARIADB") => super::mysql::inspect(source, secret, true).await?,
        Some("POSTGRES") => inspect(source, secret, true).await?,
        _ => {
            return Err(ConnectError::unimplemented(
                "data source validation for this engine is pending",
            ));
        }
    };
    Ok(())
}

pub(super) async fn inspect(
    source: &Value,
    secret: &str,
    ping: bool,
) -> Result<Vec<String>, ConnectError> {
    let config = connection(source, secret)?;
    tokio::time::timeout(Duration::from_secs(10), async {
        if config.get_ssl_mode() == SslMode::Require {
            query(config, ping, connector(source, secret).await?).await
        } else {
            query(config, ping, NoTls).await
        }
    })
    .await
    .map_err(|_| ConnectError::deadline_exceeded("PostgreSQL connection timed out"))?
}

impl AuthService {
    pub(in crate::auth) async fn list_instance_database(
        &self,
        ctx: RequestContext,
        req: ListInstanceDatabaseRequest,
    ) -> ServiceResult<ListInstanceDatabaseResponse> {
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, claims) = self.authenticate_access(&token).await?;
        let ws = &claims.workspace_id;
        let name = &req.name;
        let (owner, id) = if let Ok([id]) = resource_ids(name, ["instances"]) {
            (None, id)
        } else if let Ok([p, id]) = resource_ids(name, ["projects", "instances"]) {
            (Some(p), id)
        } else {
            return Err(ConnectError::invalid_argument(format!(
                "invalid instance name {name:?}"
            )));
        };
        let data = if let Some(candidate) = req.instance.as_option() {
            let scope = owner.map(|p| format!("projects/{p}")).unwrap_or_default();
            let projects = self
                .authorize_project_principal(
                    &ctx,
                    PREVIEW,
                    "bb.instances.create",
                    std::slice::from_ref(&scope),
                    &user,
                    &claims,
                )
                .await?;
            if let Some(p) = owner {
                if p == "-" {
                    return Err(ConnectError::invalid_argument(format!(
                        "invalid instance parent {scope:?}"
                    )));
                }
                if p == "default" || p == format!("default-{ws}") {
                    return Err(ConnectError::invalid_argument(format!(
                        "default project {scope:?} cannot own instances"
                    )));
                }
                if !projects
                    .iter()
                    .any(|project| project.id == p && !project.deleted)
                {
                    return Err(ConnectError::not_found(format!(
                        "project {scope:?} not found"
                    )));
                }
            }
            if let Some(env) = candidate.environment.as_deref().filter(|s| !s.is_empty()) {
                resource_ids(env, ["environments"])?;
            }
            let mut data = json!(candidate);
            vendor(&data)?;
            if let Some(list) = data.get_mut("dataSources").and_then(Value::as_array_mut) {
                for source in list {
                    *source = sources::store_source(source, &self.secret)?;
                }
            }
            data
        } else {
            let row=RequestDb::new(self.pool.clone(),ctx.deadline()).query(format!("{READ} WHERE i.workspace=$1 AND i.resource_id=$2 AND i.project IS NOT DISTINCT FROM $3::text"),
                vec![Box::new(ws.clone()),Box::new(id.to_owned()),Box::new(owner.map(str::to_owned))]).await.map_err(internal)?.pop().ok_or_else(||ConnectError::not_found(format!("instance {name:?} not found")))?;
            if let Some(p) = owner
                && row.get::<_, Option<bool>>(5) != Some(false)
            {
                return Err(ConnectError::not_found(format!("project {p:?} not found")));
            }
            self.authorize_project_principal(
                &ctx,
                PREVIEW,
                "bb.instances.get",
                std::slice::from_ref(name),
                &user,
                &claims,
            )
            .await?;
            serde_json::from_str(row.get(4)).map_err(internal)?
        };
        let admin = data["dataSources"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|s| s["type"] == "ADMIN")
            .ok_or_else(|| {
                ConnectError::internal(format!("admin data source not found for instance {id:?}"))
            })?;
        let databases = match data["engine"].as_str() {
            Some("REDIS") => super::redis::discover(admin, &self.secret, id).await?.names,
            Some("POSTGRES") => inspect(admin, &self.secret, false).await?,
            Some("MYSQL" | "MARIADB") => super::mysql::inspect(admin, &self.secret, false).await?,
            _ => {
                return Err(ConnectError::unimplemented(
                    "database preview for this engine is pending",
                ));
            }
        };
        Ok(Response::new(ListInstanceDatabaseResponse {
            databases,
            ..Default::default()
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn connection_rejects_unsupported_transport_before_dialing() {
        for extra in [
            json!({"host":"example.invalid"}),
            json!({"host":"192.0.2.1"}),
            json!({"host":"/tmp"}),
            json!({"useSsl":true}),
            json!({"verifyTlsCertificate":true}),
            json!({"authenticationType":"AWS_RDS_IAM"}),
            json!({"sshHost":"localhost"}),
            json!({"obfuscatedSslKey":"invalid"}),
            json!({"extraConnectionParameters":{"sslmode":"disable"}}),
        ] {
            let mut source = json!({"username":"preview","host":"127.0.0.1","port":"5432"});
            source
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            assert!(connection(&source, "fixture").is_err());
        }
    }
    #[test]
    fn connection_uses_discrete_parameters() {
        let source = json!({"username":"a b","host":"::1","port":"6543","database":"team db","obfuscatedPassword":"Cg=="});
        let config = connection(&source, "a").unwrap();
        assert_eq!(config.get_user(), Some("a b"));
        assert_eq!(config.get_dbname(), Some("team db"));
        assert_eq!(config.get_ports(), &[6543]);
        assert_eq!(config.get_password(), Some(b"k".as_slice()));
    }
}
