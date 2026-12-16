//! One metadata transport policy for pooled requests and dedicated worker sessions.
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::sync::watch;
use tokio_postgres::{
    Client, Config, Connection, Socket,
    config::{Host, SslMode},
    tls::MakeTlsConnect,
};
use tokio_postgres_rustls::MakeRustlsConnect;

#[derive(Clone)]
pub struct MetadataConnection {
    config: Config,
    connector: Connector,
}

#[derive(Clone)]
struct Connector {
    tls: MakeRustlsConnect,
    disabled: bool,
}

type Stream = <MakeRustlsConnect as MakeTlsConnect<Socket>>::Stream;

impl MakeTlsConnect<Socket> for Connector {
    type Stream = Stream;
    type TlsConnect = <MakeRustlsConnect as MakeTlsConnect<Socket>>::TlsConnect;
    type Error = <MakeRustlsConnect as MakeTlsConnect<Socket>>::Error;

    fn make_tls_connect(&mut self, host: &str) -> Result<Self::TlsConnect, Self::Error> {
        // tokio-postgres constructs the connector even for disabled TLS on
        // Unix sockets, where the empty host is not a valid DNS name.
        MakeTlsConnect::<Socket>::make_tls_connect(
            &mut self.tls,
            if self.disabled { "localhost" } else { host },
        )
    }
}

const INVALID: &str = "invalid metadata connection configuration";

fn certificates(path: &str) -> Result<Vec<CertificateDer<'static>>, &'static str> {
    let chain = CertificateDer::pem_file_iter(path)
        .map_err(|_| INVALID)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| INVALID)?;
    if chain.is_empty() {
        return Err(INVALID);
    }
    Ok(chain)
}

impl MetadataConnection {
    pub fn parse(url: &str) -> Result<Self, &'static str> {
        let (mut mode, mut ca, mut cert, mut key) = (None, None, None, None);
        let config: Config = if url.starts_with("postgres://") || url.starts_with("postgresql://") {
            let (base, query) = url.split_once('?').ok_or(INVALID)?;
            let mut params = Vec::new();
            for raw in query.split('&') {
                let (name, value) = form_urlencoded::parse(raw.as_bytes())
                    .next()
                    .ok_or(INVALID)?;
                let field = match name.as_ref() {
                    "sslmode" => &mut mode,
                    "sslrootcert" => &mut ca,
                    "sslcert" => &mut cert,
                    "sslkey" => &mut key,
                    _ => {
                        params.push(raw);
                        continue;
                    }
                };
                if value.is_empty() || field.replace(value.into_owned()).is_some() {
                    return Err(INVALID);
                }
            }
            params.push(match mode.as_deref() {
                Some("disable") => "sslmode=disable",
                Some("verify-full") => "sslmode=require",
                _ => return Err(INVALID),
            });
            format!("{base}?{}", params.join("&"))
                .parse()
                .map_err(|_| INVALID)?
        } else {
            // Keep the existing local keyword DSN contract.
            let local: Config = url.parse().map_err(|_| INVALID)?;
            if local.get_ssl_mode() != SslMode::Disable {
                return Err(INVALID);
            }
            local
        };
        let disabled = config.get_ssl_mode() == SslMode::Disable;
        let mut roots = RootCertStore::empty();
        if disabled {
            if ca.is_some() || cert.is_some() || key.is_some() {
                return Err(INVALID);
            }
        } else {
            if !matches!(config.get_hosts(), [Host::Tcp(host)] if !host.is_empty()) {
                return Err(INVALID);
            }
            for root in certificates(&ca.ok_or(INVALID)?)? {
                roots.add(root).map_err(|_| INVALID)?;
            }
        }
        #[allow(
            deprecated,
            reason = "use the same ring provider as managed PostgreSQL"
        )]
        let provider = rustls::crypto::ring::default_provider();
        let builder = ClientConfig::builder_with_provider(provider.into())
            .with_safe_default_protocol_versions()
            .map_err(|_| INVALID)?
            .with_root_certificates(roots);
        let tls = match (cert, key) {
            (None, None) => builder.with_no_client_auth(),
            (Some(cert), Some(key)) => builder
                .with_client_auth_cert(
                    certificates(&cert)?,
                    PrivateKeyDer::from_pem_file(key).map_err(|_| INVALID)?,
                )
                .map_err(|_| INVALID)?,
            _ => return Err(INVALID),
        };
        Ok(Self {
            config,
            connector: Connector {
                tls: MakeRustlsConnect::new(tls),
                disabled,
            },
        })
    }

    fn generation(self) -> Result<Generation, deadpool_postgres::BuildError> {
        let inner = deadpool_postgres::Pool::builder(self.manager())
            .max_size(4)
            .runtime(deadpool_postgres::Runtime::Tokio1)
            .wait_timeout(Some(Duration::from_secs(10)))
            .create_timeout(Some(Duration::from_secs(5)))
            .build()?;
        Ok(Generation {
            inner,
            config: Some(self),
        })
    }

    fn manager(&self) -> deadpool_postgres::Manager {
        deadpool_postgres::Manager::new(self.config.clone(), self.connector.clone())
    }

    pub(crate) async fn connect(
        &self,
    ) -> Result<(Client, Connection<Socket, Stream>), tokio_postgres::Error> {
        self.config.connect(self.connector.clone()).await
    }
}

/// Keep the out-of-band CancelRequest on the same transport as the session.
/// Probes that supply a local pool retain their original NoTls behavior.
#[derive(Clone)]
pub struct Pool {
    active: Arc<watch::Sender<Arc<Generation>>>,
}

pub(crate) struct Generation {
    inner: deadpool_postgres::Pool,
    pub(crate) config: Option<MetadataConnection>,
}

fn read_url(path: &Path) -> Result<String, &'static str> {
    let content = std::fs::read_to_string(path).map_err(|_| INVALID)?;
    let url = content.trim();
    if url.is_empty() {
        return Err(INVALID);
    }
    Ok(url.to_owned())
}

impl Pool {
    fn new(generation: Generation) -> Self {
        let (tx, _) = watch::channel(Arc::new(generation));
        Self {
            active: Arc::new(tx),
        }
    }

    pub fn open(value: &str) -> Result<(Self, Option<UrlFile>), &'static str> {
        let path = Path::new(value);
        let file = if path.is_absolute() {
            Some(UrlFile {
                path: path.to_owned(),
                current: read_url(path)?,
            })
        } else {
            None
        };
        let url = file.as_ref().map_or(value, |f| f.current.as_str());
        let generation = MetadataConnection::parse(url)?
            .generation()
            .map_err(|_| INVALID)?;
        Ok((Self::new(generation), file))
    }

    pub(crate) fn subscribe(&self) -> watch::Receiver<Arc<Generation>> {
        self.active.subscribe()
    }

    pub(super) fn snapshot(&self) -> Arc<Generation> {
        self.active.borrow().clone()
    }

    pub(crate) fn connection(&self) -> Result<MetadataConnection, &'static str> {
        self.active.borrow().config.clone().ok_or(INVALID)
    }

    pub async fn get(&self) -> Result<deadpool_postgres::Object, deadpool_postgres::PoolError> {
        self.snapshot().get().await
    }
}

pub struct UrlFile {
    path: PathBuf,
    current: String,
}

fn same_target(old: &Config, new: &Config) -> bool {
    old.get_options() == new.get_options()
        && old.get_channel_binding() == new.get_channel_binding()
        && old.get_hosts() == new.get_hosts()
        && old.get_hostaddrs() == new.get_hostaddrs()
        && old.get_ports() == new.get_ports()
        && old.get_dbname() == new.get_dbname()
        && old.get_user() == new.get_user()
        && old.get_ssl_mode() == new.get_ssl_mode()
}

impl UrlFile {
    pub async fn watch(mut self, pool: Pool) {
        // Read through the configured path so atomic secret-file replacement
        // does not leave a watcher attached to an obsolete inode.
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let path = self.path.clone();
            let Ok(Ok(url)) = tokio::task::spawn_blocking(move || read_url(&path)).await else {
                continue;
            };
            if self.current == url {
                continue;
            }
            let Ok(old) = pool.connection() else {
                return;
            };
            let Ok(Ok((url, config))) = tokio::task::spawn_blocking(move || {
                MetadataConnection::parse(&url).map(|c| (url, c))
            })
            .await
            else {
                continue;
            };
            if !same_target(&old.config, &config.config) {
                continue;
            }
            let Ok(candidate) = config.generation() else {
                continue;
            };
            // A bad or partially written secret must leave the live pool intact.
            let probe = async {
                let client = candidate.get().await.ok()?;
                client.simple_query("SELECT 1").await.ok()
            };
            if !matches!(
                tokio::time::timeout(Duration::from_secs(6), probe).await,
                Ok(Some(_))
            ) {
                eprintln!("Metadata connection probe failed, retaining current pool");
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
            // Do not install a stale candidate after a slow handshake.
            let path = self.path.clone();
            let Ok(Ok(latest)) = tokio::task::spawn_blocking(move || read_url(&path)).await else {
                continue;
            };
            if latest == url {
                pool.active.send_replace(Arc::new(candidate));
                self.current = url;
            }
        }
    }
}

impl From<deadpool_postgres::Pool> for Pool {
    fn from(inner: deadpool_postgres::Pool) -> Self {
        Self::new(Generation {
            inner,
            config: None,
        })
    }
}

impl Generation {
    pub(super) async fn get(
        &self,
    ) -> Result<deadpool_postgres::Object, deadpool_postgres::PoolError> {
        self.inner.get().await
    }

    pub(super) async fn cancel(&self, token: tokio_postgres::CancelToken) {
        let _ = match &self.config {
            Some(config) => token.cancel_query(config.connector.clone()).await,
            None => token.cancel_query(tokio_postgres::NoTls).await,
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotation_keeps_database_identity_and_transport() {
        let original: Config = "postgres://app:old@localhost/db?sslmode=require"
            .parse()
            .unwrap();
        for (candidate, allowed) in [
            ("postgres://app:new@localhost/db?sslmode=require", true),
            ("postgres://app:new@localhost/db?sslmode=disable", false),
            ("postgres://app:new@localhost/other?sslmode=require", false),
            ("postgres://app:new@other/db?sslmode=require", false),
            ("postgres://other:new@localhost/db?sslmode=require", false),
        ] {
            assert_eq!(same_target(&original, &candidate.parse().unwrap()), allowed);
        }
    }

    #[test]
    fn keeps_local_sockets_and_encoded_options() {
        let db = MetadataConnection::parse(
            "postgresql:///bb?host=%2Ftmp&sslmode=disable&application_name=a%26b",
        )
        .unwrap();
        assert_eq!(db.config.get_application_name(), Some("a&b"));
        assert!(matches!(db.config.get_hosts(), [Host::Unix(_)]));
        assert!(MetadataConnection::parse("host=localhost sslmode=disable").is_ok());
    }

    #[test]
    fn rejects_ambiguous_transport_without_echoing_credentials() {
        for query in [
            "",
            "sslmode=prefer",
            "sslmode=require",
            "sslmode=verify-full",
            "sslmode=disable&sslrootcert=ca",
            "sslmode=disable&sslkey=x",
            "sslmode=verify-full&%73slmode=disable",
            "sslmode=disable&sslmode=verify-full",
            "sslmode=disable&unknown=x",
        ] {
            assert_eq!(
                MetadataConnection::parse(&format!("postgres://user:secret@localhost/db?{query}"))
                    .err(),
                Some(INVALID)
            );
        }
    }
}
