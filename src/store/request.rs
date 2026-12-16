use crate::store::metadata_connection::Pool;
use std::{fmt, future::Future, pin::Pin, time::Instant};
use tokio::sync::oneshot;
use tokio_postgres::{Row, types::ToSql};

pub type Parameters = Vec<Box<dyn ToSql + Sync + Send>>;
#[derive(Debug)]
pub enum Error {
    Database(tokio_postgres::Error),
    Other(String),
    Deadline(bool),
    Cancelled,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Database(error) => {
                if let Some(error) = error.as_db_error() {
                    write!(
                        f,
                        "{}: {} (SQLSTATE {})",
                        error.severity(),
                        error.message(),
                        error.code().code()
                    )
                } else {
                    write!(f, "{error}")
                }
            }
            Self::Other(error) => f.write_str(error),
            Self::Deadline(true) => f.write_str("timeout: context deadline exceeded"),
            Self::Deadline(false) => f.write_str("context deadline exceeded"),
            Self::Cancelled => f.write_str("context canceled"),
        }
    }
}
impl std::error::Error for Error {}
impl From<tokio_postgres::Error> for Error {
    fn from(error: tokio_postgres::Error) -> Self {
        Self::Database(error)
    }
}
#[derive(Clone)]
pub struct RequestDb {
    pub pool: Pool,
    pub deadline: Option<Instant>,
}
impl RequestDb {
    pub fn new(pool: impl Into<Pool>, deadline: Option<Instant>) -> Self {
        Self {
            pool: pool.into(),
            deadline,
        }
    }
    pub async fn run<T, F>(&self, operation: F) -> Result<T, Error>
    where
        T: Send + 'static,
        F: for<'a> FnOnce(
                &'a mut deadpool_postgres::Object,
            )
                -> Pin<Box<dyn Future<Output = Result<T, Error>> + Send + 'a>>
            + Send
            + 'static,
    {
        // Keep cancellation paired with the credentials used to acquire the session.
        let pool = self.pool.snapshot();
        let mut client = if let Some(deadline) = self.deadline {
            tokio::time::timeout_at(deadline.into(), pool.get())
                .await
                .map_err(|_| Error::Deadline(false))?
        } else {
            pool.get().await
        }
        .map_err(|e| Error::Other(e.to_string()))?;
        if self.deadline.is_some_and(|d| Instant::now() >= d) {
            return Err(Error::Deadline(false));
        }
        let deadline = self.deadline;
        let (mut send, receive) = oneshot::channel();
        tokio::spawn(async move {
            let outcome = {
                let mut query = operation(&mut client);
                let timeout = async {
                    if let Some(deadline) = deadline {
                        tokio::time::sleep_until(deadline.into()).await
                    } else {
                        std::future::pending::<()>().await
                    }
                };
                tokio::select! {
                    biased;
                    result=&mut query => Ok(result),
                    _=timeout => Err(Error::Deadline(true)),
                    _=send.closed() => Err(Error::Cancelled),
                }
            };
            match outcome {
                Ok(result) => {
                    let _ = send.send(result);
                }
                Err(error) => {
                    let _ = send.send(Err(error));
                    // pgx reports context errors before asynchronous CancelRequest/connection cleanup finishes.
                    let cleanup = async {
                        pool.cancel(client.cancel_token()).await;
                        let _ = client.simple_query("").await;
                    };
                    let _ = tokio::time::timeout(std::time::Duration::from_secs(15), cleanup).await;
                    // Retain the pool slot throughout cleanup; the canceled connection is never recycled.
                    drop(deadpool_postgres::Object::take(client));
                }
            }
        });
        receive
            .await
            .map_err(|_| Error::Other("metadata request task stopped".into()))?
    }
    pub async fn query(&self, query: String, parameters: Parameters) -> Result<Vec<Row>, Error> {
        self.query_inner(std::borrow::Cow::Owned(query), parameters)
            .await
    }

    /// Only fixed SQL is eligible for the connection-local statement cache.
    pub(crate) async fn query_static(
        &self,
        query: &'static str,
        parameters: Parameters,
    ) -> Result<Vec<Row>, Error> {
        self.query_inner(std::borrow::Cow::Borrowed(query), parameters)
            .await
    }

    async fn query_inner(
        &self,
        query: std::borrow::Cow<'static, str>,
        parameters: Parameters,
    ) -> Result<Vec<Row>, Error> {
        self.run(move |client| {
            Box::pin(async move {
                let parameters: Vec<&(dyn ToSql + Sync)> = parameters
                    .iter()
                    .map(|p| p.as_ref() as &(dyn ToSql + Sync))
                    .collect();
                match query {
                    std::borrow::Cow::Owned(sql) => Ok(client.query(&sql, &parameters).await?),
                    std::borrow::Cow::Borrowed(sql) => {
                        let statement = client.prepare_cached(sql).await?;
                        Ok(client.query(&statement, &parameters).await?)
                    }
                }
            })
        })
        .await
    }
}
