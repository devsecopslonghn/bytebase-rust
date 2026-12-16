use crate::store::metadata_connection::Pool;
use deadpool_postgres::PoolError;
use std::{error::Error, fmt, time::SystemTime};
use tokio_postgres::Row;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebRefreshToken {
    pub token_hash: String,
    pub user_email: String,
    pub expires_at: SystemTime,
    pub created_at: SystemTime,
}

#[derive(Debug)]
pub enum StoreError {
    Pool(PoolError),
    Database {
        operation: &'static str,
        source: tokio_postgres::Error,
    },
}
impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pool(_) => f.write_str("failed to acquire metadata connection"),
            Self::Database { operation, source } => write!(f, "{operation}: {source}"),
        }
    }
}
impl Error for StoreError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(match self {
            Self::Pool(error) => error,
            Self::Database { source, .. } => source,
        })
    }
}
impl From<PoolError> for StoreError {
    fn from(error: PoolError) -> Self {
        Self::Pool(error)
    }
}

#[derive(Clone)]
pub struct WebRefreshTokens {
    pool: Pool,
}
impl WebRefreshTokens {
    /// Pool/TLS configuration belongs to the metadata owner; these methods never create or migrate tables.
    pub fn new(pool: impl Into<Pool>) -> Self {
        Self { pool: pool.into() }
    }

    /// The database assigns created_at, matching the source store's ignored create field.
    pub async fn create(
        &self,
        token_hash: &str,
        user_email: &str,
        expires_at: SystemTime,
    ) -> Result<(), StoreError> {
        self.pool.get().await?.execute(
            "INSERT INTO web_refresh_token (token_hash, user_email, expires_at) VALUES ($1, $2, $3)",
            &[&token_hash, &user_email, &expires_at],
        ).await.map_err(|source| db_error("failed to create web refresh token",source))?;
        Ok(())
    }
    pub async fn get(&self, token_hash: &str) -> Result<Option<WebRefreshToken>, StoreError> {
        let row = self.pool.get().await?.query_opt(
            "SELECT token_hash, user_email, expires_at, created_at FROM web_refresh_token WHERE token_hash = $1",
            &[&token_hash],
        ).await.map_err(|source| db_error("failed to get web refresh token",source))?;
        row.map(from_row).transpose()
    }
    /// Consumes before the caller checks expiry/user/workspace, as the Go Refresh handler does.
    pub async fn consume(&self, token_hash: &str) -> Result<Option<WebRefreshToken>, StoreError> {
        let row = self.pool.get().await?.query_opt(
            "DELETE FROM web_refresh_token WHERE token_hash = $1 RETURNING token_hash, user_email, expires_at, created_at",
            &[&token_hash],
        ).await.map_err(|source| db_error("failed to get and delete web refresh token",source))?;
        row.map(from_row).transpose()
    }
    pub async fn delete(&self, token_hash: &str) -> Result<(), StoreError> {
        self.pool
            .get()
            .await?
            .execute(
                "DELETE FROM web_refresh_token WHERE token_hash = $1",
                &[&token_hash],
            )
            .await
            .map_err(|source| db_error("failed to delete web refresh token", source))?;
        Ok(())
    }
    pub async fn delete_by_user(&self, user_email: &str) -> Result<(), StoreError> {
        self.pool
            .get()
            .await?
            .execute(
                "DELETE FROM web_refresh_token WHERE user_email = $1",
                &[&user_email],
            )
            .await
            .map_err(|source| db_error("failed to delete web refresh tokens for user", source))?;
        Ok(())
    }
    pub async fn delete_expired(&self) -> Result<u64, StoreError> {
        let client = self.pool.get().await?;
        Self::delete_expired_on(&**client).await
    }
    /// Allows the metadata owner to include cleanup in an explicitly owned transaction.
    pub async fn delete_expired_on(
        client: &impl tokio_postgres::GenericClient,
    ) -> Result<u64, StoreError> {
        client
            .execute(
                "DELETE FROM web_refresh_token WHERE expires_at < NOW()",
                &[],
            )
            .await
            .map_err(|source| db_error("failed to delete expired web refresh tokens", source))
    }
}
fn db_error(operation: &'static str, source: tokio_postgres::Error) -> StoreError {
    StoreError::Database { operation, source }
}
fn from_row(row: Row) -> Result<WebRefreshToken, StoreError> {
    let read = || -> Result<WebRefreshToken, tokio_postgres::Error> {
        Ok(WebRefreshToken {
            token_hash: row.try_get(0)?,
            user_email: row.try_get(1)?,
            expires_at: row.try_get(2)?,
            created_at: row.try_get(3)?,
        })
    };
    read().map_err(|source| db_error("failed to decode web refresh token", source))
}
