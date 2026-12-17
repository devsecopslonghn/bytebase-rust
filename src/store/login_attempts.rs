use super::request::{Error, RequestDb};
use crate::store::metadata_connection::Pool;
use std::time::Instant;
use tokio_postgres::GenericClient;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttemptKind(pub i32);
impl AttemptKind {
    pub const PASSWORD: Self = Self(1);
    pub const EMAIL_CODE: Self = Self(2);
    pub const MFA: Self = Self(3);
    pub const EMAIL_CODE_SEND: Self = Self(4);
    pub fn name(self) -> String {
        match self.0 {
            0 => "LOGIN_ATTEMPT_KIND_UNSPECIFIED".into(),
            1 => "PASSWORD".into(),
            2 => "EMAIL_CODE".into(),
            3 => "MFA".into(),
            4 => "EMAIL_CODE_SEND".into(),
            other => other.to_string(),
        }
    }
}
#[derive(Clone)]
pub struct LoginAttempts {
    db: RequestDb,
}
impl LoginAttempts {
    pub fn new(pool: impl Into<Pool>, deadline: Option<Instant>) -> Self {
        Self {
            db: RequestDb::new(pool, deadline),
        }
    }
    pub async fn claim(
        &self,
        identity: &str,
        kind: AttemptKind,
        maximum: i32,
        window_ns: i64,
    ) -> Result<bool, Error> {
        validate_identity(identity, kind)?;
        let identity = identity.to_owned();
        self.db
            .run(move |client| {
                Box::pin(async move {
                    Self::claim_on(&***client, &identity, kind, maximum, window_ns).await
                })
            })
            .await
    }
    /// Explicit transaction ownership lets the metadata owner compose source DB-time operations.
    pub async fn claim_on(
        client: &impl GenericClient,
        identity: &str,
        kind: AttemptKind,
        maximum: i32,
        window_ns: i64,
    ) -> Result<bool, Error> {
        validate_identity(identity, kind)?;
        let window = seconds(window_ns);
        let restart = kind != AttemptKind::EMAIL_CODE_SEND;
        let row=client.query_opt(r#"
INSERT INTO login_attempt (identity,kind,attempts,last_attempt_at)
VALUES ($1,$2,1,now())
ON CONFLICT (identity,kind) DO UPDATE SET
  attempts=CASE WHEN login_attempt.last_attempt_at < now()-make_interval(secs=>$3) THEN 1 ELSE login_attempt.attempts+1 END,
  last_attempt_at=CASE WHEN $4 OR login_attempt.last_attempt_at < now()-make_interval(secs=>$3) THEN now() ELSE login_attempt.last_attempt_at END
WHERE login_attempt.attempts < $5 OR login_attempt.last_attempt_at < now()-make_interval(secs=>$3)
RETURNING 1
"#,&[&identity,&kind.name(),&window,&restart,&maximum]).await.map_err(|e|Error::Other(format!("failed to claim attempt: {}",Error::Database(e))))?;
        Ok(row.is_some())
    }
    pub async fn clear(&self, identity: &str, kind: AttemptKind) -> Result<(), Error> {
        self.db
            .query(
                "DELETE FROM login_attempt WHERE identity=$1 AND kind=$2".into(),
                vec![Box::new(identity.to_owned()), Box::new(kind.name())],
            )
            .await
            .map_err(|e| Error::Other(format!("failed to clear login attempts: {e}")))?;
        Ok(())
    }
    pub async fn delete_stale(&self, retention_ns: i64) -> Result<u64, Error> {
        let retention = seconds(retention_ns);
        self.db.run(move |client|Box::pin(async move {
            client.execute("DELETE FROM login_attempt WHERE last_attempt_at < now()-make_interval(secs=>$1)",&[&retention]).await
                .map_err(|e|Error::Other(format!("failed to delete stale login attempts: {}",Error::Database(e))))
        })).await
    }
}

fn validate_identity(identity: &str, kind: AttemptKind) -> Result<(), Error> {
    if identity.is_empty() || identity.len() > 2048 || kind.0 == 0 {
        Err(Error::Other(
            "an attempt requires a kind and an identity of at most 2048 bytes".into(),
        ))
    } else {
        Ok(())
    }
}
fn seconds(nanoseconds: i64) -> f64 {
    (nanoseconds / 1_000_000_000) as f64 + (nanoseconds % 1_000_000_000) as f64 / 1_000_000_000.0
}
