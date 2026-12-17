use super::error;
use crate::auth::wire::bytebase::v1::{
    InstanceImportFailure, InstanceImportResult, instance_import_failure::CreationOutcome,
    instance_import_result::Outcome,
};
use connectrpc::{ConnectError, ErrorCode};
use serde_json::json;

fn failed(err: ConnectError, state: CreationOutcome) -> InstanceImportResult {
    let failure = InstanceImportFailure {
        status: error::status(err).into(),
        creation_outcome: state.into(),
        ..Default::default()
    };
    InstanceImportResult {
        outcome: Some(Outcome::Failure(Box::new(failure))),
        ..Default::default()
    }
}
pub(super) fn rejected(err: ConnectError) -> InstanceImportResult {
    failed(err, CreationOutcome::NOT_CREATED)
}
pub(super) fn uncertain(code: ErrorCode) -> InstanceImportResult {
    failed(
        error::reason(
            ConnectError::new(
                code,
                "Bytebase could not confirm whether this instance was created. Check the instance list before retrying.",
            ),
            "INSTANCE_CREATION_FAILED",
            false,
        ),
        CreationOutcome::UNKNOWN,
    )
}
pub(super) fn creation(err: ConnectError, writing: bool) -> InstanceImportResult {
    use ErrorCode::*;
    if writing
        && !matches!(
            err.code,
            AlreadyExists | InvalidArgument | ResourceExhausted | PermissionDenied | NotFound
        )
    {
        return uncertain(err.code);
    }
    if let Some(category) = err
        .response_headers()
        .get("bytebase-connection-failure-category")
        .and_then(|value| value.to_str().ok())
    {
        return rejected(error::detail(
            ConnectError::failed_precondition("Bytebase could not connect with these settings"),
            "google.rpc.ErrorInfo",
            json!({"reason":"INSTANCE_CONNECTION_FAILED","domain":"bytebase.com","metadata":{"category":category}}),
        ));
    }
    let message = err.message.as_deref().unwrap_or_default();
    let (code, reason, text) = match err.code {
        ResourceExhausted => (
            err.code,
            "INSTANCE_LIMIT_EXCEEDED",
            "The workspace instance or activated-instance limit has been reached. Remove instances that are no longer needed or raise the limit, then retry.",
        ),
        AlreadyExists => (
            err.code,
            "INSTANCE_ID_EXISTS",
            "This instance ID already exists. Check the existing instance or choose a different ID.",
        ),
        NotFound if message.starts_with("environment ") => {
            (InvalidArgument, "INSTANCE_SETTINGS_INVALID", message)
        }
        NotFound => (
            err.code,
            "DESTINATION_NOT_FOUND",
            "The destination no longer exists.",
        ),
        InvalidArgument => (err.code, "INSTANCE_SETTINGS_INVALID", message),
        PermissionDenied => (
            InvalidArgument,
            "INSTANCE_SETTINGS_INVALID",
            "The instance settings require permissions or subscription features that are unavailable.",
        ),
        Canceled => (
            err.code,
            "REQUEST_CANCELED",
            "The request was canceled before this entry was processed",
        ),
        DeadlineExceeded => (
            err.code,
            "REQUEST_DEADLINE_EXCEEDED",
            "The request deadline passed before this entry was processed",
        ),
        _ => (
            err.code,
            "INSTANCE_VALIDATION_FAILED",
            "Bytebase could not check these instance settings, so nothing was created. Retry.",
        ),
    };
    rejected(error::reason(
        ConnectError::new(code, text.to_owned()),
        reason,
        false,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_ambiguous_writes_require_reconciliation() {
        for (error, writing, expected) in [
            (
                ConnectError::internal("sensitive host"),
                true,
                CreationOutcome::UNKNOWN,
            ),
            (
                ConnectError::internal("sensitive host"),
                false,
                CreationOutcome::NOT_CREATED,
            ),
            (
                ConnectError::already_exists("sensitive host"),
                true,
                CreationOutcome::NOT_CREATED,
            ),
        ] {
            let Some(Outcome::Failure(f)) = creation(error, writing).outcome else {
                panic!()
            };
            assert_eq!(f.creation_outcome, expected);
            assert!(!f.status.message.contains("sensitive"));
        }
    }
}
