//! Only provider status codes cross the transport boundary. Never log bodies or keys.
use crate::auth::{validation::POOL, wire::google::rpc::Status};
use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use connectrpc::{ConnectError, ErrorCode, ErrorDetail};
use prost_reflect::{DynamicMessage, prost::Message};
use serde_json::{Value, json};
use std::time::Duration;

pub(super) fn detail(error: ConnectError, name: &str, debug: Value) -> ConnectError {
    let desc = POOL
        .get_message_by_name(name)
        .expect("registered Google RPC detail");
    let Ok(msg) = DynamicMessage::deserialize(desc, &debug) else {
        return error;
    };
    error.with_detail(ErrorDetail {
        type_url: name.into(),
        value: Some(STANDARD_NO_PAD.encode(msg.encode_to_vec())),
        debug: Some(debug),
    })
}
pub(super) fn invalid(fields: Vec<Value>) -> ConnectError {
    let message = format!(
        "{}: {}",
        fields[0]["field"].as_str().unwrap_or_default(),
        fields[0]["description"].as_str().unwrap_or_default()
    );
    detail(
        ConnectError::invalid_argument(message),
        "google.rpc.BadRequest",
        json!({"fieldViolations":fields}),
    )
}
pub(super) fn reason(err: ConnectError, reason: &str, vendor: bool) -> ConnectError {
    let mut data = json!({"reason":reason,"domain":"bytebase.com"});
    if vendor {
        data["metadata"] = json!({"vendor":"NEON"});
    }
    detail(err, "google.rpc.ErrorInfo", data)
}
#[derive(Debug, Clone, Copy)]
pub(super) enum Failure {
    Token,
    Encode,
    Endpoint,
    Database,
    Role,
    Password,
    Timeout,
    Unavailable,
    Response,
    Api(u16, Duration),
}
impl Failure {
    pub(super) fn shared(self) -> bool {
        match self {
            Self::Endpoint => false,
            Self::Api(code, _) => code == 401 || code == 429 || code >= 500,
            _ => true,
        }
    }
    pub(super) fn connect(self) -> ConnectError {
        use ErrorCode::*;
        let (code, tag, msg) = match self {
            Self::Token => {
                return reason(
                    ConnectError::invalid_argument("Invalid discovery page token"),
                    "INVALID_PAGE_TOKEN",
                    false,
                );
            }
            Self::Encode => return ConnectError::internal("could not encode discovery cursor"),
            Self::Timeout => (
                DeadlineExceeded,
                "VENDOR_UNAVAILABLE",
                "Neon did not answer before the request deadline",
            ),
            Self::Unavailable | Self::Api(500..=u16::MAX, _) => (
                Unavailable,
                "VENDOR_UNAVAILABLE",
                "Neon is temporarily unavailable",
            ),
            Self::Endpoint => (
                FailedPrecondition,
                "VENDOR_ENDPOINT_UNAVAILABLE",
                "A direct read-write endpoint is required",
            ),
            Self::Api(401, _) => (
                FailedPrecondition,
                "VENDOR_CREDENTIAL_INVALID",
                "The Neon API key is invalid or expired",
            ),
            Self::Api(403, _) => (
                FailedPrecondition,
                "VENDOR_ACCESS_DENIED",
                "The Neon API key cannot access this resource",
            ),
            Self::Api(404, _) => (
                FailedPrecondition,
                "VENDOR_RESOURCE_NOT_FOUND",
                "The Neon resource was not found",
            ),
            Self::Database => (
                FailedPrecondition,
                "VENDOR_DATABASE_NOT_FOUND",
                "The selected database no longer exists on this branch. Discover branches again.",
            ),
            Self::Role => (
                FailedPrecondition,
                "VENDOR_USER_NOT_FOUND",
                "The selected role no longer exists on this branch. Discover branches again.",
            ),
            Self::Password | Self::Api(412, _) => (
                FailedPrecondition,
                "VENDOR_PASSWORD_REQUIRED",
                "Enter the database role password",
            ),
            Self::Api(429, _) => (
                ResourceExhausted,
                "VENDOR_RATE_LIMITED",
                "Neon rate limit exceeded",
            ),
            _ => (
                Internal,
                "VENDOR_RESPONSE_INVALID",
                "Neon returned a response Bytebase does not understand",
            ),
        };
        let result = reason(ConnectError::new(code, msg), tag, true);
        if let Self::Api(429, delay) = self
            && !delay.is_zero()
        {
            let seconds = delay.as_secs();
            let mut value = format!("{seconds}");
            if delay.subsec_nanos() != 0 {
                let nanos = delay.subsec_nanos();
                let digits = if nanos.is_multiple_of(1_000_000) {
                    3
                } else if nanos.is_multiple_of(1000) {
                    6
                } else {
                    9
                };
                value.push('.');
                value.push_str(&format!("{nanos:09}")[..digits]);
            }
            return detail(
                result,
                "google.rpc.RetryInfo",
                json!({"retryDelay":format!("{value}s")}),
            );
        }
        result
    }
    pub(super) fn status(self) -> Status {
        status(self.connect())
    }
}
pub(super) fn status(error: ConnectError) -> Status {
    let mut result = Status {
        code: error.code.grpc_code() as i32,
        message: error.message.unwrap_or_default(),
        ..Default::default()
    };
    for entry in error.details {
        if let Some(data) = entry.value
            && let Ok(bytes) = STANDARD_NO_PAD.decode(data)
        {
            result.details.push(buffa_types::google::protobuf::Any {
                type_url: format!("type.googleapis.com/{}", entry.type_url),
                value: bytes.into(),
                ..Default::default()
            });
        }
    }
    result
}
