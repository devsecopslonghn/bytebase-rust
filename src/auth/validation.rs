//! Descriptor-based request limits and required credential fields.
use super::wire::bytebase::v1::{
    ExchangeTokenRequest, LoginRequest, ResetPasswordRequest, SignupRequest,
    SwitchWorkspaceRequest, identity_provider_context::Context,
};
use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use connectrpc::{ConnectError, ErrorDetail};
use prost_reflect::{DescriptorPool, DynamicMessage, MessageDescriptor, prost::Message};
use serde_json::{Value, json};
use std::sync::LazyLock;

pub(super) static POOL: LazyLock<DescriptorPool> = LazyLock::new(|| {
    DescriptorPool::decode(include_bytes!("../../proto/auth-descriptors.bin").as_ref())
        .expect("pinned authentication descriptors")
});

struct Limit {
    path: String,
    elements: Vec<Value>,
    max: usize,
    bytes: bool,
}

fn limits(message: MessageDescriptor, prefix: &str, parents: &[Value], out: &mut Vec<Limit>) {
    let extension = POOL.get_extension_by_name("buf.validate.field").unwrap();
    for field in message.fields() {
        let mut elements = parents.to_vec();
        let path = format!("{prefix}{}", field.name());
        let nested = field.kind().as_message().cloned();
        elements.push(
            json!({"fieldNumber":field.number(),"fieldName":field.name(),
            "fieldType":if nested.is_some() {"TYPE_MESSAGE"} else {"TYPE_STRING"}}),
        );
        if let Some(child) = nested {
            limits(child, &format!("{path}."), &elements, out);
            continue;
        }
        let options = field.options();
        if field.kind() != prost_reflect::Kind::String || !options.has_extension(&extension) {
            continue;
        }
        let rules = options.get_extension(&extension);
        let string = rules
            .as_message()
            .unwrap()
            .get_field_by_name("string")
            .unwrap();
        let string = string.as_message().unwrap();
        let bytes = string.has_field_by_name("max_bytes");
        let name = if bytes { "max_bytes" } else { "max_len" };
        assert!(string.has_field_by_name(name), "unexpected rule on {path}");
        let max = string.get_field_by_name(name).unwrap().as_u64().unwrap() as usize;
        out.push(Limit {
            path,
            elements,
            max,
            bytes,
        });
    }
}

static LOGIN_LIMITS: LazyLock<Vec<Limit>> = LazyLock::new(|| {
    let mut out = Vec::new();
    limits(
        POOL.get_message_by_name("bytebase.v1.LoginRequest")
            .unwrap(),
        "",
        &[],
        &mut out,
    );
    assert_eq!(out.len(), 10);
    out
});

fn login_value<'a>(input: &'a LoginRequest, path: &str) -> Option<&'a str> {
    match path {
        "email" => Some(&input.email),
        "password" => Some(&input.password),
        "idp_name" => Some(&input.idp_name),
        "otp_code" => input.otp_code.as_deref(),
        "recovery_code" => input.recovery_code.as_deref(),
        "mfa_temp_token" => input.mfa_temp_token.as_deref(),
        "email_code" => input.email_code.as_deref(),
        "workspace" => input.workspace.as_deref(),
        "idp_context.oauth2_context.code" | "idp_context.oidc_context.code" => {
            match input.idp_context.context.as_ref()? {
                Context::Oauth2Context(v) if path == "idp_context.oauth2_context.code" => {
                    Some(&v.code)
                }
                Context::OidcContext(v) if path == "idp_context.oidc_context.code" => Some(&v.code),
                _ => None,
            }
        }
        _ => unreachable!("unmapped Login validation path"),
    }
}

pub(super) fn login(input: &LoginRequest) -> Result<(), ConnectError> {
    validate(&LOGIN_LIMITS, |path| login_value(input, path))
}

pub(super) fn exchange(input: &ExchangeTokenRequest) -> Result<(), ConnectError> {
    static EXCHANGE: LazyLock<Vec<Limit>> = LazyLock::new(|| {
        let mut out = Vec::new();
        limits(
            POOL.get_message_by_name("bytebase.v1.ExchangeTokenRequest")
                .unwrap(),
            "",
            &[],
            &mut out,
        );
        assert_eq!(out.len(), 2);
        out
    });
    validate(&EXCHANGE, |path| {
        Some(match path {
            "email" => input.email.as_str(),
            "token" => input.token.as_str(),
            _ => unreachable!("unmapped ExchangeToken validation path"),
        })
    })
}

pub(super) fn send_code(
    email: &str,
    workspace: Option<&str>,
    purpose: super::send_code::Purpose,
) -> Result<(), ConnectError> {
    fn fields(name: &str) -> Vec<Limit> {
        let mut out = Vec::new();
        limits(POOL.get_message_by_name(name).unwrap(), "", &[], &mut out);
        assert_eq!(out.len(), 2);
        out
    }
    static LOGIN: LazyLock<Vec<Limit>> =
        LazyLock::new(|| fields("bytebase.v1.SendEmailLoginCodeRequest"));
    static RESET: LazyLock<Vec<Limit>> =
        LazyLock::new(|| fields("bytebase.v1.RequestPasswordResetRequest"));
    let rules = match purpose {
        super::send_code::Purpose::Reset => &RESET,
        super::send_code::Purpose::Login => &LOGIN,
    };
    validate(rules, |name| match name {
        "email" => Some(email),
        "workspace" => workspace,
        _ => unreachable!(),
    })
}

pub(super) fn reset(input: &ResetPasswordRequest) -> Result<(), ConnectError> {
    static RESET: LazyLock<Vec<Limit>> = LazyLock::new(|| {
        let mut out = Vec::new();
        limits(
            POOL.get_message_by_name("bytebase.v1.ResetPasswordRequest")
                .unwrap(),
            "",
            &[],
            &mut out,
        );
        assert_eq!(out.len(), 3);
        out
    });
    validate(&RESET, |path| {
        Some(match path {
            "email" => input.email.as_str(),
            "new_password" => input.new_password.as_str(),
            "code" => input.code.as_str(),
            _ => unreachable!("unmapped ResetPassword validation path"),
        })
    })
}

pub(super) fn update_project(
    input: &super::wire::bytebase::v1::UpdateProjectRequest,
) -> Result<(), ConnectError> {
    static LIMITS: LazyLock<Vec<Limit>> = LazyLock::new(|| {
        let mut out = Vec::new();
        limits(
            POOL.get_message_by_name("bytebase.v1.UpdateProjectRequest")
                .unwrap(),
            "",
            &[],
            &mut out,
        );
        out
    });
    validate(&LIMITS, |path| match path {
        "project.title" => input.project.as_option().map(|p| p.title.as_str()),
        _ => None,
    })
}

pub(super) fn create_project(
    input: &super::wire::bytebase::v1::CreateProjectRequest,
) -> Result<(), ConnectError> {
    static LIMITS: LazyLock<Vec<Limit>> = LazyLock::new(|| {
        let mut out = Vec::new();
        limits(
            POOL.get_message_by_name("bytebase.v1.CreateProjectRequest")
                .unwrap(),
            "",
            &[],
            &mut out,
        );
        out
    });
    validate(&LIMITS, |path| match path {
        "project.title" => input.project.as_option().map(|p| p.title.as_str()),
        _ => None,
    })
}

pub(super) fn create_user(
    input: &super::wire::bytebase::v1::CreateUserRequest,
) -> Result<(), ConnectError> {
    static LIMITS: LazyLock<Vec<Limit>> = LazyLock::new(|| {
        let mut out = Vec::new();
        limits(
            POOL.get_message_by_name("bytebase.v1.CreateUserRequest")
                .unwrap(),
            "",
            &[],
            &mut out,
        );
        out
    });
    validate(&LIMITS, |path| match path {
        "user.title" => Some(&input.user.as_option()?.title),
        "user.email" => Some(&input.user.as_option()?.email),
        "user.password" => Some(&input.user.as_option()?.password),
        _ => None,
    })
}

pub(super) fn update_user(
    input: &super::wire::bytebase::v1::UpdateUserRequest,
) -> Result<(), ConnectError> {
    static LIMITS: LazyLock<Vec<Limit>> = LazyLock::new(|| {
        let mut out = Vec::new();
        limits(
            POOL.get_message_by_name("bytebase.v1.UpdateUserRequest")
                .unwrap(),
            "",
            &[],
            &mut out,
        );
        out
    });
    validate(&LIMITS, |path| match path {
        "user.title" => Some(&input.user.as_option()?.title),
        "user.email" => Some(&input.user.as_option()?.email),
        "user.password" => Some(&input.user.as_option()?.password),
        _ => None,
    })
}

pub(super) fn update_email(
    input: &super::wire::bytebase::v1::UpdateEmailRequest,
) -> Result<(), ConnectError> {
    static LIMITS: LazyLock<Vec<Limit>> = LazyLock::new(|| {
        let mut out = Vec::new();
        limits(
            POOL.get_message_by_name("bytebase.v1.UpdateEmailRequest")
                .unwrap(),
            "",
            &[],
            &mut out,
        );
        out
    });
    validate(&LIMITS, |path| match path {
        "email" => Some(&input.email),
        _ => None,
    })
}

pub(super) fn reauth(
    input: &super::wire::bytebase::v1::RequestReauthCodeRequest,
) -> Result<(), ConnectError> {
    static LIMITS: LazyLock<Vec<Limit>> = LazyLock::new(|| {
        let mut out = Vec::new();
        limits(
            POOL.get_message_by_name("bytebase.v1.RequestReauthCodeRequest")
                .unwrap(),
            "",
            &[],
            &mut out,
        );
        out
    });
    validate(&LIMITS, |path| match path {
        "name" => Some(&input.name),
        _ => None,
    })
}

pub(super) fn signup(input: &SignupRequest) -> Result<(), ConnectError> {
    static SIGNUP: LazyLock<Vec<Limit>> = LazyLock::new(|| {
        let mut out = Vec::new();
        limits(
            POOL.get_message_by_name("bytebase.v1.SignupRequest")
                .unwrap(),
            "",
            &[],
            &mut out,
        );
        assert_eq!(out.len(), 3);
        out
    });
    validate(&SIGNUP, |path| {
        Some(match path {
            "email" => input.email.as_str(),
            "password" => input.password.as_str(),
            "title" => input.title.as_str(),
            _ => unreachable!("unmapped Signup validation path"),
        })
    })
}

pub(super) fn switch(input: &SwitchWorkspaceRequest) -> Result<(), ConnectError> {
    static SWITCH: LazyLock<Vec<Limit>> = LazyLock::new(|| {
        let mut out = Vec::new();
        limits(
            POOL.get_message_by_name("bytebase.v1.SwitchWorkspaceRequest")
                .unwrap(),
            "",
            &[],
            &mut out,
        );
        assert_eq!(out.len(), 4);
        out
    });
    validate(&SWITCH, |path| match path {
        "workspace" => Some(input.workspace.as_str()),
        "otp_code" => input.otp_code.as_deref(),
        "recovery_code" => input.recovery_code.as_deref(),
        "mfa_temp_token" => input.mfa_temp_token.as_deref(),
        _ => unreachable!("unmapped SwitchWorkspace field"),
    })
}

pub(super) fn saved_query(
    query: &super::wire::bytebase::v1::SavedQuery,
    create: bool,
) -> Result<(), ConnectError> {
    fn fields(name: &str) -> Vec<Limit> {
        let mut out = vec![];
        limits(POOL.get_message_by_name(name).unwrap(), "", &[], &mut out);
        out
    }
    static CREATE: LazyLock<Vec<Limit>> =
        LazyLock::new(|| fields("bytebase.v1.CreateSavedQueryRequest"));
    static UPDATE: LazyLock<Vec<Limit>> =
        LazyLock::new(|| fields("bytebase.v1.UpdateSavedQueryRequest"));
    validate(if create { &CREATE } else { &UPDATE }, |path| match path {
        "saved_query.title" => Some(query.title.as_str()),
        "saved_query.folder" => Some(query.folder.as_str()),
        _ => None,
    })
}
fn validate<'a>(
    limits: &[Limit],
    field: impl Fn(&str) -> Option<&'a str>,
) -> Result<(), ConnectError> {
    validate_fields(limits, field, &[])
}

fn validate_fields<'a>(
    limits: &[Limit],
    field: impl Fn(&str) -> Option<&'a str>,
    missing: &[(&str, u32)],
) -> Result<(), ConnectError> {
    let mut violations = Vec::new();
    let mut messages = Vec::new();
    for limit in limits {
        let Some(value) = field(&limit.path) else {
            continue;
        };
        if value.len() <= limit.max || (!limit.bytes && value.chars().nth(limit.max).is_none()) {
            continue;
        }
        let (number, rule, unit) = if limit.bytes {
            (5, "max_bytes", "bytes")
        } else {
            (3, "max_len", "characters")
        };
        let message = format!("must be at most {} {unit}", limit.max);
        messages.push(format!("{}: {message}", limit.path));
        violations.push(json!({
            "field":{"elements":limit.elements},
            "rule":{"elements":[
                {"fieldNumber":14,"fieldName":"string","fieldType":"TYPE_MESSAGE"},
                {"fieldNumber":number,"fieldName":rule,"fieldType":"TYPE_UINT64"}
            ]},
            "ruleId":format!("string.{rule}"),"message":message
        }));
    }
    for &(name, number) in missing {
        messages.push(format!("{name}: value is required"));
        violations.push(json!({"field":{"elements":[{"fieldNumber":number,"fieldName":name,"fieldType":"TYPE_MESSAGE"}]},
            "rule":{"elements":[{"fieldNumber":25,"fieldName":"required","fieldType":"TYPE_BOOL"}]},
            "ruleId":"required","message":"value is required"}));
    }
    if messages.is_empty() {
        return Ok(());
    }
    let message = if messages.len() == 1 {
        format!("validation error: {}", messages[0])
    } else {
        format!("validation errors:\n - {}", messages.join("\n - "))
    };
    violation_details(message, violations)
}

pub(super) fn workspace_parent(value: &str) -> Result<(), ConnectError> {
    if value
        .strip_prefix("workspaces/")
        .is_some_and(|v| !v.is_empty() && !v.contains('/'))
    {
        return Ok(());
    }
    let (rule_id, rule, reason) = if value.is_empty() {
        (
            "required",
            json!([{"fieldNumber":25,"fieldName":"required","fieldType":"TYPE_BOOL"}]),
            "value is required",
        )
    } else {
        (
            "string.pattern",
            json!([{"fieldNumber":14,"fieldName":"string","fieldType":"TYPE_MESSAGE"},{"fieldNumber":6,"fieldName":"pattern","fieldType":"TYPE_STRING"}]),
            "does not match regex pattern `^workspaces/[^/]+$`",
        )
    };
    violation_details(
        format!("validation error: parent: {reason}"),
        vec![
            json!({"field":{"elements":[{"fieldNumber":1,"fieldName":"parent","fieldType":"TYPE_STRING"}]},"rule":{"elements":rule},"ruleId":rule_id,"message":reason}),
        ],
    )
}

pub(super) fn violation_details(
    message: String,
    violations: Vec<Value>,
) -> Result<(), ConnectError> {
    let debug = json!({"violations":violations});
    let name = "buf.validate.Violations";
    let detail = DynamicMessage::deserialize(POOL.get_message_by_name(name).unwrap(), &debug)
        .map_err(|_| ConnectError::internal("failed to encode validation details"))?;
    Err(
        ConnectError::invalid_argument(message).with_detail(ErrorDetail {
            type_url: name.into(),
            value: Some(STANDARD_NO_PAD.encode(detail.encode_to_vec())),
            debug: Some(debug),
        }),
    )
}

pub(super) fn change_password(
    input: &super::wire::bytebase::v1::ChangePasswordRequest,
) -> Result<(), ConnectError> {
    static RULES: LazyLock<Vec<Limit>> = LazyLock::new(|| {
        let mut out = vec![];
        limits(
            POOL.get_message_by_name("bytebase.v1.ChangePasswordRequest")
                .unwrap(),
            "",
            &[],
            &mut out,
        );
        out
    });
    let credential = input.credential.as_option();
    validate_fields(
        &RULES,
        |path| match path {
            "name" => Some(&input.name),
            "new_password" => Some(&input.new_password),
            _ => proof_field(path, credential?),
        },
        if credential.is_none() {
            &[("credential", 3)]
        } else {
            &[]
        },
    )
}

fn proof_field<'a>(
    path: &str,
    input: &'a super::wire::bytebase::v1::CredentialProof,
) -> Option<&'a str> {
    use super::wire::bytebase::v1::credential_proof::Proof;
    match (path, input.proof.as_ref()?) {
        ("credential.current_password", Proof::CurrentPassword(v))
        | ("credential.otp_code", Proof::OtpCode(v))
        | ("credential.recovery_code", Proof::RecoveryCode(v))
        | ("credential.email_code", Proof::EmailCode(v)) => Some(v),
        _ => None,
    }
}

pub(super) fn factor(
    method: &str,
    name: &str,
    otp: &str,
    version: bool,
    credential: Option<&super::wire::bytebase::v1::CredentialProof>,
) -> Result<(), ConnectError> {
    use super::users::factor::{CONFIRM, ENABLE};
    let mut missing = vec![];
    if !version && matches!(method, ENABLE | CONFIRM) {
        missing.push(("pending_version", if method == ENABLE { 3 } else { 2 }));
    }
    if method == CONFIRM && credential.is_none() {
        missing.push(("credential", 3));
    }
    let rpc = method.rsplit('/').next().unwrap();
    let mut rules = vec![];
    limits(
        POOL.get_message_by_name(&format!("bytebase.v1.{rpc}Request"))
            .unwrap(),
        "",
        &[],
        &mut rules,
    );
    validate_fields(
        &rules,
        |path| match path {
            "name" => Some(name),
            "otp_code" => Some(otp),
            _ => proof_field(path, credential?),
        },
        &missing,
    )
}

pub(super) fn service_account(
    name: &str,
    account: Option<&super::wire::bytebase::v1::ServiceAccount>,
) -> Result<(), ConnectError> {
    let mut rules = Vec::new();
    limits(POOL.get_message_by_name(name).unwrap(), "", &[], &mut rules);
    validate(&rules, |field| match field {
        "service_account.title" => Some(&account?.title),
        _ => None,
    })
}

pub(super) fn provider(
    name: &str,
    account: Option<&super::wire::bytebase::v1::IdentityProvider>,
) -> Result<(), ConnectError> {
    let mut rules = Vec::new();
    limits(POOL.get_message_by_name(name).unwrap(), "", &[], &mut rules);
    validate(&rules, |field| match field {
        "identity_provider.title" => Some(&account?.title),
        _ => None,
    })
}

pub(super) fn workload_identity(
    name: &str,
    account: Option<&super::wire::bytebase::v1::WorkloadIdentity>,
) -> Result<(), ConnectError> {
    let mut rules = Vec::new();
    limits(POOL.get_message_by_name(name).unwrap(), "", &[], &mut rules);
    validate(&rules, |field| match field {
        "workload_identity.title" => Some(&account?.title),
        _ => None,
    })
}

pub(super) fn role(
    name: &str,
    role: Option<&super::wire::bytebase::v1::Role>,
) -> Result<(), ConnectError> {
    let mut rules = Vec::new();
    limits(POOL.get_message_by_name(name).unwrap(), "", &[], &mut rules);
    validate(&rules, |field| match field {
        "role.title" => Some(&role?.title),
        "role.description" => Some(&role?.description),
        _ => None,
    })
}

pub(super) fn group(
    name: &str,
    group: Option<&super::wire::bytebase::v1::Group>,
) -> Result<(), ConnectError> {
    let mut rules = Vec::new();
    limits(POOL.get_message_by_name(name).unwrap(), "", &[], &mut rules);
    validate(&rules, |field| match field {
        "group.title" => Some(&group?.title),
        "group.description" => Some(&group?.description),
        _ => None,
    })
}

pub(super) fn review_config(
    name: &str,
    config: Option<&super::wire::bytebase::v1::ReviewConfig>,
) -> Result<(), ConnectError> {
    let mut rules = Vec::new();
    limits(POOL.get_message_by_name(name).unwrap(), "", &[], &mut rules);
    validate(&rules, |field| match field {
        "review_config.title" => Some(&config?.title),
        _ => None,
    })
}

pub(super) fn issue_comment(
    name: &str,
    comment: Option<&super::wire::bytebase::v1::IssueComment>,
) -> Result<(), ConnectError> {
    let mut rules = Vec::new();
    limits(POOL.get_message_by_name(name).unwrap(), "", &[], &mut rules);
    validate(&rules, |path| match path {
        "issue_comment.comment" => Some(&comment?.comment),
        _ => None,
    })
}

pub(super) fn issue_write(
    name: &str,
    issue: Option<&super::wire::bytebase::v1::Issue>,
) -> Result<(), ConnectError> {
    let mut rules = Vec::new();
    limits(POOL.get_message_by_name(name).unwrap(), "", &[], &mut rules);
    validate(&rules, |path| match path {
        "issue.title" => Some(&issue?.title),
        "issue.description" => Some(&issue?.description),
        _ => None,
    })
}

pub(super) fn plan_write(
    name: &str,
    plan: Option<&super::wire::bytebase::v1::Plan>,
) -> Result<(), ConnectError> {
    let mut rules = Vec::new();
    limits(POOL.get_message_by_name(name).unwrap(), "", &[], &mut rules);
    validate(&rules, |path| match path {
        "plan.title" => Some(&plan?.title),
        "plan.description" => Some(&plan?.description),
        _ => None,
    })
}

pub(super) fn skip_reason(reason: &str) -> Result<(), ConnectError> {
    let mut rules = Vec::new();
    limits(
        POOL.get_message_by_name("bytebase.v1.BatchSkipTasksRequest")
            .unwrap(),
        "",
        &[],
        &mut rules,
    );
    validate(&rules, |path| (path == "reason").then_some(reason))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pinned_login_limits() {
        let mut input = LoginRequest {
            password: "é".repeat(256),
            email: "é".repeat(254),
            ..Default::default()
        };
        assert!(login(&input).is_ok());
        input.password.push('x');
        input.email.push('x');
        let error = login(&input).unwrap_err();
        assert_eq!(
            error.details[0].debug.as_ref().unwrap()["violations"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
    }
}
