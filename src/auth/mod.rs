//! Authentication credentials and session services; protected APIs still require authorization.
mod access_grants;
mod ai;
mod audits;
pub mod authentication_info;
mod cel;
mod changelog;
mod cleaner;
mod database;
mod database_catalog;
mod database_groups;
mod database_target;
mod discovery;
mod email_login;
mod exchange;
mod gateway;
mod gateway_json;
mod groups;
pub mod headers;
mod heartbeat;
mod histories;
pub mod iam_condition;
mod idp_groups;
mod idp_login;
mod instance_roles;
mod instances;
mod issue_comments;
mod issues;
mod ldap;
mod ldap_tls;
pub mod login;
pub mod login_policy;
pub mod login_session;
pub mod login_workspace;
mod machine_accounts;
mod masking;
pub mod mfa_credentials;
mod oauth2;
mod oidc;
mod oidc_signature;
mod org_policy;
pub mod password_credentials;
mod permissions;
mod plans;
pub mod principal;
mod project_create;
mod projects;
mod providers;
pub mod refresh;
mod releases;
mod reset;
mod review;
mod review_run;
mod revisions;
mod roles;
mod rollouts;
mod saved_queries;
mod send_code;
pub mod service;
mod service_accounts;
pub mod session_policy;
mod settings;
mod sheets;
mod signup;
mod smtp;
mod subscription;
mod switch;
pub mod tokens;
mod users;
mod validation;
pub mod wif;
pub mod wif_keys;
mod workload_identities;
mod workspace;

#[allow(
    clippy::upper_case_acronyms,
    reason = "generated enum variants retain protobuf names"
)]
pub(crate) mod wire {
    include!(concat!(env!("OUT_DIR"), "/wire_modules.rs"));
}
