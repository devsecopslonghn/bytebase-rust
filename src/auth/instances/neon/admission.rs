//! Whole-batch validation runs before any provider or instance write.
use super::{error, valid_id};
use crate::auth::{
    project_create::valid_resource_id,
    wire::bytebase::v1::{
        ImportInstancesRequest, import_instances_request::Credential, instance_import::Source,
    },
};
use connectrpc::ConnectError;
use serde_json::json;
use std::collections::HashMap;

pub(super) fn validate(request: &ImportInstancesRequest) -> Result<&str, ConnectError> {
    let mut fields = Vec::new();
    let key = request
        .credential
        .as_ref()
        .map(|Credential::NeonCredential(credential)| credential.api_key.as_str());
    match key {
        None=>fields.push(json!({"field":"credential","description":"a credential is required"})),
        Some(k) if k.trim().is_empty() || k.len()>8192 || k.contains(['\r','\n'])=>fields.push(json!({"field":"neon_credential.api_key","description":"enter a valid Neon API key"})),
        _=>{}
    }
    if !(1..=20).contains(&request.imports.len()) {
        fields
            .push(json!({"field":"imports","description":"must contain between 1 and 20 entries"}));
        return Err(error::invalid(fields));
    }
    let mut ids = HashMap::new();
    let mut branches = HashMap::new();
    for (i, entry) in request.imports.iter().enumerate() {
        let mut add = |name: &str, msg: &str| {
            fields.push(json!({"field":format!("imports[{i}].{name}"),"description":msg}))
        };
        if !valid_resource_id(&entry.instance_id) {
            add("instance_id", "must be a valid resource ID");
        } else {
            let first = ids.entry(&entry.instance_id).or_insert(i);
            if *first != i {
                add(
                    "instance_id",
                    &format!("duplicates imports[{first}].instance_id"),
                );
            }
        }
        if let Some(instance) = entry.instance.as_option() {
            if instance.title.trim().is_empty() {
                add("instance.title", "a title is required");
            }
            if let Some(interval) = instance.sync_interval.as_option()
                && (!(0..=315_576_000_000).contains(&interval.seconds)
                    || !(0..1_000_000_000).contains(&interval.nanos))
            {
                add(
                    "instance.sync_interval",
                    "must be a valid nonnegative duration",
                );
            }
            if instance.engine != buffa::EnumValue::default() {
                add(
                    "instance.engine",
                    "must be unset; the source determines the engine",
                );
            }
            if instance.vendor != buffa::EnumValue::default() {
                add(
                    "instance.vendor",
                    "must be unset; the source determines the vendor",
                );
            }
            if !instance.data_sources.is_empty() {
                add(
                    "instance.data_sources",
                    "must be empty; the source determines the data source",
                );
            }
        } else {
            add("instance", "an instance is required");
        }
        if entry.username.is_empty() {
            add("username", "a username is required");
        }
        if entry.connection_database.is_empty() {
            add("connection_database", "a connection database is required");
        }
        if entry.password.as_deref() == Some("") {
            add("password", "a supplied password must not be empty");
        }
        match &entry.source {
            None => add("source", "a source is required"),
            Some(_) if key.is_none() => {
                add("neon_branch", "a Neon branch requires neon_credential")
            }
            Some(Source::NeonBranch(b)) => {
                if !valid_id(&b.project_id) {
                    add("neon_branch.project_id", "must be a valid Neon project ID");
                } else if !valid_id(&b.branch_id) {
                    add("neon_branch.branch_id", "must be a valid Neon branch ID");
                } else {
                    let first = branches.entry((&b.project_id, &b.branch_id)).or_insert(i);
                    if *first != i {
                        add(
                            "source",
                            &format!("duplicates the source of imports[{first}]"),
                        );
                    }
                }
            }
        }
    }
    key.filter(|_| fields.is_empty())
        .ok_or_else(|| error::invalid(fields))
}
