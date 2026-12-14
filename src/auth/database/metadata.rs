use super::{AuthService, METADATA, internal, stored_schema};
use crate::{
    auth::{
        validation::POOL,
        wire::bytebase::v1::{DatabaseMetadata, GetDatabaseMetadataRequest},
    },
    store::{database_filter::MetadataFilter, metadata_json},
};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use prost_reflect::{Kind, MessageDescriptor};
use serde_json::{Value, json};

// Project through the pinned response descriptor, retaining arbitrary map keys.
fn project_metadata(message: &MessageDescriptor, value: &mut Value) {
    let Some(fields) = value.as_object_mut() else {
        return;
    };
    let aliases: &[(&str, &str)] = match message.name() {
        "ColumnMetadata" => {
            if fields
                .get("default")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty())
            {
                fields.insert("hasDefault".into(), json!(true));
            }
            &[
                (
                    "isGeneratedInvisiblePrimaryKey",
                    "generatedInvisiblePrimaryKey",
                ),
                ("charsetInherited", "characterSetInherited"),
                ("isSparse", "sparse"),
            ]
        }
        "TableMetadata" => &[
            ("isGlobalTemporary", "globalTemporary"),
            ("ttlEnable", "ttlEnabled"),
            ("tiflashReplica", "tiflashReplicaCount"),
        ],
        "IndexMetadata" => &[("isGlobal", "global"), ("isVector", "vector")],
        "DatabaseMetadata" => &[("tiflashReplica", "tiflashReplicaCount")],
        "GenerationMetadata" => {
            if let Some(Value::String(name)) = fields.get_mut("type")
                && let Some(short) = name.strip_prefix("TYPE_")
                && matches!(short, "STORED" | "VIRTUAL")
            {
                *name = short.to_owned();
            }
            &[]
        }
        _ => &[],
    };
    for &(source, target) in aliases {
        if let Some(v) = fields.remove(source) {
            fields.insert(target.to_owned(), v);
        }
    }
    fields.retain(|name, v| {
        let Some(field) = message.get_field_by_json_name(name) else {
            return false;
        };
        if !field.is_map()
            && let Kind::Message(child) = field.kind()
        {
            if let Some(items) = v.as_array_mut() {
                for item in items {
                    project_metadata(&child, item)
                }
            } else {
                project_metadata(&child, v)
            }
        }
        true
    });
}

impl AuthService {
    pub(crate) async fn get_database_metadata(
        &self,
        ctx: RequestContext,
        req: GetDatabaseMetadataRequest,
    ) -> ServiceResult<DatabaseMetadata> {
        let target = self
            .database_target(
                &ctx,
                &req.name,
                METADATA,
                "bb.databases.getSchema",
                "/metadata",
            )
            .await?;
        let raw = stored_schema(self, target, Some(&req.name)).await?;
        let metadata = metadata_json::decode("omni.metadata.DatabaseSchemaMetadata", &raw)
            .map_err(internal)?;
        let filter = MetadataFilter::parse(&req.filter).map_err(ConnectError::invalid_argument)?;
        let mut value = json!(metadata);
        value["name"] = json!(req.name);
        if let Some(schemas) = value.get_mut("schemas").and_then(Value::as_array_mut) {
            schemas.retain(|s| {
                filter
                    .schema
                    .as_ref()
                    .is_none_or(|name| s["name"].as_str().unwrap_or_default() == name)
            });
            for schema in schemas {
                if let Some(tables) = schema.get_mut("tables").and_then(Value::as_array_mut) {
                    tables.retain(|t| filter.accepts(t["name"].as_str().unwrap_or_default()));
                    if req.limit > 0 {
                        tables.truncate(req.limit as usize)
                    }
                }
                if !req.filter.is_empty() {
                    *schema = super::project(
                        schema,
                        &[
                            "name",
                            "owner",
                            "comment",
                            "skipDump",
                            "tables",
                            "externalTables",
                        ],
                    );
                }
            }
        }
        let descriptor = POOL
            .get_message_by_name("bytebase.v1.DatabaseMetadata")
            .expect("pinned database metadata descriptor");
        project_metadata(&descriptor, &mut value);
        Ok(Response::new(
            serde_json::from_value(value).map_err(internal)?,
        ))
    }
}
