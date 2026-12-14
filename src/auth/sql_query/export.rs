//! Download bounded SQL Editor results as one archive of statements and results.
mod workbook;
use super::*;
use crate::auth::wire::bytebase::v1::{
    __buffa::oneof::row_value::Kind, ExportRequest, ExportResponse, RowValue,
};
use std::{
    collections::BTreeMap,
    io::{Cursor, Write},
};

impl AuthService {
    pub(in crate::auth) async fn sql_export(
        &self,
        ctx: RequestContext,
        mut req: ExportRequest,
    ) -> ServiceResult<ExportResponse> {
        let started = Instant::now();
        // Both success and failure audit records must omit the password.
        let password = std::mem::take(&mut req.password);
        let request = json!(req);
        let target = self
            .editor_target(&ctx, started, EXPORT, &req.name, &request)
            .await?;
        let format = req.format.to_i32();
        let result = if req.admin
            || !matches!(req.destination.to_i32(), 0 | 1)
            || !matches!(format, 1..=4)
            || !safe_name(&target.instance)
            || !safe_name(&target.database)
        {
            Err(ConnectError::unimplemented(
                "unsupported SQL export options",
            ))
        } else {
            let query = QueryRequest {
                name: req.name.clone(),
                statement: req.statement,
                limit: req.limit,
                data_source_id: req.data_source_id,
                schema: req.schema,
                container: req.container,
                ..Default::default()
            };
            let instance = target.instance.clone();
            let database = target.database.clone();
            self.project_constants(&ctx, &target, &query, EXPORT, move |response| {
                archive(&instance, &database, format, &response, &password)
            })
            .await
        };
        // ExportResponse.content is marked OMIT in the pinned descriptor.
        let audit = result
            .as_ref()
            .map(|r| {
                if r.applied_access_grant.is_empty() {
                    json!({})
                } else {
                    json!({"appliedAccessGrant": r.applied_access_grant})
                }
            })
            .map_err(Clone::clone);
        let denial = result
            .as_ref()
            .is_err_and(|e| {
                e.code == connectrpc::ErrorCode::PermissionDenied
                    && e.message
                        .as_deref()
                        .is_some_and(|m| m.starts_with("permission denied to access resources: "))
            })
            .then_some(AuditDetail::HiddenDenial);
        ProjectAudit {
            started,
            method: EXPORT,
            parent: format!("projects/{}", target.project),
            resource: req.name,
            request,
        }
        .write_with_data(
            self,
            &ctx,
            &target.access.user,
            target.access.claims,
            &audit,
            denial,
        )
        .await;
        result.map(Response::new)
    }
}

fn safe_name(s: &str) -> bool {
    !matches!(s, "" | "." | "..") && !s.contains(['/', '\\', ':', '\0'])
}

fn archive(
    instance: &str,
    database: &str,
    format: i32,
    response: &QueryResponse,
    password: &str,
) -> Result<ExportResponse, ConnectError> {
    // Streaming keeps every entry on AE-2, including files of 20 bytes or
    // more for which a seekable writer would switch to AE-1 with a CRC.
    let mut zip = zip::ZipWriter::new_stream(Vec::new());
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    let opts = if password.is_empty() {
        opts
    } else {
        opts.with_aes_encryption(zip::AesMode::Aes256, password)
    };
    for (index, result) in response.results.iter().enumerate() {
        let prefix = format!("{instance}/{database}/statement-{}", index + 1);
        zip.start_file(format!("{prefix}.sql"), opts)
            .map_err(internal)?;
        zip.write_all(result.statement.as_bytes())
            .map_err(internal)?;
        let ext = match format {
            1 => "csv",
            2 => "json",
            3 => "sql",
            4 => "xlsx",
            _ => return Err(unsupported()),
        };
        zip.start_file(format!("{prefix}.result.{ext}"), opts)
            .map_err(internal)?;
        let rows = result
            .rows
            .iter()
            .map(|row| row.values.iter().map(cell).collect::<Result<Vec<_>, _>>())
            .collect::<Result<Vec<_>, _>>()?;
        let data = match format {
            3 => inserts(&result.column_names, &rows).into_bytes(),
            4 => workbook::encode(&result.column_names, &rows)?,
            _ => format_rows(&result.column_names, &rows, format)?.into_bytes(),
        };
        zip.write_all(&data).map_err(internal)?;
    }
    Ok(ExportResponse {
        content: zip.finish().map_err(internal)?.into_inner(),
        applied_access_grant: response.applied_access_grant.clone(),
        ..Default::default()
    })
}

// Decode just the four scalar representations produced by the projection reader.
fn cell(value: &RowValue) -> Result<Value, ConnectError> {
    match value.kind.as_ref() {
        Some(Kind::Int64Value(integer)) => Ok(json!(integer)),
        Some(Kind::StringValue(text)) => Ok(json!(text)),
        Some(Kind::BoolValue(flag)) => Ok(json!(flag)),
        Some(Kind::NullValue(_)) => Ok(Value::Null),
        _ => Err(unsupported()),
    }
}

fn inserts(names: &[String], rows: &[Vec<Value>]) -> String {
    let columns = names
        .iter()
        .map(|name| format!("\"{}\"", name.replace('"', "\"\"")))
        .collect::<Vec<_>>()
        .join(",");
    let prefix = format!("INSERT INTO \"<table_name>\" ({columns}) VALUES (");
    rows.iter()
        .map(|row| {
            let cells = row
                .iter()
                .map(|v| match v {
                    Value::Null => "NULL".to_owned(),
                    Value::String(s) => {
                        let text = s.replace('\'', "''");
                        if text.contains('\\') {
                            format!("E'{}'", text.replace('\\', "\\\\"))
                        } else {
                            format!("'{text}'")
                        }
                    }
                    _ => v.to_string(),
                })
                .collect::<Vec<_>>();
            format!("{prefix}{});", cells.join(","))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn format_rows(names: &[String], rows: &[Vec<Value>], format: i32) -> Result<String, ConnectError> {
    if format == 1 {
        let mut csv = names.join(",");
        csv.push('\n');
        for (i, row) in rows.iter().enumerate() {
            if i != 0 {
                csv.push('\n');
            }
            for (j, value) in row.iter().enumerate() {
                if j != 0 {
                    csv.push(',');
                }
                match value {
                    Value::Null => {}
                    Value::String(s) => {
                        csv.push('"');
                        csv.push_str(&s.replace('"', "\"\""));
                        csv.push('"');
                    }
                    _ => csv.push_str(&value.to_string()),
                }
            }
        }
        return Ok(csv);
    }
    // Go's MarshalIndent sorts object keys, escapes HTML and keeps the last duplicate name.
    let records = rows
        .iter()
        .map(|row| names.iter().zip(row).collect::<BTreeMap<_, _>>())
        .collect::<Vec<_>>();
    Ok(serde_json::to_string_pretty(&records)
        .map_err(internal)?
        .replace('&', r"\u0026")
        .replace('<', r"\u003c")
        .replace('>', r"\u003e")
        .replace('\u{2028}', r"\u2028")
        .replace('\u{2029}', r"\u2029"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn every_download_entry_uses_fresh_encryption() {
        use std::io::Read;
        let statement = "SELECT 7 AS synthetic_column;";
        let response: QueryResponse = serde_json::from_value(json!({
            "results":[{"statement":statement,"columnNames":["synthetic_column"]}]
        }))
        .unwrap();
        let download = || {
            archive("local", "sample", 1, &response, "fixture")
                .unwrap()
                .content
        };
        let content = download();
        assert_ne!(content, download());
        let mut reader = zip::ZipArchive::new(Cursor::new(content)).unwrap();
        assert_eq!(reader.len(), 2);
        for (index, expected) in [statement, "synthetic_column\n"].into_iter().enumerate() {
            assert!(reader.by_index(index).is_err());
            let mut entry = reader.by_index_decrypt(index, b"fixture").unwrap();
            assert!(entry.encrypted());
            assert_eq!(entry.crc32(), 0);
            let mut decoded = String::new();
            entry.read_to_string(&mut decoded).unwrap();
            assert_eq!(decoded, expected);
        }
    }

    #[test]
    fn safe_archive_paths_and_exact_cells() {
        for name in ["", ".", "..", "../other", "a\\b", "a:b", "a\0b"] {
            assert!(!safe_name(name));
        }
        let names = vec!["x".to_owned(), "x".to_owned()];
        let rows = vec![vec![
            cell(&RowValue {
                kind: Some(Kind::Int64Value(9007199254740993)),
                ..Default::default()
            })
            .unwrap(),
            json!("<a&b>"),
        ]];
        assert_eq!(
            format_rows(&names, &rows, 1).unwrap(),
            "x,x\n9007199254740993,\"<a&b>\""
        );
        assert_eq!(
            format_rows(&names, &rows, 2).unwrap(),
            "[\n  {\n    \"x\": \"\\u003ca\\u0026b\\u003e\"\n  }\n]"
        );
    }
}
