//! Download bounded SQL Editor results as one archive of statements and results.
mod workbook;
use super::*;
use crate::auth::wire::bytebase::v1::{
    __buffa::oneof::row_value::Kind, ExportRequest, ExportResponse, QueryRow, RowValue,
};
use std::{
    collections::BTreeMap,
    io::{Cursor, Write},
};

pub(super) enum Engine {
    Postgres,
    MySql,
    Redis,
}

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
            self.project_constants(&ctx, &target, &query, EXPORT, move |response, engine| {
                archive(&instance, &database, format, &response, &password, engine)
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
    engine: Engine,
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
        // Go formats each result in order. A format error on the first
        // statement takes precedence over errors in later statements.
        if !result.error.is_empty() {
            return Err(ConnectError::internal(format!(
                "failed to exec the SQL with error: {}",
                result.error
            )));
        }
        if format == 3 && matches!(engine, Engine::Redis) {
            return Err(ConnectError::internal(
                "failed to write formatted result: unsupported engine REDIS for exporting as SQL",
            ));
        }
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
        if format == 3 {
            let sql = inserts(
                &result.column_names,
                &result.rows,
                matches!(engine, Engine::MySql),
            )?;
            zip.write_all(sql.as_bytes()).map_err(internal)?;
            continue;
        }
        let rows = result
            .rows
            .iter()
            .map(|row| {
                row.values
                    .iter()
                    .map(|v| match &v.kind {
                        Some(Kind::BytesValue(bytes)) if format == 1 => Ok(json!(format!(
                            "0x{}",
                            data_encoding::HEXLOWER.encode(bytes)
                        ))),
                        Some(Kind::BytesValue(bytes)) => Ok(json!(binary_text(bytes))),
                        _ => cell(v),
                    })
                    .collect::<Result<Vec<_>, _>>()
            })
            .collect::<Result<Vec<_>, _>>()?;
        let data = match format {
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

// Decode just the scalar representations produced by the projection reader.
fn cell(value: &RowValue) -> Result<Value, ConnectError> {
    match value.kind.as_ref() {
        Some(Kind::TimestampTzValue(timestamp)) => {
            let t = timestamp
                .google_timestamp
                .as_option()
                .ok_or_else(unsupported)?;
            let zone = chrono::FixedOffset::east_opt(timestamp.offset).ok_or_else(unsupported)?;
            let time = chrono::DateTime::from_timestamp(t.seconds, t.nanos as u32)
                .ok_or_else(unsupported)?
                .with_timezone(&zone);
            // Go RFC3339Nano trims all trailing fractional zeroes.
            let mut text = time.format("%Y-%m-%dT%H:%M:%S").to_string();
            if t.nanos != 0 {
                text.push_str(format!(".{:09}", t.nanos).trim_end_matches('0'));
            }
            if timestamp.offset == 0 {
                text.push('Z')
            } else {
                text.push_str(&time.format("%:z").to_string())
            }
            Ok(json!(text))
        }
        Some(Kind::TimestampValue(timestamp)) => {
            let t = timestamp
                .google_timestamp
                .as_option()
                .ok_or_else(unsupported)?;
            let value = chrono::DateTime::from_timestamp(t.seconds, t.nanos as u32)
                .ok_or_else(unsupported)?;
            Ok(json!(value.format("%Y-%m-%d %H:%M:%S%.6f").to_string()))
        }
        Some(Kind::DoubleValue(number)) if number.is_finite() => Ok(json!(number)),
        Some(Kind::Uint64Value(integer)) => Ok(json!(integer)),
        Some(Kind::Int32Value(integer)) => Ok(json!(integer)),
        Some(Kind::Int64Value(integer)) => Ok(json!(integer)),
        Some(Kind::StringValue(text)) => Ok(json!(text)),
        Some(Kind::BoolValue(flag)) => Ok(json!(flag)),
        Some(Kind::NullValue(_)) => Ok(Value::Null),
        _ => Err(unsupported()),
    }
}

// Go exports finite floats in fixed notation except for JSON, where
// encoding/json switches to exponent notation outside [1e-6, 1e21).
fn scalar_text(v: &Value) -> String {
    if v.is_f64()
        && let Some(n) = v.as_f64()
    {
        return n.to_string();
    }
    v.to_string()
}

struct JsonCell<'a>(&'a Value);

impl serde::Serialize for JsonCell<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde_json::value::RawValue;
        if self.0.is_f64()
            && let Some(n) = self.0.as_f64()
        {
            let text = if n != 0.0 && n.abs() < 1e-6 {
                format!("{n:e}")
            } else if n.abs() >= 1e21 {
                format!("{n:e}").replace('e', "e+")
            } else {
                n.to_string()
            };
            return RawValue::from_string(text)
                .map_err(serde::ser::Error::custom)?
                .serialize(serializer);
        }
        self.0.serialize(serializer)
    }
}

fn inserts(names: &[String], rows: &[QueryRow], is_mysql: bool) -> Result<String, ConnectError> {
    let quote = if is_mysql { '`' } else { '"' };
    let identifier = |name: &str| {
        format!(
            "{quote}{}{quote}",
            name.replace(quote, &format!("{quote}{quote}"))
        )
    };
    let columns = names
        .iter()
        .map(|name| identifier(name))
        .collect::<Vec<_>>()
        .join(",");
    let prefix = format!(
        "INSERT INTO {} ({columns}) VALUES (",
        identifier("<table_name>")
    );
    Ok(rows
        .iter()
        .map(|row| {
            let cells = row
                .values
                .iter()
                .map(|v| {
                    if let Some(Kind::BytesValue(bytes)) = &v.kind {
                        if is_mysql {
                            return Err(unsupported());
                        }
                        return Ok(format!(
                            "decode('{}', 'hex')",
                            data_encoding::HEXLOWER.encode(bytes)
                        ));
                    }
                    Ok(match &cell(v)? {
                        Value::Null => "NULL".to_owned(),
                        Value::String(s) => {
                            let text = s.replace('\'', "''");
                            if text.contains('\\') {
                                format!("E'{}'", text.replace('\\', "\\\\"))
                            } else {
                                format!("'{text}'")
                            }
                        }
                        scalar => scalar_text(scalar),
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok(format!("{prefix}{});", cells.join(",")))
        })
        .collect::<Result<Vec<_>, ConnectError>>()?
        .join("\n"))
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
                    _ => csv.push_str(&scalar_text(value)),
                }
            }
        }
        return Ok(csv);
    }
    // Go's MarshalIndent sorts object keys, escapes HTML and keeps the last duplicate name.
    let records = rows
        .iter()
        .map(|row| {
            names
                .iter()
                .zip(row.iter().map(JsonCell))
                .collect::<BTreeMap<_, _>>()
        })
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
    fn float_cells_use_go_decimal_boundaries() {
        for (n, want) in [
            (2.0, "2"),
            (-0.0, "-0"),
            (1e-6, "0.000001"),
            (-1e-7, "-1e-7"),
            (1e21, "1e+21"),
        ] {
            assert_eq!(serde_json::to_string(&JsonCell(&json!(n))).unwrap(), want);
        }
        assert_eq!(scalar_text(&json!(1e-7)), "0.0000001");
        assert_eq!(
            scalar_text(&json!(9007199254740993_i64)),
            "9007199254740993"
        );
    }

    #[test]
    fn redis_export_preserves_row_numbers_and_first_failure() {
        let mut response: QueryResponse = serde_json::from_value(json!({
            "results":[
                {"statement":"GET fixture","columnNames":["#", "Value"],
                 "rows":[{"values":[{"int32Value":1},{"stringValue":"001"}]}]},
                {"statement":"GET hash","error":"WRONGTYPE"}
            ]
        }))
        .unwrap();
        let failure = |fmt, response: &QueryResponse| {
            archive("local", "1", fmt, response, "", Engine::Redis)
                .unwrap_err()
                .message
                .unwrap()
        };
        assert_eq!(
            failure(1, &response),
            "failed to exec the SQL with error: WRONGTYPE"
        );
        assert!(failure(3, &response).contains("unsupported engine REDIS"));
        let values = &response.results[0].rows[0].values;
        assert_eq!(cell(&values[0]).unwrap(), json!(1));
        assert_eq!(cell(&values[1]).unwrap(), json!("001"));
        response.results.reverse();
        assert_eq!(
            failure(3, &response),
            "failed to exec the SQL with error: WRONGTYPE"
        );
    }

    #[test]
    fn every_download_entry_uses_fresh_encryption() {
        use std::io::Read;
        let statement = "SELECT 7 AS synthetic_column;";
        let response: QueryResponse = serde_json::from_value(json!({
            "results":[{"statement":statement,"columnNames":["synthetic_column"]}]
        }))
        .unwrap();
        let download = || {
            archive("local", "sample", 1, &response, "fixture", Engine::Postgres)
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
