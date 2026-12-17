use super::{AuditLog, internal};
use connectrpc::ConnectError;
use rust_xlsxwriter::Workbook;
use serde_json::json;
use std::collections::BTreeMap;

const COLUMNS: [&str; 8] = [
    "time", "actor", "method", "severity", "resource", "request", "response", "status",
];
type Fields = [Option<String>; 8];

fn fields(entry: AuditLog) -> Result<Fields, ConnectError> {
    let timestamp = json!(entry.create_time);
    let date = timestamp
        .as_str()
        .ok_or_else(|| ConnectError::internal("invalid timestamp"))?;
    let seconds = date
        .split_once('.')
        .map(|(base, _)| format!("{base}Z"))
        .unwrap_or_else(|| date.to_string());
    let status = entry.status.as_option().map(|s| {
        let mut fields = vec![];
        if s.code != 0 {
            fields.push(format!("code:{}", s.code))
        }
        if !s.message.is_empty() {
            fields.push(format!("message:{}", json!(s.message)))
        }
        for detail in &s.details {
            let raw = detail
                .value
                .iter()
                .map(|&byte| match byte {
                    b'\n' => "\\n".into(),
                    b'\t' => "\\t".into(),
                    b'\r' => "\\r".into(),
                    b'"' => "\\\"".into(),
                    b'\\' => "\\\\".into(),
                    32..=126 => char::from(byte).to_string(),
                    _ => format!("\\x{byte:02x}"),
                })
                .collect::<String>();
            fields.push(format!(
                "details:{{type_url:{} value:\"{raw}\"}}",
                json!(detail.type_url)
            ))
        }
        fields.join(" ")
    });
    Ok([
        Some(seconds),
        Some(entry.actor),
        Some(entry.method),
        Some(entry.severity.to_string()),
        Some(entry.resource),
        Some(entry.request),
        Some(entry.response),
        status,
    ])
}

pub(super) fn render(logs: Vec<AuditLog>, format: String) -> Result<Vec<u8>, ConnectError> {
    match format.as_str() {
        "CSV" => {
            let mut data = COLUMNS.join(",");
            data.push('\n');
            for (i, log) in logs.into_iter().enumerate() {
                if i > 0 {
                    data.push('\n')
                }
                for (col, value) in fields(log)?.into_iter().enumerate() {
                    if col > 0 {
                        data.push(',')
                    }
                    if let Some(text) = value {
                        data.push('"');
                        data.push_str(&text.replace('"', "\"\""));
                        data.push('"')
                    }
                }
            }
            Ok(data.into_bytes())
        }
        "JSON" => {
            let records = logs
                .into_iter()
                .map(|log| {
                    Ok(COLUMNS
                        .into_iter()
                        .zip(fields(log)?)
                        .collect::<BTreeMap<_, _>>())
                })
                .collect::<Result<Vec<_>, ConnectError>>()?;
            Ok(serde_json::to_string_pretty(&records)
                .map_err(internal)?
                .replace('&', "\\u0026")
                .replace('<', "\\u003c")
                .replace('>', "\\u003e")
                .replace('\u{2028}', "\\u2028")
                .replace('\u{2029}', "\\u2029")
                .into_bytes())
        }
        "XLSX" => {
            let mut book = Workbook::new();
            let sheet = book.add_worksheet();
            for (col, key) in COLUMNS.iter().enumerate() {
                sheet.write_string(0, col as u16, *key).map_err(internal)?;
            }
            for (i, log) in logs.into_iter().enumerate() {
                for (col, cell) in fields(log)?.into_iter().enumerate() {
                    let text = cell
                        .unwrap_or_default()
                        .chars()
                        .take(32767)
                        .collect::<String>();
                    sheet
                        .write_string(i as u32 + 1, col as u16, text)
                        .map_err(internal)?;
                }
            }
            book.save_to_buffer().map_err(internal)
        }
        other => Err(ConnectError::invalid_argument(format!(
            "unsupported export format: {other}"
        ))),
    }
}
