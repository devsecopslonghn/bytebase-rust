//! Only literal SELECTs that passed both complete-batch validators arrive
//! here. Use text protocol so DECIMAL never crosses a floating-point type.
use super::{
    ConnectError, Instant, QueryResponse, Value, duration, internal, json, limit_projection,
    unsupported,
};
use crate::auth::instances::mysql::options;
use mysql_async::{Conn, Value as Cell, consts::ColumnType, prelude::Queryable};

fn kind(ty: ColumnType, unsigned: bool, charset: u16) -> Result<&'static str, ConnectError> {
    use ColumnType::*;
    Ok(match ty {
        MYSQL_TYPE_LONG if unsigned => "UNSIGNED INT",
        MYSQL_TYPE_LONGLONG if unsigned => "UNSIGNED BIGINT",
        MYSQL_TYPE_LONG => "INT",
        MYSQL_TYPE_DOUBLE => "DOUBLE",
        MYSQL_TYPE_FLOAT => "FLOAT",
        MYSQL_TYPE_BLOB if charset != 63 => "TEXT",
        MYSQL_TYPE_MEDIUM_BLOB if charset != 63 => "MEDIUMTEXT",
        MYSQL_TYPE_LONG_BLOB if charset != 63 => "LONGTEXT",
        MYSQL_TYPE_JSON => "JSON",
        MYSQL_TYPE_LONGLONG => "BIGINT",
        MYSQL_TYPE_TINY => "TINYINT",
        MYSQL_TYPE_NULL => "NULL",
        MYSQL_TYPE_NEWDECIMAL | MYSQL_TYPE_DECIMAL => "DECIMAL",
        MYSQL_TYPE_VAR_STRING | MYSQL_TYPE_VARCHAR => "VARCHAR",
        _ => return Err(unsupported()),
    })
}

fn value(ty: &str, cell: &Cell) -> Result<Value, ConnectError> {
    match cell {
        Cell::NULL => Ok(json!({"nullValue":null})),
        Cell::Bytes(bytes) => {
            let text = std::str::from_utf8(bytes).map_err(internal)?;
            if matches!(ty, "UNSIGNED INT" | "UNSIGNED BIGINT") {
                Ok(json!({"uint64Value":text.parse::<u64>().map_err(internal)?.to_string()}))
            } else if matches!(ty, "FLOAT" | "DOUBLE") {
                Ok(json!({"doubleValue":text.parse::<f64>().map_err(internal)?}))
            } else if matches!(ty, "INT" | "BIGINT" | "TINYINT") {
                Ok(json!({"int64Value":text.parse::<i64>().map_err(internal)?.to_string()}))
            } else {
                Ok(json!({"stringValue":text}))
            }
        }
        _ => Err(unsupported()),
    }
}

pub(super) async fn read(
    source: &Value,
    secret: &str,
    database: &str,
    statements: Vec<&str>,
    limit: i32,
    masking: bool,
    explain: Option<&str>,
) -> Result<QueryResponse, ConnectError> {
    let mut client = Conn::new(options(source, secret)?.db_name(Some(database)))
        .await
        .map_err(internal)?;
    client
        .query_drop("START TRANSACTION READ ONLY")
        .await
        .map_err(internal)?;
    let mut results = Vec::with_capacity(statements.len());
    for statement in statements {
        // Plan the original projection. Editor row caps apply only to data.
        let sql = match explain {
            Some("JSON") => format!("EXPLAIN FORMAT=JSON {statement}").into(),
            Some(_) => format!("EXPLAIN {statement}").into(),
            None => limit_projection(statement, limit),
        };
        let start = Instant::now();
        let mut query = client.query_iter(sql.as_ref()).await.map_err(internal)?;
        let mut names = Vec::new();
        let mut types = Vec::new();
        for col in query.columns_ref() {
            names.push(col.name_str().into_owned());
            types.push(kind(
                col.column_type(),
                col.flags()
                    .contains(mysql_async::consts::ColumnFlags::UNSIGNED_FLAG),
                col.character_set(),
            )?);
        }
        // Up to 32 arms, plus a possible UNION RESULT plan row.
        let mut rows = Vec::new();
        while let Some(row) = query.next().await.map_err(internal)? {
            if rows.len() == 32 + usize::from(explain.is_some()) {
                return Err(unsupported());
            }
            let values = types
                .iter()
                .enumerate()
                .map(|(i, t)| value(t, row.as_ref(i).ok_or_else(unsupported)?))
                .collect::<Result<Vec<_>, _>>()?;
            rows.push(json!({"values":values}));
        }
        query.drop_result().await.map_err(internal)?;
        let mut result = json!({"statement":sql,"columnNames":names,"columnTypeNames":types,
            "rowsCount":rows.len().to_string(),"rows":rows,"latency":duration(start.elapsed())});
        if let Some(format) = explain {
            // The session chooses the format of a plain EXPLAIN.
            result["queryPlan"] = if format == "JSON" {
                json!({"format":"JSON"})
            } else {
                json!({})
            };
        } else if masking {
            result["masked"] = Value::Array(vec![json!({}); names.len()]);
        }
        results.push(result);
    }
    client.query_drop("COMMIT").await.map_err(internal)?;
    let _ = client.disconnect().await;
    serde_json::from_value(json!({"results":results})).map_err(internal)
}

#[cfg(test)]
mod tests {
    use crate::auth::projections::mysql_literals;
    #[test]
    fn explain_columns_keep_unsigned_ids_and_text_partitions() {
        use super::{Cell, ColumnType::*, kind, value};
        assert_eq!(
            kind(MYSQL_TYPE_MEDIUM_BLOB, false, 8).unwrap(),
            "MEDIUMTEXT"
        );
        assert!(kind(MYSQL_TYPE_MEDIUM_BLOB, false, 63).is_err());
        let id = kind(MYSQL_TYPE_LONGLONG, true, 63).unwrap();
        assert_eq!(
            value(id, &Cell::Bytes(u64::MAX.to_string().into_bytes())).unwrap()["uint64Value"],
            u64::MAX.to_string()
        );
    }

    #[test]
    fn restrict_mysql_batches_before_dialing() {
        assert!(mysql_literals(
            "SELECT 42 AS id, 'semi;''quote' AS s; SELECT NULL"
        ));
        assert!(mysql_literals(
            "SELECT 42 AS id UNION ALL SELECT 7 ORDER BY 1 DESC LIMIT 8 OFFSET 1;"
        ));
        assert!(mysql_literals(
            "SELECT 'UNION ALL SELECT 3;'; SELECT 1 LIMIT 0;"
        ));
        assert!(!mysql_literals(&["SELECT 1"; 33].join(" UNION ALL ")));
        for sql in [
            "SELECT 1; UPDATE t SET x=2",
            "SELECT 1 UNION ALL SELECT 2,3",
            "SELECT 1 UNION ALL SELECT 3::int",
            "SELECT 1 UNION ALL SELECT 3 FROM t",
            "SELECT 1 UNION ALL SELECT 3 ORDER BY 1 NULLS FIRST",
            "SELECT 1 UNION ALL SELECT 3 ORDER BY 2",
            "SELECT 1 OFFSET 2",
            "SELECT 1 LIMIT 2; SELECT @@version",
            "SELECT 1::int",
            "SELECT 'foo\\bar'",
            "SELECT f()",
            "SELECT * FROM t",
            "SELECT 1 INTO @x",
            "SELECT 1 AS \"id\"",
        ] {
            assert!(!mysql_literals(sql), "{sql}");
        }
    }
}
