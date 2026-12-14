//! Evaluate complete, bounded PostgreSQL sheets. Defer the entire review
//! if even one line falls outside this grammar.
use regex::Regex;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, sync::LazyLock};

fn hash_fields<'a>(fields: impl IntoIterator<Item = &'a str>) -> String {
    let mut digest = Sha256::new();
    for field in fields {
        digest.update((field.len() as u64).to_be_bytes());
        digest.update(field.as_bytes());
    }
    data_encoding::HEXLOWER.encode(&digest.finalize())
}

pub(super) fn missing_where(sql: &str, spec: &str, sha: &str, target: &str) -> Option<Vec<Value>> {
    static WRITE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
        r#"\A(DELETE FROM|UPDATE) (public\.[a-z_][a-z_0-9]{0,62})( SET "[a-z_][a-z_0-9]{0,62}" *= *-?[0-9]{1,9})?\z"#
    ).unwrap()
    });
    let mut findings = Vec::new();
    let mut counts = HashMap::new();
    for (index, line) in sql.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        let body = line.strip_suffix(';')?;
        let captures = WRITE.captures(body)?;
        let operation = match (&captures[1], captures.get(3)) {
            ("DELETE FROM", None) => "`DELETE` from",
            ("UPDATE", Some(_)) => "`UPDATE` of",
            _ => return None,
        };
        let table = &captures[2];
        let key = hash_fields([
            spec,
            "POSTGRES",
            "REQUIRE_WHERE",
            "WH101",
            body,
            &format!("0-{}", body.len()),
            target,
        ]);
        let count = counts.entry(key.clone()).or_insert(0usize);
        *count += 1;
        findings.push(json!({
            "comment":format!("{operation} `{table}` has no `WHERE` clause."),
            "statementAnchor":{"specId":spec,"sheetSha256":sha,
                "startPosition":{"line":index+1,"column":1},
                "endPosition":{"line":index+1,"column":body.len()+1}},
            "reviewMetadata":{"priority":"P1","targets":[target],"ruleType":"REQUIRE_WHERE",
                "codes":["WH101"],"fingerprint":format!("{key}/{count}")},
        }));
        if findings.len() > 64 {
            return None;
        }
    }
    match findings.len() {
        0 => None,
        1 | 2 => Some(findings),
        _ => Some(vec![merge(findings)?]),
    }
}

// Go groups three or more statements for the same rule. The comment
// follows sheet order, but the fingerprint is independent of that order.
fn merge(mut findings: Vec<Value>) -> Option<Value> {
    use std::fmt::Write;
    let line = |item: &Value| item["statementAnchor"]["startPosition"]["line"].as_u64();
    let count = findings.len();
    let mut message = format!(
        "{count} statements, on lines {} to {}.\n",
        line(findings.first()?)?,
        line(findings.last()?)?
    );
    let mut keys = Vec::with_capacity(count);
    for (i, item) in findings.iter().enumerate() {
        keys.push(item["reviewMetadata"]["fingerprint"].as_str()?);
        if i < 50 {
            write!(
                message,
                "\n- Line {}: {}",
                line(item)?,
                item["comment"].as_str()?
            )
            .ok()?;
        }
    }
    if count > 50 {
        write!(message, "\n\nAnd {} more.", count - 50).ok()?;
    }
    keys.sort_unstable();
    let fingerprint = hash_fields(std::iter::once("merged").chain(keys));
    let mut result = findings.swap_remove(0);
    result["reviewMetadata"]["fingerprint"] = json!(fingerprint);
    result["comment"] = json!(message);
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn repeated_statements_are_distinct_and_move_with_the_sheet() {
        let results = missing_where(
            "DELETE FROM public.t;\n\nDELETE FROM public.t;",
            "s",
            "sha",
            "db",
        )
        .unwrap();
        assert_eq!(results.len(), 2);
        let first = results[0]["reviewMetadata"]["fingerprint"]
            .as_str()
            .unwrap();
        assert!(first.ends_with("/1"));
        assert_eq!(
            results[1]["reviewMetadata"]["fingerprint"],
            first.replace("/1", "/2")
        );
        assert_eq!(results[1]["statementAnchor"]["startPosition"]["line"], 3);
    }
    #[test]
    fn defer_partial_or_ambiguous_sheets() {
        for sql in [
            "",
            "DELETE FROM public.t;\nSELECT 1;",
            "UPDATE public.x;",
            "DELETE FROM public.x WHERE true;",
            "DELETE FROM public.x; DROP TABLE t;",
            "UPDATE public.t SET x=1;",
            &"DELETE FROM public.t;\n".repeat(65),
        ] {
            assert!(missing_where(sql, "s", "sha", "db").is_none());
        }
    }
}
