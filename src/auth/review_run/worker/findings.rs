//! Evaluate complete, bounded PostgreSQL and MySQL sheets. Defer the entire review
//! if even one line falls outside this grammar.
use super::rules::{Filtered, Violation, classify, creations, filtered};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

fn hash_fields<'a>(fields: impl IntoIterator<Item = &'a str>) -> String {
    let mut digest = Sha256::new();
    for field in fields {
        digest.update((field.len() as u64).to_be_bytes());
        digest.update(field.as_bytes());
    }
    data_encoding::HEXLOWER.encode(&digest.finalize())
}

pub(super) fn evaluate(
    sql: &str,
    spec: &str,
    sha: &str,
    mut targets: Vec<String>,
    policy: &str,
    engine: &str,
    schemas: Option<&[String]>,
) -> Option<Vec<Value>> {
    let enabled: Vec<Value> = serde_json::from_str(policy).ok()?;
    use super::rules::constraints::{Resolution, mysql_keys, resolve};
    let (mut named_drop, lost_key) = match resolve(sql, engine, &mut targets, schemas)? {
        Resolution::Unrelated => (None, None),
        Resolution::Clean => return Some(Vec::new()),
        Resolution::Finding(v, table) => (Some(v), table),
    };
    targets.sort_unstable();
    if targets.is_empty() || targets.windows(2).any(|v| v[0] == v[1]) {
        return None;
    }
    let mut entries = Vec::new();
    let mut counts = HashMap::new();
    let mut by_rule = HashMap::<_, Vec<usize>>::new();
    // DROP COLUMN can also remove a synchronized primary key. Keep that
    // analysis separate until the worker can follow ALTER across statements.
    let require_key = enabled
        .iter()
        .any(|r| r == "REQUIRE_PRIMARY_KEY" || r.as_i64() == Some(11));
    if require_key && sql.contains(" DROP COLUMN ") {
        return None;
    }
    let mysql = if require_key
        && engine == "MYSQL"
        && (sql.contains(" DROP PRIMARY KEY;") || sql.contains("DROP INDEX `PRIMARY` ON "))
    {
        Some(mysql_keys(sql)?)
    } else {
        None
    };
    let created = if sql.contains("CREATE TABLE ") {
        Some(creations(sql, engine)?)
    } else {
        None
    };
    let mut statements = 0;
    for (index, line) in sql.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        statements += 1;
        if statements > 64 {
            return None;
        }
        if mysql
            .as_ref()
            .is_some_and(|changes| changes.additions.contains(&index))
        {
            continue;
        }
        let body = line.strip_suffix(';')?;
        // The validated sheet supplies final key state. Keep the finding
        // anchored to the original CREATE, even when later keys intervene.
        let v = if let Some(v) = named_drop.take() {
            v
        } else if let Some(tables) = &created {
            let Some(rest) = body.strip_prefix("CREATE TABLE ") else {
                continue;
            };
            let (table, _) = rest.split_once(' ')?;
            if !require_key || tables.get(table)?.primary {
                continue;
            }
            Violation {
                rule: "REQUIRE_PRIMARY_KEY",
                code: "PK101",
                message: format!("Creates table `{table}` without a primary key."),
                start: 0,
            }
        } else {
            if body.contains(" WHERE ") {
                match filtered(body, engine)? {
                    Filtered::Clean => continue,
                    Filtered::Finding(v) => v,
                }
            } else {
                classify(body, engine)?
            }
        };
        // Omni sorts ties by rule. A single removal can produce two
        // independent P1 threads, each with its own policy and fingerprint.
        let mut removal = None;
        if require_key && v.rule == "DISALLOW_DROP_CONSTRAINT" {
            let table = if let Some(changes) = &mysql {
                changes.lost.get(&index).copied()
            } else {
                if sql.lines().count() != 1 {
                    return None;
                }
                lost_key.as_deref()
            };
            if let Some(table) = table {
                removal = Some(Violation {
                    rule: "REQUIRE_PRIMARY_KEY",
                    code: "PK102",
                    message: format!(
                        "Removes the primary key of `{table}`, and the change doesn't add one back."
                    ),
                    start: v.start,
                });
            }
        }
        for v in std::iter::once(v).chain(removal) {
            let number = match v.rule {
                "REQUIRE_IS_NULL" => 5,
                "REQUIRE_WHERE" => 6,
                "DISALLOW_DROP_OBJECT" => 7,
                "DISALLOW_TRUNCATE" => 8,
                "DISALLOW_DROP_CONSTRAINT" => 9,
                "DISALLOW_RENAME" => 10,
                "REQUIRE_PRIMARY_KEY" => 11,
                _ => return None,
            };
            if !enabled
                .iter()
                .any(|r| r == v.rule || r.as_i64() == Some(number))
            {
                if matches!(v.rule, "REQUIRE_IS_NULL" | "REQUIRE_WHERE")
                    || (require_key && v.rule == "DISALLOW_DROP_CONSTRAINT")
                {
                    continue;
                }
                return None;
            }
            let range = format!("{}-{}", v.start, body.len());
            let fields = [spec, engine, v.rule, v.code, body, &range];
            let key = hash_fields(fields.into_iter().chain(targets.iter().map(String::as_str)));
            let count = counts.entry(key.clone()).or_insert(0usize);
            *count += 1;
            by_rule.entry(v.rule).or_default().push(entries.len());
            entries.push(Entry {
                line: index + 1,
                end: body.len() + 1,
                violation: v,
                key: format!("{key}/{count}"),
            });
        }
    }
    if statements == 0 {
        return None;
    }
    let mut results = Vec::new();
    for (index, entry) in entries.iter().enumerate() {
        let rule = entry.violation.rule;
        let indices = by_rule.get(rule)?;
        let (message, fingerprint, codes) = if indices.len() < 3 {
            (
                entry.violation.message.clone(),
                entry.key.clone(),
                vec![entry.violation.code],
            )
        } else {
            if indices[0] != index {
                continue;
            }
            merge(indices.iter().map(|&i| &entries[i]).collect())?
        };
        let priority = if rule == "REQUIRE_IS_NULL" {
            "P0"
        } else {
            "P1"
        };
        results.push(json!({
            "comment":message,
            "statementAnchor":{"specId":spec,"sheetSha256":sha,
                "startPosition":{"line":entry.line,"column":entry.violation.start+1},
                "endPosition":{"line":entry.line,"column":entry.end}},
            "reviewMetadata":{"priority":priority,"targets":targets,"ruleType":rule,
                "codes":codes,"fingerprint":fingerprint},
        }));
    }
    Some(results)
}

struct Entry {
    line: usize,
    end: usize,
    violation: super::rules::Violation,
    key: String,
}

// The first statement sets the anchor. A reordered group retains its
// identity. Only identical advice is shared below the list.
fn merge(entries: Vec<&Entry>) -> Option<(String, String, Vec<&'static str>)> {
    use std::fmt::Write;
    let count = entries.len();
    let mut message = format!(
        "{count} statements, on lines {} to {}.\n",
        entries.first()?.line,
        entries.last()?.line
    );
    let mut keys = Vec::with_capacity(count);
    let mut codes = Vec::new();
    let parts: Vec<_> = entries
        .iter()
        .map(|entry| {
            let text = entry.violation.message.as_str();
            text.split_once("\n\n").unwrap_or((text, ""))
        })
        .collect();
    let shared = parts.iter().all(|(_, detail)| *detail == parts[0].1);
    for (i, entry) in entries.iter().enumerate() {
        keys.push(entry.key.as_str());
        if !codes.contains(&entry.violation.code) {
            codes.push(entry.violation.code);
        }
        if i < 50 {
            let (text, detail) = parts[i];
            write!(message, "\n- Line {}: {text}", entry.line).ok()?;
            if !shared && !detail.is_empty() {
                write!(message, "\n\n  {detail}").ok()?;
            }
        }
    }
    if count > 50 {
        write!(message, "\n\nAnd {} more.", count - 50).ok()?;
    }
    if shared && !parts[0].1.is_empty() {
        write!(message, "\n\n{}", parts[0].1).ok()?;
    }
    keys.sort_unstable();
    Some((
        message,
        hash_fields(std::iter::once("merged").chain(keys)),
        codes,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn named_indexes_follow_schema_order_before_target_sorting() {
        let db = r#"{"schemas":[{"tables":[{"name":"orders","indexes":[{"name":"UK_CODE","unique":true}]}]}]}"#;
        let check = |schemas: &[String]| {
            evaluate(
                "ALTER TABLE orders DROP INDEX uk_code;",
                "s",
                "sha",
                vec!["z".into(), "a".into()],
                "[1,9]",
                "MYSQL",
                Some(schemas),
            )
        };
        let result = check(&[db.into(), "{}".into()]).unwrap();
        assert_eq!(result[0]["reviewMetadata"]["targets"], json!(["z"]));
        assert!(check(&[db.into()]).is_none());
        assert!(check(&[db.into(), "null".into()]).is_none());
        assert!(check(&[db.into(), db.replace("orders", "Orders")]).is_none());
    }

    #[test]
    fn constraint_drops_preserve_each_enabled_rule_and_defer_unknown_index_semantics() {
        let check = |sql: &str, policy: &str| {
            evaluate(sql, "s", "sha", vec!["a".into()], policy, "MYSQL", None)
        };
        let primary = "ALTER TABLE orders DROP PRIMARY KEY;";
        let result = check(primary, "[1,9]").unwrap();
        assert_eq!(result[0]["reviewMetadata"]["codes"][0], "DC101");
        assert_eq!(result[0]["statementAnchor"]["startPosition"]["column"], 20);
        let pair = check(primary, "[1,11,9]").unwrap();
        let pk = check(primary, "[1,11]").unwrap();
        assert_eq!(pair.len(), 2);
        assert_eq!(pair[0], result[0]);
        assert_eq!(pair[1], pk[0]);
        assert_eq!(pk[0]["reviewMetadata"]["codes"][0], "PK102");
        assert_ne!(
            pair[0]["reviewMetadata"]["fingerprint"],
            pair[1]["reviewMetadata"]["fingerprint"]
        );
        assert!(
            check("ALTER TABLE orders DROP CHECK ck;", "[1,11]")
                .unwrap()
                .is_empty()
        );
        let replacement = format!("{primary}\nALTER TABLE orders ADD PRIMARY KEY (id);");
        assert_eq!(check(&replacement, "[1,9,11]").unwrap(), result);
        assert!(check(&replacement, "[1,11]").unwrap().is_empty());
        for invalid in [
            "ALTER TABLE other ADD PRIMARY KEY (id);",
            "ALTER TABLE orders ADD PRIMARY KEY (id, id);",
            primary,
        ] {
            assert!(check(&format!("{primary}\n{invalid}"), "[1,9,11]").is_none());
        }
        assert!(check(primary, "[1]").is_none());
        for sql in [
            "DROP INDEX ordinary ON orders;",
            "ALTER TABLE orders DROP INDEX ordinary;",
            "ALTER TABLE orders DROP CHECK select;",
            "ALTER TABLE orders DROP PRIMARY KEY, DROP CHECK ck;",
            "ALTER TABLE select DROP FOREIGN KEY fk;",
        ] {
            assert!(
                check(&format!("{primary}\n{sql}"), "[1,9]").is_none(),
                "{sql}"
            );
        }
        assert!(classify("ALTER TABLE public.orders DROP CONSTRAINT fk", "POSTGRES").is_none());
    }

    #[test]
    fn primary_key_review_requires_independent_tables() {
        let check = |sql: &str| {
            evaluate(
                sql,
                "s",
                "sha",
                vec!["a".into()],
                "[1,11]",
                "POSTGRES",
                None,
            )
        };
        let missing = "CREATE TABLE public.events (id INT, payload TEXT);";
        let keyed = "CREATE TABLE public.logs (id BIGINT PRIMARY KEY);";
        assert!(check(keyed).unwrap().is_empty());
        let inline = "CREATE TABLE public.logs (id UUID NOT NULL CONSTRAINT logs_pk PRIMARY KEY);";
        let composite = "CREATE TABLE public.events (id SMALLINT, tenant UUID, CONSTRAINT event_key PRIMARY KEY (tenant, id));";
        assert!(check(&format!("{inline}\n{composite}")).unwrap().is_empty());
        for name in ["logs", "logs_pk", "events", "select"] {
            let collision = composite.replace("event_key", name);
            assert!(check(&format!("{inline}\n{collision}")).is_none());
            assert!(check(&format!("{collision}\n{inline}")).is_none());
        }
        assert!(check(&inline.replace("UUID", "TEXT")).is_none());
        assert!(check(&composite.replace("tenant, id", "tenant, tenant")).is_none());
        let drop = "ALTER TABLE public.logs DROP CONSTRAINT logs_pk RESTRICT;";
        assert_eq!(check(&format!("{inline}\n{drop}")).unwrap().len(), 1);
        assert!(check(&format!("{inline}\n{drop}\n{drop}")).is_none());
        assert!(
            check(&format!(
                "{inline}\n{drop}\nALTER TABLE public.logs ADD PRIMARY KEY (id);"
            ))
            .unwrap()
            .is_empty()
        );
        let named = "ALTER TABLE public.events ADD CONSTRAINT events_pk PRIMARY KEY (id);";
        assert!(check(&format!("{missing}\n{named}")).unwrap().is_empty());
        for bad in ["events", "select"] {
            assert!(check(&format!("{missing}\n{}", named.replace("events_pk", bad))).is_none());
        }
        let add = "ALTER TABLE public.events ADD PRIMARY KEY (id);";
        assert!(check(&format!("{missing}\n{add}")).unwrap().is_empty());
        for sql in [
            format!("{add}\n{missing}"),
            format!("{missing}\n{add}\n{add}"),
            format!("{missing}\nALTER TABLE public.events ADD PRIMARY KEY (bad);"),
            format!("{missing}\nALTER TABLE public.events ADD PRIMARY KEY (id, id);"),
            format!("{missing}\nALTER TABLE public.events ADD PRIMARY KEY (payload);"),
            format!("{keyed}\nALTER TABLE public.logs ADD PRIMARY KEY (id);"),
        ] {
            assert!(check(&sql).is_none(), "{sql}");
        }
        assert!(
            check("CREATE TABLE public.events (id INT, seq INT, PRIMARY KEY (id, seq));")
                .unwrap()
                .is_empty()
        );
        assert!(check("CREATE TABLE public.events (id INT, PRIMARY KEY (id, id));").is_none());
        assert!(check("CREATE TABLE public.events (id INT, PRIMARY KEY (missing));").is_none());
        let results = check(&format!("{keyed}\n{missing}")).unwrap();
        assert_eq!(results[0]["reviewMetadata"]["codes"][0], "PK101");
        assert_eq!(results[0]["statementAnchor"]["startPosition"]["line"], 2);
        assert!(check(&format!("{missing}\n{missing}")).is_none());
        assert!(check(&format!("{missing}\nDROP TABLE public.events;")).is_none());
        assert!(check("CREATE TABLE public.events (id INT, id TEXT);").is_none());
        assert!(
            check("CREATE TABLE public.events (id INT PRIMARY KEY, x INT PRIMARY KEY);").is_none()
        );
    }

    fn missing_where(sql: &str, spec: &str, sha: &str, target: &str) -> Option<Vec<Value>> {
        evaluate(
            sql,
            spec,
            sha,
            vec![target.into()],
            "[1,6]",
            "POSTGRES",
            None,
        )
    }

    #[test]
    fn grouping_preserves_first_occurrence_and_all_codes() {
        let sql =
            "DROP VIEW public.v;\nTRUNCATE public.t;\nDROP TABLE public.t;\nDROP VIEW public.w;";
        let evaluate_rules = |targets: Vec<String>, rules: &str| {
            evaluate(sql, "s", "sha", targets, rules, "POSTGRES", None)
        };
        let first = evaluate_rules(vec!["a".into(), "b".into()], "[1,7,8]").unwrap();
        let second = evaluate_rules(vec!["b".into(), "a".into()], "[1,7,8]").unwrap();
        assert_eq!(first, second);
        assert_eq!(first.len(), 2);
        assert_eq!(
            first[0]["reviewMetadata"]["codes"],
            json!(["DO102", "DO101"])
        );
        assert_eq!(first[1]["statementAnchor"]["startPosition"]["line"], 2);
        assert!(evaluate_rules(vec!["a".into()], "[1,7]").is_none());
        assert!(evaluate_rules(vec!["a".into(), "a".into()], "[1,7,8]").is_none());
    }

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
    fn distinguish_clean_disabled_and_unsupported_conditions() {
        let run = |sql: &str, rules: &str| {
            evaluate(sql, "s", "sha", vec!["db".into()], rules, "POSTGRES", None)
        };
        let clean = "UPDATE public.t SET x=x + 1 WHERE id BETWEEN 2 AND 4;";
        let bad = "UPDATE public.t SET x=NULL WHERE NULL <> id;";
        let mixed = format!("{clean}\n{bad}\nDELETE FROM public.t;");
        let results = run(&mixed, "[1,5,6]").unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(results[0]["statementAnchor"]["startPosition"]["line"], 2);
        assert_eq!(results[0]["reviewMetadata"]["codes"], json!(["NU101"]));
        assert_eq!(results[1]["reviewMetadata"]["codes"], json!(["WH101"]));
        assert!(run(&mixed, "[1]").unwrap().is_empty());
        assert!(run(&format!("{clean}\n").repeat(65), "[1,6]").is_none());
        for extra in [
            "DELETE FROM public.t WHERE select = 1;",
            "UPDATE public.t WHERE id = 2;",
            "DELETE FROM public.t SET x=1 WHERE id = 2;",
            "DELETE FROM public.t WHERE id = NULL OR x = 1;",
            "UPDATE public.t SET x=select + 1 WHERE x = 2;",
            "CREATE TABLE public.c (id INT);",
        ] {
            assert!(
                run(&format!("{clean}\n{extra}"), "[1,5,6]").is_none(),
                "{extra}"
            );
        }
    }

    #[test]
    fn postgres_pattern_review_preserves_dialect_and_whole_statement_guards() {
        let sql = "UPDATE public.t SET x=x || '; O''Brien' WHERE x ILIKE 'a!_%' ESCAPE '!';";
        let run = |statement: &str, engine: &str| {
            evaluate(
                statement,
                "s",
                "sha",
                vec!["db".into()],
                "[1,5,6]",
                engine,
                None,
            )
        };
        assert!(run(sql, "POSTGRES").unwrap().is_empty());
        assert!(run(&sql.replace("public.", ""), "MYSQL").is_none());
        assert!(run("UPDATE public.t SET x=x || ' WHERE id = 1';", "POSTGRES").is_none());
        assert!(run("DELETE FROM public.t WHERE v LIKE x;", "POSTGRES").is_none());
        assert!(
            run(
                "UPDATE public.t SET x=select || 'x' WHERE v LIKE 'A%';",
                "POSTGRES"
            )
            .is_none()
        );
        let flagged = run("UPDATE public.t SET x=x || 'abc';", "POSTGRES").unwrap();
        assert_eq!(flagged[0]["reviewMetadata"]["codes"], json!(["WH101"]));
    }

    #[test]
    fn defer_partial_or_ambiguous_sheets() {
        for sql in [
            "",
            "DELETE FROM public.t;\nSELECT 1;",
            "UPDATE public.x;",
            "DELETE FROM public.x WHERE true;",
            "DELETE FROM public.x; DROP TABLE t;",
            "UPDATE public.t SET x=unknown();",
            &"DELETE FROM public.t;\n".repeat(65),
        ] {
            assert!(missing_where(sql, "s", "sha", "db").is_none());
        }
    }
}
