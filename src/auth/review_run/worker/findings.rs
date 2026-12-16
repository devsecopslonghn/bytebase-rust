//! Evaluate complete, bounded PostgreSQL, MySQL and MariaDB sheets. Defer the entire review
//! if even one line falls outside this grammar.
use super::rules::{Violation, classify, creations, filtered};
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
    target_engine: &str,
    schemas: Option<&[String]>,
) -> Option<Vec<Value>> {
    // Go includes the original engine in the durable comment identity.
    let engine = super::projections::review_dialect(target_engine, sql)?;
    // The approved suffix changes only a comment. Keep the full sheet
    // hash while locating findings on the original CREATE statement.
    let sql = if engine == "POSTGRES" {
        match crate::auth::postgres_types::before_comment_reset(sql) {
            Some("") => return Some(Vec::new()),
            Some(prefix) => prefix,
            None => sql,
        }
    } else {
        sql
    };
    let enabled: Vec<Value> = serde_json::from_str(policy).ok()?;
    use super::rules::constraints::{Resolution, mysql_keys, resolve};
    let (mut named_drop, lost_key, replaced) = match resolve(sql, engine, &mut targets, schemas)? {
        Resolution::Unrelated => (None, None, false),
        Resolution::Clean => return Some(Vec::new()),
        Resolution::Finding(v, table) => (Some(v), table, false),
        Resolution::Replaced(v) => (Some(v), None, true),
    };
    let require_key = enabled
        .iter()
        .any(|r| r == "REQUIRE_PRIMARY_KEY" || r.as_i64() == Some(11));
    // Preserve the target/schema pairs before sorting for fingerprints.
    let dropped = if require_key && sql.contains(" DROP COLUMN ") {
        Some(super::rules::constraints::column_loss(
            sql, engine, &targets, schemas?,
        )?)
    } else {
        None
    };
    targets.sort_unstable();
    if targets.is_empty() || targets.windows(2).any(|v| v[0] == v[1]) {
        return None;
    }
    if engine == "POSTGRES" && crate::auth::postgres_types::preview_edits(sql) {
        return Some(Vec::new());
    }
    let mut entries = Vec::<Entry>::new();
    let mut counts = HashMap::new();
    let mut by_rule = HashMap::<_, (usize, Vec<usize>)>::new();
    // DO101 concerns the whole statement. Only PK102 is restricted
    // to databases where the key disappears.
    let finding_targets = |rule: &str| match (&dropped, rule) {
        (Some(drop), "REQUIRE_PRIMARY_KEY") => &drop.affected,
        _ => &targets,
    };
    let mysql = if require_key
        && engine == "MYSQL"
        && (sql.contains(" DROP PRIMARY KEY;") || sql.contains("DROP INDEX `PRIMARY` ON "))
    {
        Some(mysql_keys(sql)?)
    } else {
        None
    };
    let preview = if engine == "POSTGRES" {
        crate::auth::postgres_types::preview_table(sql)
    } else {
        None
    };
    let created = if preview.is_none() && sql.contains("CREATE TABLE ") {
        Some(creations(sql, engine)?)
    } else {
        None
    };
    let mut statements = 0;
    // A quoted preview is one validated statement spanning several lines.
    let lines = preview
        .map(|_| sql)
        .into_iter()
        .chain(sql.lines().take_while(|_| preview.is_none()));
    for (index, line) in lines.enumerate() {
        if line.is_empty() {
            continue;
        }
        statements += 1;
        if statements > 64 {
            return None;
        }
        if index == 1 && (replaced || dropped.as_ref().is_some_and(|drop| drop.replaced)) {
            continue;
        }
        if mysql
            .as_ref()
            .is_some_and(|changes| changes.additions.contains(&index))
        {
            continue;
        }
        let body = if preview.is_some() {
            line.strip_suffix(';').unwrap_or(line)
        } else {
            line.strip_suffix(';')?
        };
        // The validated sheet supplies final key state. Keep the finding
        // anchored to the original CREATE, even when later keys intervene.
        let mut violations = if let Some(v) = named_drop.take() {
            vec![(v, body.len())]
        } else if preview.is_some() || created.is_some() {
            if !require_key {
                continue;
            }
            let table = if let Some(name) = preview {
                format!("public.{name}")
            } else {
                let Some(rest) = body.strip_prefix("CREATE TABLE ") else {
                    continue;
                };
                let (name, _) = rest.split_once(' ')?;
                if created.as_ref()?.get(name)?.primary {
                    continue;
                }
                name.to_owned()
            };
            vec![(
                Violation {
                    rule: "REQUIRE_PRIMARY_KEY",
                    code: "PK101",
                    message: format!("Creates table `{table}` without a primary key."),
                    start: 0,
                },
                body.len(),
            )]
        } else if engine == "MYSQL" && crate::auth::rollouts::mysql_addition(body).is_some() {
            continue;
        } else if engine == "POSTGRES" && body.starts_with("INSERT INTO ") {
            // The claim validates conflict targets and types on every catalog.
            if crate::auth::projections::reports::review_insert(line).is_none() {
                super::projections::upsert(line)?;
            }
            continue;
        } else if engine == "MYSQL" && body.starts_with("INSERT INTO ") {
            crate::auth::rollouts::mysql_write_insert(body)?;
            continue;
        } else if body.contains(" WHERE ") {
            filtered(body, engine)?
        } else {
            vec![(classify(body, engine)?, body.len())]
        };
        // Omni sorts ties by rule. A single removal can produce two
        // independent P1 threads, each with its own policy and fingerprint.
        if require_key
            && let [(v, _)] = violations.as_slice()
            && (v.rule == "DISALLOW_DROP_CONSTRAINT" || dropped.is_some())
        {
            let table = if let Some(drop) = &dropped {
                (!drop.affected.is_empty()).then_some(drop.table.as_str())
            } else if let Some(changes) = &mysql {
                changes.lost.get(&index).copied()
            } else {
                if !replaced && sql.lines().count() != 1 {
                    return None;
                }
                lost_key.as_deref()
            };
            if let Some(table) = table {
                violations.push((Violation {
                    rule: "REQUIRE_PRIMARY_KEY",
                    code: "PK102",
                    message: format!(
                        "Removes the primary key of `{table}`, and the change doesn't add one back."
                    ),
                    start: v.start,
                },body.len()));
            }
        }
        for (v, end) in violations {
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
                    || (dropped.is_some() && v.rule == "DISALLOW_DROP_OBJECT")
                    || (target_engine == "MARIADB"
                        && matches!(
                            v.rule,
                            "DISALLOW_DROP_OBJECT"
                                | "DISALLOW_TRUNCATE"
                                | "DISALLOW_RENAME"
                                | "DISALLOW_DROP_CONSTRAINT"
                        ))
                {
                    continue;
                }
                return None;
            }
            let range = format!("{}-{end}", v.start);
            let fields = [spec, target_engine, v.rule, v.code, body, &range];
            let key = hash_fields(
                fields
                    .into_iter()
                    .chain(finding_targets(v.rule).iter().map(String::as_str)),
            );
            let count = counts.entry(key.clone()).or_insert(0usize);
            *count += 1;
            // The merge threshold counts statements, including when a
            // single WHERE clause contains several NULL comparisons.
            let (distinct, indices) = by_rule.entry(v.rule).or_default();
            if indices.last().is_none_or(|&i| entries[i].line != index + 1) {
                *distinct += 1;
            }
            indices.push(entries.len());
            entries.push(Entry {
                line: index + 1,
                start: body[..v.start].chars().count() + 1,
                end_line: index + body[..end].lines().count(),
                end: body[..end].rsplit('\n').next()?.chars().count() + 1,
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
        let (distinct, indices) = by_rule.get(rule)?;
        let (message, fingerprint, codes) = if *distinct < 3 {
            (
                entry.violation.message.clone(),
                entry.key.clone(),
                vec![entry.violation.code],
            )
        } else {
            if indices[0] != index {
                continue;
            }
            merge(indices.iter().map(|&i| &entries[i]).collect(), *distinct)?
        };
        let priority = if rule == "REQUIRE_IS_NULL" {
            "P0"
        } else {
            "P1"
        };
        results.push(json!({
            "comment":message,
            "statementAnchor":{"specId":spec,"sheetSha256":sha,
                "startPosition":{"line":entry.line,"column":entry.start},
                "endPosition":{"line":entry.end_line,"column":entry.end}},
            "reviewMetadata":{"priority":priority,"targets":finding_targets(rule),"ruleType":rule,
                "codes":codes,"fingerprint":fingerprint},
        }));
    }
    Some(results)
}

struct Entry {
    start: usize,
    line: usize,
    end_line: usize,
    end: usize,
    violation: super::rules::Violation,
    key: String,
}

// The first statement sets the anchor. A reordered group retains its
// identity. Only identical advice is shared below the list.
fn merge(entries: Vec<&Entry>, distinct: usize) -> Option<(String, String, Vec<&'static str>)> {
    use std::fmt::Write;
    let count = entries.len();
    let mut message = format!(
        "{distinct} statements, on lines {} to {}.\n",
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
    fn maria_reviews_explicit_key_changes_and_column_removals_separately() {
        let check = |sql: &str, policy: &str| {
            evaluate(sql, "s", "sha", vec!["db".into()], policy, "MARIADB", None)
        };
        let column = "ALTER TABLE orders DROP COLUMN id;";
        assert!(check(column, "[1,11]").is_none());
        assert_eq!(check(column, "[1,7]").unwrap().len(), 1);
        let drop = "ALTER TABLE orders DROP PRIMARY KEY;";
        let prior = check(drop, "[1,9,11]").unwrap();
        assert_eq!(prior.len(), 2);
        let fixed = format!("{drop}\nALTER TABLE orders ADD PRIMARY KEY (tenant, price);");
        assert_eq!(check(&fixed, "[1,9,11]").unwrap(), prior[..1]);
        assert!(check(&fixed, "[1,11]").unwrap().is_empty());
        for other in [
            "DROP TABLE IF EXISTS orders;",
            "ALTER TABLE orders DROP COLUMN IF EXISTS id;",
            "ALTER TABLE orders RENAME COLUMN id TO next_id, DROP COLUMN price;",
        ] {
            assert!(check(other, "[1,7,10,11]").is_none());
        }
    }

    #[test]
    fn synchronized_primary_key_replacement_retains_only_the_drop() {
        let db = r#"{"schemas":[{"name":"public","tables":[{"name":"orders","columns":[{"name":"id","type":"integer"},{"name":"tenant","type":"uuid"}],"indexes":[{"name":"orders_pkey","primary":true,"unique":true,"isConstraint":true,"expressions":["id"]}]}]}]}"#;
        let check = |sql: &str, policy: &str, other: &str| {
            evaluate(
                sql,
                "s",
                "sha",
                vec!["z".into(), "a".into()],
                policy,
                "POSTGRES",
                Some(&[db.into(), other.into()]),
            )
        };
        let drop = "ALTER TABLE public.orders DROP CONSTRAINT orders_pkey;";
        let add = "ALTER TABLE public.orders ADD CONSTRAINT next_pk PRIMARY KEY (tenant, id);";
        let sql = format!("{drop}\n{add}");
        let prior = check(drop, "[1,9,11]", db).unwrap();
        let now = check(&sql, "[1,9,11]", db).unwrap();
        assert_eq!(prior.len(), 2);
        assert_eq!(now, prior[..1]);
        assert!(check(&sql, "[1,11]", db).unwrap().is_empty());
        assert!(check(&sql, "[1,11]", "{}").is_none());
        assert!(check(&sql, "[1,11]", &db.replace("tenant", "other")).is_none());
        for tail in [
            add.replace("tenant", "id"),
            add.replace("orders", "other"),
            add.replace("tenant", "missing"),
            format!("{add}\n{drop}"),
        ] {
            assert!(check(&format!("{drop}\n{tail}"), "[1,11]", db).is_none());
        }
    }

    #[test]
    fn column_drop_defers_dependencies() {
        let sql = "ALTER TABLE public.orders DROP COLUMN id;";
        let snapshot = json!({"schemas":[{"name":"public","tables":[{"name":"orders",
            "columns":[{"name":"id"},{"name":"tenant"}],
            "indexes":[{"name":"orders_pkey","primary":true,"unique":true,"isConstraint":true,"expressions":["id","tenant"]}]
        }]}]});
        let check = |body: &str, s: &Value| {
            evaluate(
                body,
                "s",
                "sha",
                vec!["app".into()],
                "[1,7,11]",
                "POSTGRES",
                Some(&[s.to_string()]),
            )
        };
        let results = check(sql, &snapshot).unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(results[1]["reviewMetadata"]["codes"], json!(["PK102"]));
        assert!(check(&format!("{sql}\n{sql}"), &snapshot).is_none());
        let mut other = snapshot.clone();
        other["schemas"][0]["tables"][0]["foreignKeys"] = json!([{"name":"fk"}]);
        assert!(check(sql, &other).is_none());
        other = snapshot;
        other["schemas"][0]["views"] = json!([{"name":"dependent"}]);
        assert!(check(sql, &other).is_none());
    }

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
    fn review_typed_additions_requires_the_whole_sheet() {
        let sql = "ALTER TABLE public.reports ALTER COLUMN id TYPE bigint;\nALTER TABLE public.reports ADD COLUMN rate numeric(12,2)";
        let review =
            |s: &str| evaluate(s, "s", "sha", vec!["db".into()], "[1,11]", "POSTGRES", None);
        assert_eq!(review(sql), Some(Vec::new()));
        for bad in [
            format!("{sql};\nDELETE FROM public.reports;"),
            format!("{sql} DEFAULT random()"),
            sql.replace("rate", "id"),
            sql.replace("rate", "select"),
            sql.replace("numeric(12,2)", "numeric(12,2) PRIMARY KEY"),
        ] {
            assert!(review(&bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn typed_preview_anchors_the_whole_statement() {
        let sql = "CREATE TABLE \"public\".\"reports\" (\n    \"id\" integer NOT NULL,\n    \"price\" numeric(12,2)\n)";
        let review =
            |s: &str| evaluate(s, "s", "sha", vec!["db".into()], "[1,11]", "POSTGRES", None);
        let findings = review(sql).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0]["statementAnchor"]["endPosition"],
            json!({"line":4,"column":2})
        );
        assert_eq!(review(&format!("{sql};")).unwrap(), findings);
        assert!(review(&format!("{sql};\nSELECT 1;")).is_none());
        assert!(review(&sql.replace("price", "id")).is_none());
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
        assert!(check(&inline.replace("UUID", "TEXT")).unwrap().is_empty());
        assert!(check(&inline.replace("UUID", "TEXT[]")).is_none());
        assert!(
            check(&format!(
                "{missing}\nALTER TABLE public.events ADD PRIMARY KEY (payload);"
            ))
            .unwrap()
            .is_empty()
        );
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
            format!("{missing}\nALTER TABLE public.events ADD PRIMARY KEY (payload, payload);"),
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
            "DELETE FROM public.t WHERE id = NULL OR x IN (SELECT x FROM public.t);",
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
    fn negated_postgres_predicates_keep_null_comparison_offsets() {
        let prefix = "DELETE FROM public.t WHERE NOT (active = TRUE OR NOT ";
        let sql = format!("{prefix}id = NULL)");
        let found = super::filtered(&sql, "POSTGRES").unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(&sql[found[0].0.start..found[0].1], "id = NULL");
        for tail in [
            "NOT",
            "NOT NOT x = 1",
            "NOT (x = 1 OR )",
            "NOT (x = 1 OR y = NULL",
        ] {
            assert!(
                super::filtered(&format!("DELETE FROM public.t WHERE {tail}"), "POSTGRES")
                    .is_none()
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
    fn compound_predicates_keep_ranges_and_merge_by_distinct_statement() {
        let run = |sql: &str| {
            evaluate(
                sql,
                "s",
                "sha",
                vec!["db".into()],
                "[1,5,6]",
                "POSTGRES",
                None,
            )
        };
        let first = "UPDATE public.t SET note='café AND x = NULL' WHERE (id = NULL OR note != NULL) AND NULL <> amount;";
        let findings = run(first).unwrap();
        assert_eq!(findings.len(), 3);
        for (item, expr) in findings
            .iter()
            .zip(["id = NULL", "note != NULL", "NULL <> amount"])
        {
            let start = first[..first.find(expr).unwrap()].chars().count() + 1;
            let anchor = &item["statementAnchor"];
            assert_eq!(anchor["startPosition"]["column"], start);
            assert_eq!(anchor["endPosition"]["column"], start + expr.len());
            assert!(item["comment"].as_str().unwrap().contains(expr));
        }
        let second = "DELETE FROM public.t WHERE id IN (2, 3) AND amount = NULL;";
        let third = "SELECT * FROM public.t WHERE note IS NOT DISTINCT FROM 'x OR y' OR a = NULL;";
        assert_eq!(run(&format!("{first}\n{second}")).unwrap().len(), 4);
        let merged = run(&format!("{first}\n{second}\n\n{third}")).unwrap();
        assert_eq!(merged.len(), 1);
        let text = merged[0]["comment"].as_str().unwrap();
        assert!(text.starts_with("3 statements, on lines 1 to 4."));
        assert_eq!(text.matches("- Line ").count(), 5);
        let reordered = run(&format!("{third}\n{first}\n{second}")).unwrap();
        assert_eq!(merged[0]["reviewMetadata"], reordered[0]["reviewMetadata"]);
    }

    #[test]
    fn compound_conditions_require_complete_terms() {
        let run = |expr: &str| {
            evaluate(
                &format!("DELETE FROM public.t WHERE {expr};"),
                "s",
                "sha",
                vec!["db".into()],
                "[5,6]",
                "POSTGRES",
                None,
            )
        };
        assert!(
            run(
                "(a BETWEEN 2 AND 4 OR b NOT IN (1, -2)) AND c IS NOT UNKNOWN AND d LIKE 'a AND b'"
            )
            .unwrap()
            .is_empty()
        );
        for expr in [
            "id = NULL AND",
            "(id = NULL OR x = 1",
            "id = NULL OR x = 1)",
            "((a = NULL OR b = 1) AND c = 2))",
            "a = NULL AND b IN ()",
            "id = NULL AND x = f()",
            "x LIKE 'a' OR select = NULL",
            "x = NULL; DELETE FROM public.t",
            "x = 2 OR a = NULL --",
            "x = 1 OR x = NULL AND x = 4 trailing",
        ] {
            assert!(run(expr).is_none(), "{expr}");
        }
        assert!(run(&["id = 1"; 65].join(" OR ")).is_none());
        assert!(run(&["id = 1"; 64].join(" OR ")).unwrap().is_empty());
        let sql = "DELETE FROM t WHERE a=NULL OR b=1 AND NULL<>c";
        let found = super::filtered(sql, "MYSQL").unwrap();
        assert_eq!(
            found
                .iter()
                .map(|(v, end)| &sql[v.start..*end])
                .collect::<Vec<_>>(),
            ["a=NULL", "NULL<>c"]
        );
        for invalid in [
            "a=NULL OR",
            "a=1 AND select=2",
            "a=1 OR x IN (SELECT x FROM t)",
        ] {
            assert!(super::filtered(&format!("DELETE FROM t WHERE {invalid}"), "MYSQL").is_none());
        }
    }

    #[test]
    fn nested_conditions_keep_offsets_and_validate_the_whole_filter() {
        let sql =
            "DELETE FROM t WHERE NOT ((id IN (1,-2) XOR NOT x=NULL) OR (NULL!=y AND z<=>NULL))";
        let found = super::filtered(sql, "MYSQL").unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!(&sql[found[0].0.start..found[0].1], "x=NULL");
        assert_eq!(&sql[found[1].0.start..found[1].1], "NULL!=y");
        let check = |expr: &str, engine: &str| {
            let table = if engine == "MYSQL" { "t" } else { "public.t" };
            super::filtered(&format!("DELETE FROM {table} WHERE {expr}"), engine)
        };
        for expr in ["x <=> NULL", "NULL <=> x", "x = 1 XOR y = 2"] {
            assert!(check(expr, "MYSQL").unwrap().is_empty());
            assert!(check(expr, "POSTGRES").is_none());
        }
        for expr in [
            "id=NULL AND ()",
            "id=NULL OR (b=1",
            "id=NULL)",
            "id=NULL OR x IN (1,)",
            "NOT NOT id=1",
            "select<=>NULL",
            "NULL<=>select",
            "x<=>NULL OR id ILIKE 'x'",
        ] {
            assert!(check(expr, "MYSQL").is_none(), "{expr}");
        }
        for depth in [16, 17] {
            let expr = format!(
                "{}id = NULL OR x = 1{}",
                "(".repeat(depth),
                ")".repeat(depth)
            );
            for engine in ["MYSQL", "POSTGRES"] {
                assert_eq!(check(&expr, engine).is_some(), depth == 16);
            }
        }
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
