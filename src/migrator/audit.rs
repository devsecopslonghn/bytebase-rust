//! Migrate historical users/{id} audit references before the 3.13.21 SQL.
use super::{Client, Result};
use std::collections::HashMap;

fn email_reference<'a>(original: &'a str, users: &'a HashMap<i32, String>) -> &'a str {
    original
        .strip_prefix("users/")
        .and_then(|raw| raw.parse::<i32>().ok())
        .and_then(|id| users.get(&id))
        .map_or(original, String::as_str)
}

pub(super) async fn migrate(db: &mut Client) -> Result<()> {
    let users: HashMap<i32, String> = db
        .query(
            "SELECT id,email FROM principal WHERE email IS NOT NULL",
            &[],
        )
        .await?
        .into_iter()
        .map(|row| (row.get(0), format!("users/{}", row.get::<_, &str>(1))))
        .collect();
    let mut last = 0_i64;
    loop {
        let tx = db.transaction().await?;
        let rows = tx
            .query(
                "SELECT id,payload->>'user' FROM audit_log
            WHERE id>$1 AND payload->>'user' LIKE 'users/%'
              AND payload->>'user' NOT LIKE 'users/%@%'
            ORDER BY id LIMIT 10000",
                &[&last],
            )
            .await?;
        if rows.is_empty() {
            tx.commit().await?;
            return Ok(());
        }
        let mut ids = Vec::with_capacity(rows.len());
        let mut values = Vec::with_capacity(rows.len());
        for row in &rows {
            last = row.get(0);
            ids.push(last);
            values.push(email_reference(row.get(1), &users));
        }
        // Update even unmapped values, as the Go bulk write does. Advance
        // over them using the greatest scanned ID after the batch commits.
        tx.execute(
            "UPDATE audit_log a SET payload=jsonb_set(a.payload,'{user}',to_jsonb(v.reference))
            FROM unnest($1::bigint[],$2::text[]) v(id,reference) WHERE a.id=v.id",
            &[&ids, &values],
        )
        .await?;
        tx.commit().await?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserve_unresolved_audit_references() {
        let users = HashMap::from([(9, "users/nine@example.com".to_owned())]);
        for s in ["users/9", "users/009", "users/+9"] {
            assert_eq!(email_reference(s, &users), "users/nine@example.com");
        }
        for s in [
            "users/0",
            "users/ 9",
            "users/9@example.com",
            "users/2147483648",
            "serviceAccounts/9",
            "users/9/",
        ] {
            assert_eq!(email_reference(s, &users), s);
        }
    }
}
