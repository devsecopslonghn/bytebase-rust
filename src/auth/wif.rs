//! Workload identity restrictions for claims from a verified issuer.
use serde_json::Value;

pub fn validate_audience(audience: &[String], allowed: &[String]) -> bool {
    allowed
        .iter()
        .any(|a| !a.trim().is_empty() && audience.contains(a))
}

/// Recheck persisted patterns, including those written before the owner rule.
pub fn validate_subject_pattern(pattern: &str) -> Result<(), String> {
    if pattern.trim().is_empty() {
        return Err("subject_pattern is required".into());
    }
    let Some(prefix) = pattern.strip_suffix('*') else {
        return Ok(());
    };
    if prefix.is_empty() {
        return Err(r#"subject pattern "*" matches every subject from this issuer"#.into());
    }
    if !prefix.contains('/')
        && ["repo:", "project_path:"]
            .iter()
            .any(|marker| pattern.starts_with(marker) || marker.starts_with(prefix))
    {
        return Err(format!(
            r#"subject pattern {pattern:?} matches every subject from this issuer; name an owner, as in "repo:my-org/*" or "project_path:my-group/*""#
        ));
    }
    Ok(())
}

fn matches_text(text: &str, pattern: &str) -> bool {
    pattern
        .strip_suffix('*')
        .map_or(text == pattern, |p| text.starts_with(p))
}

fn name_and_id(part: &str) -> Option<(&str, Option<&str>)> {
    let (name, id) = match part.split_once('@') {
        Some((name, id)) if !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()) => {
            (name, Some(id))
        }
        Some(_) => return None,
        None => (part, None),
    };
    (!name.is_empty() && !name.contains(['*', ':', '/'])).then_some((name, id))
}

fn claim(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.as_f64().map(|v| v.to_string()).unwrap_or_default(),
        _ => String::new(),
    }
}

// GitHub can put immutable IDs in sub while the configured pattern uses names,
// or vice versa. Keep the ref/environment constraint on the original subject.
fn github_matches(subject: &str, pattern: &str, payload: &Value) -> Option<bool> {
    let (owner, tail) = pattern.strip_prefix("repo:")?.split_once('/')?;
    let (owner, owner_id) = name_and_id(owner)?;
    if claim(&payload["repository_owner"]) != owner
        || owner_id.is_some_and(|id| claim(&payload["repository_owner_id"]) != id)
    {
        return Some(false);
    }
    if tail == "*" {
        return Some(true);
    }
    let (repo, constraint) = tail.split_once(':')?;
    let (repo, repo_id) = name_and_id(repo)?;
    if claim(&payload["repository"]) != format!("{owner}/{repo}")
        || repo_id.is_some_and(|id| claim(&payload["repository_id"]) != id)
    {
        return Some(false);
    }
    let (_, repo_ref) = subject.strip_prefix("repo:")?.split_once('/')?;
    let (_, actual) = repo_ref.split_once(':')?;
    Some(matches_text(actual, constraint))
}

pub fn match_subject(subject: &str, pattern: &str, payload: &Value) -> bool {
    validate_subject_pattern(pattern).is_ok()
        && (matches_text(subject, pattern)
            || github_matches(subject, pattern, payload).unwrap_or(false))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn github_repository_and_ref_must_both_match() {
        let claims = json!({"repository_owner":"org","repository_owner_id":10,"repository":"org/api","repository_id":"20"});
        let pattern = "repo:org@10/api@20:ref:main";
        assert!(match_subject("repo:org/api:ref:main", pattern, &claims));
        assert!(!match_subject("repo:org/api:ref:other", pattern, &claims));
        assert!(!match_subject(
            "repo:org/api:ref:main",
            pattern,
            &json!({"repository_id":20})
        ));
    }

    #[test]
    fn legacy_broad_patterns_cannot_match() {
        for pattern in ["*", "r*", "repo:org*", "project_path:*", "project*"] {
            assert!(!match_subject(pattern, pattern, &Value::Null));
        }
        assert!(match_subject(
            "project_path:g/p:ref:main",
            "project_path:g/*",
            &Value::Null
        ));
    }
}
