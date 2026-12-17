use super::{
    filter::{contains_pattern, parse_filter},
    metadata_json,
    request::Parameters,
};
use bytebase_cel::{BinaryOp as Op, Expr};
use std::sync::LazyLock;

#[derive(Default)]
pub(crate) struct Filter {
    statuses: Vec<String>,
    kinds: Vec<String>,
    labels: Vec<String>,
    risk: Vec<String>,
    approval: Option<String>,
    since: Option<String>,
    until: Option<String>,
    pub roles: Option<Vec<(String, String)>>,
    pub creator: Option<String>,
    pub current_approver: Option<String>,
}

impl Filter {
    pub fn parse(input: &str) -> Result<Self, String> {
        let mut f = Self::default();
        if !input.is_empty() {
            parse_filter(input, |e| {
                f.visit(e, 0)
                    .map_err(|s| format!("failed to parse filter: {s}"))
            })?
        }
        Ok(f)
    }

    fn visit(&mut self, e: &Expr, depth: u32) -> Result<(), String> {
        if depth > 128 {
            return Err("filter too complex".into());
        }
        let Expr::Binary { op, left, right } = e else {
            return Err("unexpected expr kind 5".into());
        };
        if *op == Op::And {
            self.visit(&left.node, depth + 1)?;
            return self.visit(&right.node, depth + 1);
        }
        let (key, value) = match (&left.node, &right.node) {
            (Expr::Ident(k), v) | (v, Expr::Ident(k)) => (k.as_str(), v),
            _ => return Err("expected a filter variable".into()),
        };
        let list = match (op, value) {
            (Op::In, Expr::List(v)) => v.iter().map(|x| &x.expr.node).collect(),
            (Op::In, Expr::String(s)) => {
                return Err(format!(
                    "invalid_argument: invalid list value {s:?} for {key}"
                ));
            }
            (Op::Eq | Op::Le | Op::Ge, _) => vec![value],
            (other, _) => {
                return Err(format!(
                    "invalid_argument: unsupported function {:?}",
                    match other {
                        Op::Ne => "_!=_",
                        Op::Or => "_||_",
                        Op::Lt => "_<_",
                        Op::Gt => "_>_",
                        _ => "unknown",
                    }
                ));
            }
        };
        if list.is_empty() {
            return Err(format!(
                "invalid_argument: empty list value for filter {key}"
            ));
        }
        if key == "type" {
            self.kinds.clear()
        }
        for value in list {
            let Expr::String(v) = value else {
                return Err("filter literals should be string".into());
            };
            if matches!(op, Op::Ge | Op::Le) {
                if key != "create_time" {
                    return Err(r#"">=" and "<=" are only supported for "create_time""#.into());
                }
                metadata_json::decode(
                    "google.protobuf.Timestamp",
                    &serde_json::json!(v).to_string(),
                )
                .map_err(|e| format!("failed to parse time {v}, error: {e}"))?;
                if *op == Op::Ge {
                    self.since = Some(v.clone())
                } else {
                    self.until = Some(v.clone())
                }
                continue;
            }
            match key {
                "status" => {
                    if !matches!(v.as_str(), "OPEN" | "DONE" | "CANCELED") {
                        return Err("invalid_argument: failed to convert to issue status, err: invalid issue status ISSUE_STATUS_UNSPECIFIED".into());
                    }
                    self.statuses.push(v.clone());
                }
                "type" => {
                    if !matches!(
                        v.as_str(),
                        "DATABASE_CHANGE" | "ROLE_GRANT" | "ACCESS_GRANT"
                    ) {
                        return Err("invalid_argument: failed to convert to issue type, err: invalid issue type TYPE_UNSPECIFIED".into());
                    }
                    self.kinds.push(v.clone());
                }
                "labels" => self.labels.push(v.clone()),
                "risk_level" if *op == Op::In => {
                    if !matches!(v.as_str(), "LOW" | "MODERATE" | "HIGH") {
                        return Err("invalid_argument: failed to convert to risk level, err: invalid risk level 0".into());
                    }
                    self.risk.push(v.clone())
                }
                "approval_status" if *op == Op::Eq => {
                    if !matches!(
                        v.as_str(),
                        "CHECKING"
                            | "SKIPPED"
                            | "PENDING"
                            | "APPROVED"
                            | "REJECTED"
                            | "APPROVAL_STATUS_UNSPECIFIED"
                    ) {
                        return Err(format!("invalid_argument: invalid approval_status {v:?}"));
                    }
                    self.approval = Some(v.clone())
                }
                "creator" if *op == Op::Eq => self.creator = Some(v.clone()),
                "current_approver" if *op == Op::Eq => self.current_approver = Some(v.clone()),
                _ => {
                    return Err(format!(
                        "invalid_argument: unsupport variable {key:?} with {} operator",
                        if *op == Op::Eq { "_==_" } else { "@in" }
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn query(self, query: &str, order: &str, args: &mut Parameters) -> Result<String, String> {
        let mut clauses=vec!["p.workspace=$1 AND i.project=ANY($2) AND COALESCE(i.payload->>'draft','false')='false'".to_string()];
        for (col, values) in [
            ("i.type", self.kinds),
            ("i.status", self.statuses),
            ("i.payload->>'riskLevel'", self.risk),
        ] {
            if !values.is_empty() {
                args.push(Box::new(values));
                clauses.push(format!("{col}=ANY(${})", args.len()))
            }
        }
        if !self.labels.is_empty() {
            args.push(Box::new(self.labels));
            clauses.push(format!("i.payload->'labels' ?& ${}::text[]", args.len()))
        }
        if let Some(v) = self.approval {
            args.push(Box::new(v));
            clauses.push(format!("({APPROVAL})=${}", args.len()))
        }
        if let Some(pairs) = self.roles {
            let (projects, roles): (Vec<_>, Vec<_>) = pairs.into_iter().unzip();
            args.push(Box::new(projects));
            args.push(Box::new(roles));
            clauses.push(format!("EXISTS(SELECT 1 FROM unnest(${}::text[],${}::text[]) a(project,role)
                WHERE a.project=i.project AND a.role=i.payload#>'{{approval,approvalTemplate,flow,roles}}'->>COALESCE(jsonb_array_length(i.payload#>'{{approval,approvers}}'),0))",args.len()-1,args.len()));
        }
        if let Some(v) = self.creator {
            args.push(Box::new(v.strip_prefix("users/").unwrap_or(&v).to_string()));
            clauses.push(format!("i.creator=${}", args.len()))
        }
        for (op, time) in [(">=", self.since), ("<=", self.until)] {
            if let Some(v) = time {
                args.push(Box::new(v));
                clauses.push(format!(
                    "i.created_at{op}${}::text::timestamptz",
                    args.len()
                ))
            }
        }
        let mut keys = Vec::new();
        static KEY: LazyLock<regex::Regex> =
            LazyLock::new(|| regex::Regex::new(r"(?-u)(\w+)\s*(asc|desc)?").unwrap());
        for cap in KEY.captures_iter(order) {
            let col = match &cap[1] {
                "create_time" => "i.created_at",
                "update_time" => "i.updated_at",
                k => return Err(format!("invalid order key {k:?}")),
            };
            let dir = if cap.get(2).is_some_and(|v| v.as_str() == "desc") {
                "DESC"
            } else {
                "ASC"
            };
            keys.push(format!("{col} {dir}"))
        }
        if !query.is_empty() {
            args.push(Box::new(contains_pattern(query)));
            let mut pattern = format!("i.name ILIKE ${}", args.len());
            let terms = query
                .to_lowercase()
                .split(|c: char| !c.is_alphanumeric())
                .filter(|s| !s.is_empty())
                .map(|s| format!("{s}:*"))
                .collect::<Vec<_>>();
            if !terms.is_empty() {
                args.push(Box::new(terms.join("|")));
                let ts = format!("${}::text::tsquery", args.len());
                pattern = format!("({pattern} OR i.ts_vector @@ {ts})");
                keys = vec![format!("ts_rank(i.ts_vector,{ts}) DESC")];
            }
            clauses.push(pattern)
        }
        keys.push("i.id DESC,i.project DESC".into());
        Ok(format!(
            "{} ORDER BY {} LIMIT $3::int OFFSET $4::int",
            clauses.join(" AND "),
            keys.join(",")
        ))
    }
}

const APPROVAL: &str = r#"
 CASE WHEN NOT COALESCE((i.payload#>>'{approval,approvalFindingDone}')::boolean,false) THEN 'CHECKING'
 WHEN i.payload#>'{approval,approvalTemplate}' IS NULL THEN 'SKIPPED'
 WHEN COALESCE(jsonb_array_length(i.payload#>'{approval,approvers}'),0)=0 THEN 'PENDING'
 WHEN i.payload#>'{approval,approvers}' @> '[{"status":"REJECTED"}]' THEN 'REJECTED'
 WHEN jsonb_array_length(i.payload#>'{approval,approvers}')>=COALESCE(jsonb_array_length(i.payload#>'{approval,approvalTemplate,flow,roles}'),0)
 AND NOT EXISTS(SELECT 1 FROM jsonb_array_elements(i.payload#>'{approval,approvers}') a WHERE a->>'status' IS DISTINCT FROM 'APPROVED') THEN 'APPROVED'
 ELSE 'PENDING' END"#;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn empty_scope_and_filters_are_applied_before_paging() {
        let f = Filter::parse(r#"labels in ["dev","a'b"] && status == "OPEN""#).unwrap();
        let mut args: Parameters = vec![
            Box::new("ws".to_owned()),
            Box::new(Vec::<String>::new()),
            Box::new(3i32),
            Box::new(0i32),
        ];
        let clause = f.query("", "update_time desc", &mut args).unwrap();
        assert!(clause.contains("i.project=ANY($2)"));
        assert!(clause.contains("?& $6::text[]"));
        assert!(!clause.contains("a'b"));
        assert!(
            clause.ends_with(
                "i.updated_at DESC,i.id DESC,i.project DESC LIMIT $3::int OFFSET $4::int"
            )
        );
    }
}
