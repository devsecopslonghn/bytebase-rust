//! CEL subset for database and instance listings. Values and label keys use SQL parameters.
use super::{
    filter::{contains_pattern, kind, parse_filter, variable},
    request::Parameters,
};
use crate::auth::wire::bytebase::v1::Engine;
use buffa::Enumeration;
use bytebase_cel::{BinaryOp as Op, Expr, UnaryOp};

pub(crate) fn order(input: &str) -> Result<String, String> {
    order_for(input, false)
}
pub(crate) fn instance_order(input: &str) -> Result<String, String> {
    order_for(input, true)
}
fn order_for(input: &str, instances: bool) -> Result<String, String> {
    let mut parts = Vec::new();
    let mut rest = input;
    let separator = |c: char| !c.is_ascii_alphanumeric() && c != '_';
    loop {
        rest = rest.trim_start_matches(separator);
        if rest.is_empty() {
            break;
        }
        let end = rest.find(separator).unwrap_or(rest.len());
        let key = &rest[..end];
        let column = match (instances, key) {
            (true, "environment") => "i.environment",
            (true, "title") => "i.metadata->>'title'",
            (false, "instance") => "d.instance",
            (false, "project") => "d.project",
            (false, "name") => "d.name",
            _ => return Err(format!("invalid order key {key:?}")),
        };
        rest = rest[end..].trim_start_matches([' ', '\t', '\r', '\n', '\x0c']);
        let direction = if let Some(tail) = rest.strip_prefix("desc") {
            rest = tail;
            "DESC"
        } else {
            rest = rest.strip_prefix("asc").unwrap_or(rest);
            "ASC"
        };
        parts.push(format!("{column} {direction}"));
    }
    if instances {
        parts.push("i.resource_id ASC".into());
        return Ok(parts.join(", "));
    }
    if parts.is_empty() {
        parts.push("d.project ASC".into())
    }
    parts.push("d.instance ASC, d.name ASC".into());
    Ok(parts.join(", "))
}

#[derive(Default)]
pub(crate) struct Filter {
    pub args: Parameters,
    pub requires_schema: bool,
    instances: bool,
    owner: Option<String>,
    pub predicate: String,
}

impl Filter {
    pub fn parse(input: &str) -> Result<Self, String> {
        let mut filter = Self::default();
        filter.predicate = if input.is_empty() {
            "TRUE".into()
        } else {
            parse_filter(input, |e| filter.sql(e, 0))?
        };
        Ok(filter)
    }
    pub fn instances(input: &str, owner: Option<&str>) -> Result<Self, String> {
        let mut filter = Self {
            instances: true,
            owner: owner.map(str::to_owned),
            ..Default::default()
        };
        filter.predicate = if input.is_empty() {
            "TRUE".into()
        } else {
            parse_filter(input, |e| filter.sql(e, 0))?
        };
        Ok(filter)
    }
    fn instance_comparison(&mut self, key: &str, value: &Expr) -> Result<String, String> {
        let Expr::String(v) = value else {
            return Err(format!("invalid {key} filter"));
        };
        match key {
            "name" => Ok(format!("i.metadata->>'title' = {}", self.bind(v.clone()))),
            "resource_id" => Ok(format!("i.resource_id = {}", self.bind(v.clone()))),
            "state" => match v.as_str() {
                "DELETED" => Ok("i.deleted".into()),
                "ACTIVE" | "STATE_UNSPECIFIED" => Ok("NOT i.deleted".into()),
                _ => Err(format!("invalid state filter {v:?}")),
            },
            "environment" if v.is_empty() => Ok("i.environment IS NULL".into()),
            "environment" | "project" => {
                let id = v
                    .strip_prefix(&format!("{key}s/"))
                    .filter(|s| !s.is_empty() && !s.contains('/'))
                    .ok_or_else(|| format!("invalid {key} filter {v:?}"))?;
                let param = self.bind(id.to_owned());
                if key == "environment" {
                    return Ok(format!("i.environment = {param}"));
                }
                if let Some(owner) = &self.owner
                    && owner != id
                {
                    return Err(format!(
                        "project filter {v:?} does not match parent \"projects/{owner}\""
                    ));
                }
                Ok(format!(
                    "(i.project={param} OR EXISTS(SELECT 1 FROM db d WHERE d.instance=i.resource_id AND d.project={param}))"
                ))
            }
            "host" | "port" => Ok(format!(
                "i.metadata->'dataSources' @> jsonb_build_array(jsonb_build_object('{key}', {}::text))",
                self.bind(v.clone())
            )),
            _ => Err(format!("unsupport variable {key:?}")),
        }
    }
    pub fn bind<T: tokio_postgres::types::ToSql + Send + Sync + 'static>(
        &mut self,
        v: T,
    ) -> String {
        self.args.push(Box::new(v));
        format!("${}", self.args.len())
    }
    fn table(&mut self, cmp: &str) -> String {
        self.requires_schema = true;
        format!(
            "EXISTS (SELECT 1 FROM json_array_elements(ds.metadata->'schemas') s, json_array_elements(s->'tables') t WHERE t->>'name' {cmp})"
        )
    }
    fn compare(&mut self, key: &str, value: &Expr) -> Result<String, String> {
        if self.instances && key != "engine" && !key.starts_with("labels.") {
            return self.instance_comparison(key, value);
        }
        if key == "exclude_unassigned" {
            return Ok(if matches!(value, Expr::Bool(true)) {
                "d.project NOT IN ('default','default-' || i.workspace)"
            } else {
                "TRUE"
            }
            .into());
        }
        if key == "engine" || key.starts_with("labels.") {
            let engine = key == "engine";
            let values = match value {
                Expr::List(items) => items.iter().map(|item| &item.expr.node).collect(),
                _ => vec![value],
            };
            let mut list = Vec::new();
            for item in values {
                let Expr::String(v) = item else {
                    return Err(format!("label value must be string, got {}", kind(item)));
                };
                if engine && Engine::from_proto_name(v).is_none() {
                    return Err(format!("invalid engine filter {v:?}"));
                }
                list.push(v.clone());
            }
            if list.is_empty() {
                return Err(if engine && self.instances {
                    r#"empty value [] for "engine" operator"#
                } else if engine {
                    "empty engine filter"
                } else {
                    "empty label filter"
                }
                .into());
            }
            let field = if engine {
                "i.metadata->>'engine'".into()
            } else {
                format!(
                    "{}.metadata->'labels'->>{}::text",
                    if self.instances { "i" } else { "d" },
                    self.bind(key[7..].to_string())
                )
            };
            return Ok(format!("{field} = ANY({})", self.bind(list)));
        }
        let Expr::String(v) = value else {
            return Err(format!("invalid {key} filter"));
        };
        let invalid = || format!("invalid {key} filter {v:?}");
        let path: Vec<_> = v.split('/').collect();
        match (key, path.as_slice()) {
            ("name", _) => Ok(format!("d.name = {}", self.bind(v.clone()))),
            ("table", _) => {
                let p = self.bind(v.clone());
                Ok(self.table(&format!("= {p}")))
            }
            ("project", ["projects", id]) => {
                Ok(format!("d.project = {}", self.bind(id.to_string())))
            }
            ("instance", ["instances", id]) => Ok(format!(
                "d.instance = {} AND i.project IS NULL",
                self.bind(id.to_string())
            )),
            ("instance", ["projects", p, "instances", id]) => Ok(format!(
                "d.instance = {} AND i.project = {}",
                self.bind(id.to_string()),
                self.bind(p.to_string())
            )),
            ("environment", [""]) => Ok("d.environment IS NULL AND i.environment IS NULL".into()),
            ("environment", ["environments", id]) => Ok(format!(
                "COALESCE(d.environment,i.environment) = {}",
                self.bind(id.to_string())
            )),
            ("environment" | "project" | "instance", _) => Err(invalid()),
            _ => Err(format!("unsupport variable {key:?}")),
        }
    }
    fn sql(&mut self, e: &Expr, depth: u16) -> Result<String, String> {
        if depth > 256 {
            return Err("invalid filter expression".into());
        }
        match e {
            Expr::Binary { op, left, right } => match op {
                Op::And | Op::Or => {
                    let join = if *op == Op::And { "AND" } else { "OR" };
                    Ok(format!(
                        "(({}) {join} ({}))",
                        self.sql(&left.node, depth + 1)?,
                        self.sql(&right.node, depth + 1)?
                    ))
                }
                Op::Eq | Op::In => {
                    let (key, val) = if let Some(k) = variable(&left.node) {
                        (k, &right.node)
                    } else {
                        (variable(&right.node).unwrap_or_default(), &left.node)
                    };
                    if *op == Op::In && key != "engine" && !key.starts_with("labels.") {
                        return Err(format!("unsupport variable {key:?}"));
                    }
                    self.compare(&key, val)
                }
                Op::Ne => Err("unexpected function _!=_".into()),
                _ => Err("invalid filter expression".into()),
            },
            Expr::Unary {
                op: UnaryOp::Not,
                expr,
            } => Ok(format!("NOT ({})", self.sql(&expr.node, depth + 1)?)),
            Expr::Call { expr, args } => {
                let Expr::Member { expr, field, .. } = &expr.node else {
                    return Err("invalid filter expression".into());
                };
                if field != "contains" {
                    return Err(format!("unexpected function {field}"));
                }
                let key = variable(&expr.node).unwrap_or_default();
                let [arg] = args.as_slice() else {
                    return Err(format!("invalid args for {key:?}"));
                };
                let Expr::String(v) = &arg.node else {
                    return Err(format!(
                        "expect string, got {}, hint: filter literals should be string",
                        kind(&arg.node)
                    ));
                };
                let cmp = format!("LIKE {} ESCAPE '\\'", self.bind(contains_pattern(v)));
                if self.instances {
                    if v.is_empty() {
                        return Err(format!("empty value for {key:?}"));
                    }
                    return match key.as_str() {
                        "name" => Ok(format!("LOWER(i.metadata->>'title') {cmp}")),
                        "resource_id" => Ok(format!("LOWER(i.resource_id) {cmp}")),
                        "host" | "port" => Ok(format!(
                            "EXISTS (SELECT 1 FROM jsonb_array_elements(i.metadata->'dataSources') ds WHERE ds->>'{key}' {cmp})"
                        )),
                        _ => Err(format!("unsupport variable {key:?}")),
                    };
                }
                match key.as_str() {
                    "table" => Ok(self.table(&cmp)),
                    "name" => Ok(format!("LOWER(d.name) {cmp}")),
                    _ => Err(format!(
                        r#"only "name" or "table" support "contains" operator, but found {key:?}"#
                    )),
                }
            }
            Expr::Ident(_) => Err("unexpected expr kind 3".into()),
            _ => Err("unexpected expr kind 5".into()),
        }
    }
}

#[derive(Default)]
pub(crate) struct MetadataFilter {
    pub schema: Option<String>,
    table: Option<(String, bool)>,
}
impl MetadataFilter {
    pub fn parse(input: &str) -> Result<Self, String> {
        let mut result = Self::default();
        if !input.is_empty() {
            parse_filter(input, |e| {
                result.visit(e, 0)?;
                Ok(String::new())
            })?;
        }
        Ok(result)
    }
    pub fn accepts(&self, name: &str) -> bool {
        match &self.table {
            None => true,
            Some((s, false)) => name == s,
            Some((s, true)) => name.to_lowercase().contains(s),
        }
    }
    fn visit(&mut self, e: &Expr, depth: u16) -> Result<(), String> {
        if depth > 256 {
            return Err("invalid filter expression".into());
        }
        match e {
            Expr::Binary {
                op: Op::And,
                left,
                right,
            } => {
                self.visit(&left.node, depth + 1)?;
                self.visit(&right.node, depth + 1)
            }
            Expr::Binary {
                op: Op::Eq,
                left,
                right,
            } => {
                let (key, value) = if let Some(k) = variable(&left.node) {
                    (k, &right.node)
                } else {
                    (variable(&right.node).unwrap_or_default(), &left.node)
                };
                let Expr::String(s) = value else {
                    return Err(format!(
                        "unexpected string but found {}",
                        super::changelog_filter::quoted(value)
                    ));
                };
                match key.as_str() {
                    "schema" => self.schema = Some(s.to_lowercase()),
                    "table" => self.table = Some((s.to_lowercase(), false)),
                    _ => return Err(format!("unsupport variable {key}")),
                }
                Ok(())
            }
            Expr::Call { expr, args } => {
                let Expr::Member { expr, field, .. } = &expr.node else {
                    return Err("invalid filter expression".into());
                };
                if field != "contains" {
                    return Err(format!("unexpected function {field}"));
                }
                let key = variable(&expr.node).unwrap_or_default();
                if key != "table" {
                    return Err(format!("unsupport variable {key}"));
                }
                let [arg] = args.as_slice() else {
                    return Err(format!("invalid args for {key:?}"));
                };
                let Expr::String(s) = &arg.node else {
                    return Err(format!(
                        "expect string, got {}, hint: filter literals should be string",
                        kind(&arg.node)
                    ));
                };
                self.table = Some((s.to_lowercase(), true));
                Ok(())
            }
            Expr::Binary { op: Op::Ne, .. } => Err("unexpected function _!=_".into()),
            Expr::Binary { op: Op::Or, .. } => Err("unexpected function _||_".into()),
            Expr::Ident(_) => Err("unexpected expr kind 3".into()),
            _ => Err("unexpected expr kind 5".into()),
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_tie_breaks() {
        assert_eq!(
            order("name desc, project").unwrap(),
            "d.name DESC, d.project ASC, d.instance ASC, d.name ASC"
        );
        assert!(order("name, metadata").is_err());
    }

    #[test]
    fn values_and_label_keys_are_bound() {
        let filter =
            Filter::parse(r#"labels["a'b"] in ["x","y"] && table.contains("a_b%")"#).unwrap();
        assert!(filter.requires_schema);
        assert_eq!(filter.args.len(), 3);
        assert!(!filter.predicate.contains("a'b"));
        assert!(!filter.predicate.contains("a_b%"));
    }
}
