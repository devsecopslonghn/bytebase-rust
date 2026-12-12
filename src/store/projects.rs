//! Workspace-scoped project metadata. Authorization belongs to the calling service.
use super::{
    metadata_json,
    pagination::Page,
    request::{Error, Parameters, RequestDb},
};
use bytebase_cel::{BinaryOp as Op, Expr};
use prost_reflect::DynamicMessage;
use serde_json::{Value, json};

pub struct Project {
    pub id: String,
    pub title: String,
    pub deleted: bool,
    setting: DynamicMessage,
    webhooks: Vec<Value>,
}

pub struct ProjectPage {
    pub projects: Vec<Project>,
    pub next_page_token: String,
}

fn order(input: &str) -> Result<&'static str, String> {
    let mut words = input
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|w| !w.is_empty());
    let Some(first) = words.next() else {
        return Ok("project.resource_id ASC");
    };
    let direction = words.next();
    if first == "title" && words.next().is_none() {
        let suffix = input
            .split_once("title")
            .unwrap()
            .1
            .trim_start_matches([' ', '\t', '\n', '\r', '\x0c']);
        match direction {
            None => return Ok("name ASC, project.resource_id ASC"),
            Some("asc") if suffix.starts_with("asc") => {
                return Ok("name ASC, project.resource_id ASC");
            }
            Some("desc") if suffix.starts_with("desc") => {
                return Ok("name DESC, project.resource_id ASC");
            }
            _ => {}
        }
    }
    Err("only support order by \"title\"".into())
}

fn variable(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Ident(name) => Some(name.clone()),
        Expr::Member {
            expr,
            field,
            optional: false,
        } => match &expr.node {
            Expr::Ident(name) => Some(format!("{name}.{field}")),
            _ => None,
        },
        Expr::Index {
            expr,
            index,
            optional: false,
        } => match (&expr.node, &index.node) {
            (Expr::Ident(name), Expr::String(key)) => Some(format!("{name}.{key}")),
            _ => None,
        },
        _ => None,
    }
}

fn kind(value: &Expr) -> &'static str {
    match value {
        Expr::Bool(_) => "bool",
        Expr::Int(_) => "int64",
        Expr::UInt(_) => "uint64",
        Expr::Float(_) => "float64",
        Expr::String(_) => "string",
        Expr::List(_) => "[]interface {}",
        _ => "<nil>",
    }
}

struct Filter<'a> {
    workspace: &'a str,
    args: Parameters,
}
impl Filter<'_> {
    fn bind<T: tokio_postgres::types::ToSql + Sync + Send + 'static>(
        &mut self,
        value: T,
    ) -> String {
        self.args.push(Box::new(value));
        format!("${}", self.args.len())
    }

    fn comparison(&mut self, op: Op, name: &str, value: &Expr) -> Result<String, String> {
        if let Some(label) = name.strip_prefix("labels.") {
            let key = self.bind(label.to_owned());
            let field = format!("project.setting->'labels'->>{key}::text");
            return match value {
                Expr::String(s) => Ok(format!("{field} = {}", self.bind(s.clone()))),
                Expr::List(items) => {
                    if items.is_empty() {
                        return Err("empty label filter".into());
                    }
                    let mut list = Vec::new();
                    for item in items {
                        let Expr::String(s) = &item.expr.node else {
                            return Err(format!(
                                "label value must be string, got {}",
                                kind(&item.expr.node)
                            ));
                        };
                        list.push(s.clone());
                    }
                    Ok(format!("{field} = ANY({})", self.bind(list)))
                }
                _ => Err("empty value for label filter".into()),
            };
        }
        if op == Op::In {
            return Err(format!("unexpected @in operator for {name}"));
        }
        match name {
            "name" | "resource_id" => {
                let Expr::String(value) = value else {
                    return Err("expected string literal".into());
                };
                Ok(format!("project.{name} = {}", self.bind(value.clone())))
            }
            "exclude_default" => {
                if matches!(value, Expr::Bool(true)) {
                    Ok(format!(
                        "project.resource_id != {} AND project.resource_id != 'default'",
                        self.bind(format!("default-{}", self.workspace))
                    ))
                } else {
                    Ok("TRUE".into())
                }
            }
            "state" => {
                let Expr::String(state) = value else {
                    return Err(format!("state value must be string, got {}", kind(value)));
                };
                let deleted = match state.as_str() {
                    "STATE_UNSPECIFIED" | "ACTIVE" | "STATE_ACTIVE" => false,
                    "DELETED" | "STATE_DELETED" => true,
                    _ => return Err(format!("invalid state filter {state:?}")),
                };
                Ok(format!("project.deleted = {}", self.bind(deleted)))
            }
            _ => Err(format!("unsupport variable {name:?}")),
        }
    }

    fn sql(&mut self, node: &Expr, depth: usize) -> Result<String, String> {
        if depth > 256 {
            return Err("invalid filter expression".into());
        }
        match node {
            Expr::Binary { op, left, right } => match op {
                Op::And | Op::Or => {
                    let a = self.sql(&left.node, depth + 1)?;
                    let b = self.sql(&right.node, depth + 1)?;
                    let join = if *op == Op::And { "AND" } else { "OR" };
                    Ok(format!("({a} {join} {b})"))
                }
                Op::Eq | Op::In => {
                    let (name, value) = if let Some(key) = variable(&left.node) {
                        (key, &right.node)
                    } else {
                        (variable(&right.node).unwrap_or_default(), &left.node)
                    };
                    self.comparison(*op, &name, value)
                }
                Op::Ne => Err("unexpected function _!=_".into()),
                _ => Err("unexpected filter operator".into()),
            },
            Expr::Call { expr, args } => {
                let Expr::Member { expr, field, .. } = &expr.node else {
                    return Err("invalid filter expression".into());
                };
                if field != "contains" {
                    return Err(format!("unexpected function {field}"));
                }
                let name = variable(&expr.node).unwrap_or_default();
                let [arg] = args.as_slice() else {
                    return Err(format!("invalid args for {name:?}"));
                };
                let Expr::String(s) = &arg.node else {
                    return Err(format!(
                        "expect string, got {}, hint: filter literals should be string",
                        kind(&arg.node)
                    ));
                };
                if !matches!(name.as_str(), "name" | "resource_id") {
                    return Err(format!("unsupport variable {name:?}"));
                }
                let mut pattern = String::from("%");
                for c in s.to_lowercase().chars() {
                    if matches!(c, '%' | '_' | '\\') {
                        pattern.push('\\');
                    }
                    pattern.push(c);
                }
                pattern.push('%');
                Ok(format!(
                    "LOWER(project.{name}) LIKE {} ESCAPE '\\'",
                    self.bind(pattern)
                ))
            }
            _ => Err("invalid filter expression".into()),
        }
    }
}

pub struct ProjectQuery {
    sql: String,
    args: Parameters,
    page: Page,
}
impl ProjectQuery {
    pub fn new(
        workspace: &str,
        size: i32,
        token: &str,
        show_deleted: bool,
        filter: &str,
        order_by: &str,
    ) -> Result<Self, String> {
        let page = Page::parse(size, token, 1000)?;
        let mut builder = Filter {
            workspace,
            args: vec![Box::new(workspace.to_owned())],
        };
        let mut sql = String::from(
            "SELECT resource_id,name,deleted,setting::text FROM project WHERE workspace=$1",
        );
        if !filter.is_empty() {
            if filter.chars().take(100001).count() > 100000 {
                return Err(
                    "filter exceeds the maximum supported size of 100000 code points".into(),
                );
            }
            // Keep parsing, traversal and drop on the same stack. Query filters
            // support comparisons and contains, without comprehension macros.
            let predicate = std::thread::scope(|scope| {
                std::thread::Builder::new()
                    .stack_size(16 * 1024 * 1024)
                    .spawn_scoped(scope, || {
                        use bytebase_cel::parser::{ParseOptions, parse_with_options};
                        let parsed = parse_with_options(filter, ParseOptions::without_macros());
                        let Some(ast) = parsed.ast.filter(|_| parsed.errors.is_empty()) else {
                            return Err("invalid filter expression".into());
                        };
                        builder.sql(&ast.node, 0)
                    })
                    .map_err(|e| e.to_string())?
                    .join()
                    .map_err(|_| "invalid filter expression".to_string())?
            })?;
            sql.push_str(&format!(" AND ({predicate})"));
        }
        if !show_deleted {
            sql.push_str(" AND NOT deleted");
        }
        let order = order(order_by)?;
        let limit = builder.bind(i64::from(page.limit) + 1);
        let offset = builder.bind(i64::from(page.offset));
        sql.push_str(&format!(" ORDER BY {order} LIMIT {limit} OFFSET {offset}"));
        Ok(Self {
            sql,
            args: builder.args,
            page,
        })
    }

    pub(crate) fn by_ids(workspace: &str, ids: Vec<String>) -> Self {
        Self{
            sql:"SELECT resource_id,name,deleted,setting::text FROM project WHERE workspace=$1 AND resource_id=ANY($2) ORDER BY resource_id".into(),
            args:vec![Box::new(workspace.to_owned()),Box::new(ids)],
            page:Page{limit:i32::MAX,offset:0,upper_bound:None}
        }
    }

    pub async fn execute(self, db: &RequestDb) -> Result<ProjectPage, Error> {
        let rows = db.query(self.sql, self.args).await?;
        let mut projects = Vec::with_capacity(rows.len());
        for row in rows {
            let setting = metadata_json::decode("bytebase.store.Project", row.get(3))
                .map_err(|e| Error::Other(e.to_string()))?;
            projects.push(Project {
                id: row.get(0),
                title: row.get(1),
                deleted: row.get(2),
                setting,
                webhooks: vec![],
            });
        }
        if !projects.is_empty() {
            let ids: Vec<_> = projects.iter().map(|p| p.id.clone()).collect();
            let hooks = db.query(
                "SELECT resource_id,project,payload::text FROM project_webhook WHERE project=ANY($1)".into(),
                vec![Box::new(ids)],
            ).await?;
            let mut by_id: std::collections::HashMap<_, _> = projects
                .iter_mut()
                .map(|p| (p.id.as_str(), &mut p.webhooks))
                .collect();
            for row in hooks {
                let project: &str = row.get(1);
                let hook = metadata_json::decode("bytebase.store.ProjectWebhook", row.get(2))
                    .map_err(|e| Error::Other(e.to_string()))?;
                let value = serde_json::to_value(hook).map_err(|e| Error::Other(e.to_string()))?;
                if let Some(items) = by_id.get_mut(project) {
                    items.push(public_hook(project, row.get(0), &value));
                }
            }
        }
        let next_page_token = if projects.len() > self.page.limit as usize {
            projects.pop();
            self.page.next_token()
        } else {
            String::new()
        };
        Ok(ProjectPage {
            projects,
            next_page_token,
        })
    }
}

pub(crate) fn power_automate(raw: &str) -> bool {
    reqwest::Url::parse(raw)
        .ok()
        .and_then(|url| url.host_str().map(str::to_ascii_lowercase))
        .is_some_and(|host| {
            ["powerplatform.com", "logic.azure.com"]
                .iter()
                .any(|domain| host == *domain || host.ends_with(&format!(".{domain}")))
        })
}

// The destination URL is itself a credential. Only its delivery capability is public.
fn public_hook(project: &str, id: &str, hook: &Value) -> Value {
    let automation = hook["type"] == "TEAMS" && hook["url"].as_str().is_some_and(power_automate);
    let mut out = json!({"name":format!("projects/{project}/webhooks/{id}")});
    if !automation {
        out["urlSupportsDirectMessage"] = json!(true);
    }
    for key in ["title", "directMessage"] {
        if let Some(value) = hook.get(key) {
            out[key] = value.clone();
        }
    }
    if matches!(
        hook["type"].as_str(),
        Some(
            "SLACK"
                | "DISCORD"
                | "TEAMS"
                | "DINGTALK"
                | "FEISHU"
                | "WECOM"
                | "LARK"
                | "GOOGLE_CHAT"
        )
    ) {
        out["type"] = hook["type"].clone();
    }
    if let Some(list) = hook["activities"].as_array() {
        out["notificationTypes"] = json!(
            list.iter()
                .map(|a| a.as_str().unwrap_or("TYPE_UNSPECIFIED"))
                .collect::<Vec<_>>()
        );
    }
    out
}

impl Project {
    pub(crate) fn settings(&self) -> Result<Value, serde_json::Error> {
        serde_json::to_value(&self.setting)
    }

    pub fn public_fields(self) -> Result<Value, serde_json::Error> {
        let settings = serde_json::to_value(self.setting)?;
        let mut out = json!({"name":format!("projects/{}",self.id),"state":if self.deleted{"DELETED"}else{"ACTIVE"},"executionRetryPolicy":{}});
        if !self.title.is_empty() {
            out["title"] = json!(self.title);
        }
        if !self.webhooks.is_empty() {
            out["webhooks"] = json!(self.webhooks);
        }
        for key in [
            "dataClassificationConfigId",
            "issueLabels",
            "forceIssueLabels",
            "enforceIssueTitle",
            "enforceSqlReview",
            "postgresDatabaseTenantMode",
            "allowSelfApproval",
            "executionRetryPolicy",
            "ciSamplingSize",
            "parallelTasksPerRollout",
            "labels",
            "requireIssueApproval",
            "requirePlanCheckNoError",
            "allowRequestRole",
            "allowJustInTimeAccess",
            "allowLastPlanEditorApproval",
        ] {
            if let Some(value) = settings.get(key) {
                out[key] = value.clone();
            }
        }
        if let Some(url) = settings["exportSetting"]["sharepoint"]["url"]
            .as_str()
            .filter(|u| !u.is_empty())
        {
            out["exportSetting"] = json!({"sharepoint":{"url":url}});
        }
        Ok(out)
    }
}

/// Insert the project and its initial IAM binding as a single transaction.
pub(crate) async fn create(
    db: &RequestDb,
    workspace: String,
    id: String,
    title: String,
    creator: String,
    mut input: Value,
) -> Result<Project, Error> {
    let mut settings = json!({});
    for key in [
        "enforceIssueTitle",
        "postgresDatabaseTenantMode",
        "allowSelfApproval",
        "ciSamplingSize",
        "parallelTasksPerRollout",
        "labels",
        "enforceSqlReview",
        "requireIssueApproval",
        "requirePlanCheckNoError",
        "allowRequestRole",
        "allowJustInTimeAccess",
        "allowLastPlanEditorApproval",
        "dataClassificationConfigId",
    ] {
        if input.get(key).is_some() {
            settings[key] = input[key].take();
        }
    }
    // The first classification overrides the supplied ID. Go tolerates a
    // missing or unreadable classification setting.
    let sql = "SELECT value::text FROM setting WHERE workspace=$1 AND name='DATA_CLASSIFICATION'";
    if let Ok(rows) = db
        .query(sql.into(), vec![Box::new(workspace.clone())])
        .await
        && let Some(row) = rows.first()
        && let Ok(config) =
            metadata_json::decode("bytebase.store.DataClassificationSetting", row.get(0))
        && let Ok(config) = serde_json::to_value(config)
        && let Some(first) = config["configs"].get(0)
    {
        settings["dataClassificationConfigId"] = json!(first["id"].as_str().unwrap_or_default());
    }
    let setting = metadata_json::decode("bytebase.store.Project", &settings.to_string())
        .map_err(|e| Error::Other(e.to_string()))?;
    let payload = serde_json::to_string(&setting).map_err(|e| Error::Other(e.to_string()))?;
    let iam=json!({"bindings":[{"role":"roles/projectOwner","members":[format!("users/{creator}")],"condition":{}}]}).to_string();
    db.run(move |client|Box::pin(async move {
        let tx=client.transaction().await?;
        tx.execute("INSERT INTO project(resource_id,workspace,name,setting) VALUES ($1,$2,$3,$4::text::jsonb)",
            &[&id,&workspace,&title,&payload]).await?;
        let sql="INSERT INTO policy(workspace,resource_type,resource,inherit_from_parent,type,payload,enforce,updated_at)
            VALUES ($1,'PROJECT',$2,FALSE,'IAM',$3::text::jsonb,TRUE,$4)
            ON CONFLICT(workspace,resource_type,resource,type) DO UPDATE SET
            inherit_from_parent=FALSE,payload=EXCLUDED.payload,enforce=TRUE,updated_at=EXCLUDED.updated_at";
        tx.execute(sql,&[&workspace,&format!("projects/{id}"),&iam,&std::time::SystemTime::now()]).await?;
        tx.commit().await?;
        Ok(Project{id,title,deleted:false,setting,webhooks:vec![]})
    })).await
}

pub(crate) async fn update(
    db: &RequestDb,
    workspace: &str,
    id: String,
    title: Option<String>,
    settings: Option<Value>,
) -> Result<Vec<Project>, Error> {
    let payload = settings
        .map(|settings| {
            let message = metadata_json::decode("bytebase.store.Project", &settings.to_string())?;
            serde_json::to_string(&message)
        })
        .transpose()
        .map_err(|e| Error::Other(e.to_string()))?;
    db.query(
        "UPDATE project SET name=COALESCE($3,name),setting=COALESCE($4::text::jsonb,setting)
        WHERE workspace=$1 AND resource_id=$2"
            .into(),
        vec![
            Box::new(workspace.to_owned()),
            Box::new(id.clone()),
            Box::new(title),
            Box::new(payload),
        ],
    )
    .await?;
    Ok(ProjectQuery::by_ids(workspace, vec![id])
        .execute(db)
        .await?
        .projects)
}

pub(crate) async fn restore(
    db: &RequestDb,
    workspace: &str,
    id: String,
) -> Result<Vec<Project>, Error> {
    db.query(
        "UPDATE project SET deleted=FALSE WHERE workspace=$1 AND resource_id=$2".into(),
        vec![Box::new(workspace.to_owned()), Box::new(id.clone())],
    )
    .await?;
    Ok(ProjectQuery::by_ids(workspace, vec![id])
        .execute(db)
        .await?
        .projects)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_filter_stays_within_parser_limits() {
        for (depth, valid) in [(210, true), (251, false)] {
            let filter = format!("{}name == 'test'{}", "(".repeat(depth), ")".repeat(depth));
            assert_eq!(
                ProjectQuery::new("ws", 1, "", false, &filter, "").is_ok(),
                valid
            );
        }
    }

    #[test]
    fn workspace_and_labels_remain_parameters() {
        let query = ProjectQuery::new(
            "ws-secret",
            1,
            "",
            false,
            r#"labels["cost-center"] == "R&D" && name.contains("O'Connor")"#,
            "title desc",
        )
        .unwrap();
        for value in ["ws-secret", "cost-center", "R&D", "O'Connor"] {
            assert!(!query.sql.contains(value));
        }
        assert_eq!(query.args.len(), 6);
    }
}
