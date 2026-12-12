use bytebase_cel::Expr;
pub(super) fn variable(expr: &Expr) -> Option<String> {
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

pub(super) fn kind(value: &Expr) -> &'static str {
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

pub(super) fn contains_pattern(s: &str) -> String {
    let mut pattern = String::from("%");
    for c in s.to_lowercase().chars() {
        if matches!(c, '%' | '_' | '\\') {
            pattern.push('\\');
        }
        pattern.push(c);
    }
    pattern.push('%');
    pattern
}
pub(super) fn parse_filter(
    filter: &str,
    visit: impl FnOnce(&Expr) -> Result<String, String> + Send,
) -> Result<String, String> {
    if filter.chars().take(100001).count() > 100000 {
        return Err("filter exceeds the maximum supported size of 100000 code points".into());
    }
    // Keep parsing, traversal and drop on the same stack. Query filters
    // support comparisons and contains, without comprehension macros.
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn_scoped(scope, || {
                use bytebase_cel::parser::{ParseOptions, parse_with_options};
                let parsed = parse_with_options(filter, ParseOptions::without_macros());
                let Some(ast) = parsed.ast.filter(|_| parsed.errors.is_empty()) else {
                    return Err("invalid filter expression".into());
                };
                visit(&ast.node)
            })
            .map_err(|e| e.to_string())?
            .join()
            .map_err(|_| "invalid filter expression".to_string())?
    })
}
