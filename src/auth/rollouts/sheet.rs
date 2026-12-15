//! Parse leading transaction directives once for execution and rollback preview.
pub(super) struct Sheet<'a> {
    pub(super) body: &'a str,
    pub(super) offset: usize,
    pub(super) autocommit: bool,
    pub(super) isolation: Option<tokio_postgres::IsolationLevel>,
}

impl<'a> Sheet<'a> {
    pub(super) fn parse(sheet: &'a str) -> Option<Self> {
        use tokio_postgres::IsolationLevel;
        let mut body = sheet.strip_prefix('\u{feff}').unwrap_or(sheet);
        let mut isolation = None;
        let mut explicit = false;
        let mut autocommit = false;
        // Only consume complete leading directives. Never turn txn-mode=off
        // into a transactional run or discard an unknown comment.
        while let Some(header) = body.trim_ascii_start().strip_prefix("--") {
            let (line, rest) = header.split_once('\n')?;
            if !line.is_ascii() {
                return None;
            }
            let (key, value) = line.split_once('=')?;
            let value = value.trim().to_ascii_uppercase();
            match key.trim().to_ascii_lowercase().as_str() {
                "txn-mode" if value == "ON" || value == "OFF" => autocommit = value == "OFF",
                "txn-isolation" => {
                    isolation = Some(match value.replace("  ", " ").as_str() {
                        "READ UNCOMMITTED" => IsolationLevel::ReadUncommitted,
                        "READ COMMITTED" => IsolationLevel::ReadCommitted,
                        "REPEATABLE READ" => IsolationLevel::RepeatableRead,
                        "SERIALIZABLE" => IsolationLevel::Serializable,
                        _ => return None,
                    })
                }
                _ => return None,
            }
            explicit = true;
            body = rest;
        }
        if explicit {
            body = body.trim_ascii_start();
        }
        let offset = sheet.len() - body.len();
        Some(Self {
            body,
            offset,
            autocommit,
            isolation,
        })
    }
}
