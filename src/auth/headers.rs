use axum::http::HeaderMap;

pub const CLEAR_ACCESS: &str = "access-token=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT";
pub const CLEAR_REFRESH: &str = "refresh-token=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT";

pub fn access_token(headers: &HeaderMap) -> Result<String, &'static str> {
    if let Some(value) = headers.get("authorization") {
        let text = value
            .to_str()
            .map_err(|_| "authorization header format must be Bearer {token}")?;
        if !text.is_empty() {
            let fields: Vec<_> = text.split_whitespace().collect();
            if fields.len() != 2 || !fields[0].eq_ignore_ascii_case("bearer") {
                return Err("authorization header format must be Bearer {token}");
            }
            return Ok(fields[1].to_owned());
        }
    }
    for value in headers.get_all("cookie") {
        let Ok(line) = value.to_str() else { continue };
        // Go Request.Cookie applies the default net/http cookie count limit to each line used by the source helper.
        if line.split(';').count() > 3000 {
            continue;
        }
        for part in line.split(';') {
            let part = part.trim_matches([' ', '\t', '\r', '\n']);
            let (name, value) = part.split_once('=').unwrap_or((part, ""));
            let name = name.trim_matches([' ', '\t', '\r', '\n']);
            if name != "access-token" {
                continue;
            }
            let value = if value.len() > 1 && value.starts_with('"') && value.ends_with('"') {
                &value[1..value.len() - 1]
            } else {
                value
            };
            if value
                .bytes()
                .all(|b| (0x20..0x7f).contains(&b) && !matches!(b, b'"' | b';' | b'\\'))
            {
                return Ok(value.into());
            }
        }
    }
    Ok(String::new())
}

// The source refresh-cookie helper deliberately does not unquote or validate a cookie value.
pub fn refresh_token(headers: &HeaderMap) -> String {
    for header in headers.get_all("cookie") {
        if let Ok(line) = header.to_str() {
            for part in line.split(';') {
                if let Some(token) = part.trim().strip_prefix("refresh-token=") {
                    return token.into();
                }
            }
        }
    }
    String::new()
}
