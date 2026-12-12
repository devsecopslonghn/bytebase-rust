//! SharePoint folder URL normalization. This operation does no network I/O.
pub mod graph;
const FULL: &str =
    "enter the full SharePoint URL of a document library or folder, starting with https://";
const SITE: &str = "the SharePoint URL points to a site, not a document library or folder";
const PAGE: &str = "the SharePoint URL is a page, not a document library or folder; open the folder in SharePoint and paste the URL from the browser's address bar";
const SHARED: &str = "sharing links are not supported; open the folder in SharePoint and paste the URL from the browser's address bar";

fn decode(value: &str, query: bool) -> Result<String, &'static str> {
    let mut bytes = value.bytes();
    let mut output = Vec::with_capacity(value.len());
    while let Some(b) = bytes.next() {
        output.push(match b {
            b'%' => {
                let mut hex = || {
                    bytes
                        .next()
                        .and_then(|v| char::from(v).to_digit(16))
                        .ok_or(FULL)
                };
                (16 * hex()? + hex()?) as u8
            }
            b'+' if query => b' ',
            _ => b,
        });
    }
    String::from_utf8(output).map_err(|_| FULL)
}

fn view_path(path: &str, query: &str) -> String {
    let mut id = None;
    let mut root = None;
    for pair in query.split('&').filter(|p| !p.contains(';')) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let (Ok(key), Ok(value)) = (decode(key, true), decode(value, true)) else {
            continue;
        };
        match key.as_str() {
            "id" if id.is_none() => id = Some(value),
            "RootFolder" if root.is_none() => root = Some(value),
            _ => {}
        }
    }
    if let Some(folder) = id
        .filter(|v| !v.is_empty())
        .or(root.filter(|v| !v.is_empty()))
    {
        return folder;
    }
    if let Some((base, file)) = path.rsplit_once('/')
        && file.len() > 5
        && base.to_ascii_lowercase().ends_with("/forms")
    {
        return base[..base.len() - 6].into();
    }
    path.into()
}

pub fn normalize_url(raw: &str) -> Result<String, &'static str> {
    // URL libraries that normalize dot segments or discard explicit :443
    // would hide input the Go contract must reject.
    let raw = raw.trim();
    let (raw, fragment) = raw.split_once('#').unwrap_or((raw, ""));
    decode(fragment, false)?;
    if raw.bytes().any(|b| b.is_ascii_control()) {
        return Err(FULL);
    }
    let (location, query) = raw.split_once('?').unwrap_or((raw, ""));
    let (scheme, rest) = if let Some(rest) = location.strip_prefix("//") {
        ("", rest)
    } else {
        let (scheme, rest) = location.split_once("://").ok_or(FULL)?;
        if !scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            || !scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+.-".contains(&b))
        {
            return Err(FULL);
        }
        (scheme, rest)
    };
    let split = rest.find('/').unwrap_or(rest.len());
    let (authority, path) = rest.split_at(split);
    let mut path = decode(path, false)?;
    let (user, host) = authority
        .rsplit_once('@')
        .map_or((false, authority), |(_, host)| (true, host));
    let (host, port) = if let Some(ip) = host.strip_prefix('[') {
        let (ip, suffix) = ip.split_once(']').ok_or(FULL)?;
        (
            ip,
            if suffix.is_empty() {
                ""
            } else {
                suffix.strip_prefix(':').ok_or(FULL)?
            },
        )
    } else {
        host.rsplit_once(':').unwrap_or((host, ""))
    };
    if !port.bytes().all(|b| b.is_ascii_digit()) || host.is_empty() {
        return Err(FULL);
    }
    for (index, b) in host.bytes().enumerate() {
        if b == b'%' {
            let escape = host.as_bytes().get(index + 1..index + 3).ok_or(FULL)?;
            if escape != b"25" && escape[0] < b'8' {
                return Err(FULL);
            }
        } else if b.is_ascii()
            && !b.is_ascii_alphanumeric()
            && !b"-_.~!$&'()*+,;=:[]<>\"".contains(&b)
        {
            return Err(FULL);
        }
    }
    let host = decode(host, false)?.to_lowercase();
    if !scheme.eq_ignore_ascii_case("https") {
        return Err("the SharePoint URL must start with https://");
    }
    if user || !port.is_empty() {
        return Err("the SharePoint URL must not contain a user name or port");
    }
    let bytes = path.as_bytes();
    if bytes.starts_with(b"/:")
        && bytes.get(2).is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(3..5) == Some(b":/")
    {
        let (kind, p) = path[5..].split_once('/').unwrap_or((&path[5..], ""));
        if !kind.eq_ignore_ascii_case("r") {
            return Err(SHARED);
        }
        path = p.to_string();
    } else if path.to_ascii_lowercase().ends_with(".aspx") {
        path = view_path(&path, query);
    }
    let mut result = String::from("https://");
    for b in host.bytes() {
        if !b.is_ascii() || b == b'%' {
            use std::fmt::Write;
            write!(result, "%{b:02X}").unwrap();
        } else {
            result.push(b as char)
        }
    }
    let mut count = 0;
    let mut site = false;
    for segment in path.split('/').filter(|s| !s.is_empty()) {
        if matches!(segment, "." | "..") {
            return Err("the SharePoint URL must not contain . or .. path segments");
        }
        if segment.eq_ignore_ascii_case("_layouts")
            || segment.to_ascii_lowercase().ends_with(".aspx")
        {
            return Err(PAGE);
        }
        if count == 0 {
            site = segment.eq_ignore_ascii_case("sites") || segment.eq_ignore_ascii_case("teams")
        }
        count += 1;
        result.push('/');
        for b in segment.bytes() {
            if b.is_ascii_alphanumeric() || b"-_.~$&+,;=:@".contains(&b) {
                result.push(b as char)
            } else {
                use std::fmt::Write;
                write!(result, "%{b:02X}").unwrap();
            }
        }
    }
    if count == 0 || (site && count <= 2) {
        return Err(SITE);
    }
    Ok(result)
}
