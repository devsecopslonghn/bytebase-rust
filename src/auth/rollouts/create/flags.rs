//! Validate stored gh-ost flags when constructing tasks, without applying them.
use std::collections::BTreeMap;
use std::num::IntErrorKind;

const FLAGS: &[(&str, &str)] = &[
    ("max-load", "load"),
    ("chunk-size", "int"),
    ("dml-batch-size", "int"),
    ("default-retries", "int"),
    ("cut-over-lock-timeout-seconds", "int"),
    ("exponential-backoff-max-interval", "int"),
    ("max-lag-millis", "int"),
    ("allow-on-master", "bool"),
    ("switch-to-rbr", "bool"),
    ("assume-rbr", "bool"),
    ("heartbeat-interval-millis", "int"),
    ("nice-ratio", "float"),
    ("throttle-control-replicas", "string"),
    ("attempt-instant-ddl", "bool"),
    ("assume-master-host", "bool"),
    ("skip-metadata-lock-check", "bool"),
];

fn load(value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Ok(());
    }
    for item in value.split(',') {
        let reason = match item.split_once('=') {
            Some((_, v)) if v.contains('=') => "load condition",
            Some(("", _)) => "status variable in load condition",
            Some((_, v)) if v.parse::<i64>().is_err() => "numeric value in load condition",
            Some(_) => continue,
            None => "load condition",
        };
        return Err(format!(
            "failed to parse max-load {value:?}: Error parsing {reason}: {item}"
        ));
    }
    Ok(())
}

fn check(name: &str, kind: &str, v: &str) -> Result<(), String> {
    let reason = "invalid syntax";
    let (parser, reason) = match kind {
        "load" => return load(v),
        "int" => match v.parse::<i64>() {
            Ok(_) => return Ok(()),
            Err(e)
                if matches!(
                    e.kind(),
                    IntErrorKind::PosOverflow | IntErrorKind::NegOverflow
                ) =>
            {
                ("ParseInt", "value out of range")
            }
            Err(_) => ("ParseInt", reason),
        },
        "bool"
            if !matches!(
                v,
                "1" | "0"
                    | "t"
                    | "T"
                    | "f"
                    | "F"
                    | "true"
                    | "false"
                    | "True"
                    | "False"
                    | "TRUE"
                    | "FALSE"
            ) =>
        {
            ("ParseBool", reason)
        }
        "float" if v.parse::<f64>().is_err() => ("ParseFloat", reason),
        _ => return Ok(()),
    };
    Err(format!(
        "failed to convert {name} {v:?} to {kind}: strconv.{parser}: parsing {v:?}: {reason}"
    ))
}

pub(super) fn validate(object: &str) -> Result<(), String> {
    let flags: BTreeMap<String, Option<String>> =
        serde_json::from_str(object).map_err(|_| "invalid ghost directive".to_owned())?;
    let error = |e: String| {
        let pairs = flags
            .iter()
            .map(|(k, v)| format!("{k:?}:{:?}", v.as_deref().unwrap_or_default()))
            .collect::<Vec<_>>()
            .join(" ");
        format!("invalid ghost flags map[{pairs}]: {e}")
    };
    for key in flags.keys() {
        if !FLAGS.iter().any(|(name, _)| key == name) {
            return Err(error(format!("unsupported flag: {key}")));
        }
    }
    for &(name, kind) in FLAGS {
        if let Some(v) = flags.get(name) {
            check(name, kind, v.as_deref().unwrap_or_default()).map_err(error)?;
        }
    }
    Ok(())
}
