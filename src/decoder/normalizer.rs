use regex::Regex;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;

#[derive(Debug, Clone)]
pub struct ExtractedFieldObservation {
    pub path: String,
    pub source: &'static str,
    pub value_type: &'static str,
    pub sample: String,
    pub entropy: f64,
}

const INFORMATIVE_HEADERS: &[&str] = &[
    "user-agent",
    "x-client-version",
    "x-client-id",
    "x-machine-id",
    "x-device-id",
    "x-session-id",
    "x-anonymous-id",
    "x-app-version",
    "x-os",
    "x-platform",
    "x-arch",
    "x-sentry-auth",
    "npm-command",
    "npm-session",
    "npm-scope",
    "npm-in-ci",
    "traceparent",
    "baggage",
    "referer",
    "origin",
];

const INFORMATIVE_HEADER_PREFIXES: &[&str] = &[
    "x-telemetry-",
    "x-analytics-",
    "x-prisma-",
    "x-vercel-",
    "x-astro-",
    "x-github-",
    "x-vscode-",
    "x-cursor-",
    "x-openai-",
    "x-anthropic-",
    "x-posthog-",
    "sentry-",
    "npm-",
];

fn uuid_key_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$").unwrap()
    })
}

fn hex_key_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^[0-9a-f]{24,}$").unwrap())
}

pub fn shannon_entropy(input: &str) -> f64 {
    let len = input.chars().count();
    if len < 4 {
        return 0.0;
    }
    let mut counts: HashMap<char, usize> = HashMap::new();
    for ch in input.chars() {
        *counts.entry(ch).or_insert(0) += 1;
    }
    let total = len as f64;
    let mut entropy = 0.0;
    for count in counts.values() {
        let p = (*count as f64) / total;
        entropy -= p * p.log2();
    }
    (entropy * 1000.0).round() / 1000.0
}

fn truncate_sample(s: &str) -> String {
    let mut chars = s.chars();
    let head: String = chars.by_ref().take(120).collect();
    if chars.next().is_some() {
        let short: String = head.chars().take(117).collect();
        format!("{short}...")
    } else {
        head
    }
}

const REDACTED: &str = "<redacted>";
const REDACTED_SUFFIX: &str = "...[redacted]";
const TOKEN_PREFIXES: &[&str] = &[
    "ghp_",
    "gho_",
    "github_pat_",
    "sk-",
    "AKIA",
    "xoxb-",
    "xoxp-",
    "AIza",
];

pub(crate) fn is_credential_path(path: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(^|\.)(authorization|proxy[-_]authorization|cookie|x[-_]?(api[-_]?key|auth[-_]?token)|api[-_]?key|access[-_]?token|refresh[-_]?token|secret|password|bearer)(\[\])*(\.|$)").unwrap()
    })
    .is_match(path)
}

pub(crate) fn is_redacted_sample(sample: &str) -> bool {
    matches!(sample, REDACTED | "Bearer <redacted>" | "Basic <redacted>")
        || sample
            .strip_suffix(REDACTED_SUFFIX)
            .is_some_and(|prefix| prefix == "eyJ" || TOKEN_PREFIXES.contains(&prefix))
}

fn credential_preview(raw: &str) -> Option<String> {
    if let Some((scheme, token)) = raw.trim().split_once(char::is_whitespace) {
        if !token.trim().is_empty() {
            if scheme.eq_ignore_ascii_case("bearer") {
                return Some("Bearer <redacted>".to_string());
            }
            if scheme.eq_ignore_ascii_case("basic") {
                return Some("Basic <redacted>".to_string());
            }
        }
    }

    static RE: OnceLock<Regex> = OnceLock::new();
    let token = RE.get_or_init(|| {
        Regex::new(&format!(
            r"\b(?:({})[A-Za-z0-9_-]+|(eyJ)[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*)",
            TOKEN_PREFIXES.join("|")
        ))
        .unwrap()
    });
    let matches = token.captures(raw)?;
    let prefix = matches.get(1).or_else(|| matches.get(2))?.as_str();
    Some(format!("{prefix}{REDACTED_SUFFIX}"))
}

fn sample_value(path: &str, raw: &str, value_type: &str) -> (String, f64) {
    let sensitive = is_credential_path(path);
    if !sensitive && value_type != "string" {
        return (raw.to_string(), 0.0);
    }
    let entropy = shannon_entropy(raw);
    let sample = if let Some(preview) = credential_preview(raw) {
        preview
    } else if sensitive {
        REDACTED.to_string()
    } else {
        truncate_sample(raw)
    };
    (sample, entropy)
}

fn push_scalar(
    out: &mut Vec<ExtractedFieldObservation>,
    path: &str,
    source: &'static str,
    value_type: &'static str,
    raw: &str,
) {
    let (sample, entropy) = sample_value(path, raw, value_type);
    out.push(ExtractedFieldObservation {
        path: if path.is_empty() { "$value" } else { path }.to_string(),
        source,
        value_type,
        sample,
        entropy,
    });
}

fn normalize_segment(key: &str) -> &str {
    if uuid_key_re().is_match(key) {
        "<uuid>"
    } else if hex_key_re().is_match(key) {
        "<hex-id>"
    } else {
        key
    }
}

fn extract_otlp_value(
    value: &Value,
    source: &'static str,
    path: &str,
    depth: usize,
    out: &mut Vec<ExtractedFieldObservation>,
) -> bool {
    if depth > 16 {
        return true;
    }
    let Some(value) = value.as_object().filter(|map| map.len() == 1) else {
        return false;
    };
    let (kind, inner) = value.iter().next().unwrap();

    match (kind.as_str(), inner) {
        ("stringValue", Value::String(raw)) => push_scalar(out, path, source, "string", raw),
        ("intValue", Value::String(raw)) if raw.parse::<i64>().is_ok() => {
            // OTLP JSON encodes int64 values as decimal strings.
            push_scalar(out, path, source, "number", raw);
        }
        ("intValue" | "doubleValue", Value::Number(number)) => {
            push_scalar(out, path, source, "number", &number.to_string());
        }
        ("doubleValue", Value::String(raw))
            if matches!(raw.as_str(), "NaN" | "Infinity" | "-Infinity") =>
        {
            push_scalar(out, path, source, "number", raw);
        }
        ("boolValue", Value::Bool(flag)) => {
            push_scalar(
                out,
                path,
                source,
                "boolean",
                if *flag { "true" } else { "false" },
            );
        }
        ("arrayValue", array) => {
            let Some(values) = array.get("values").and_then(Value::as_array) else {
                return false;
            };
            if values.is_empty() {
                push_scalar(out, path, source, "empty_array", "[]");
            }
            for item in values.iter().take(100) {
                if !extract_otlp_value(item, source, path, depth + 1, out) {
                    extract_fields_from_value(item, source, path, depth + 1, out);
                }
            }
        }
        _ => return false,
    }
    true
}

fn extract_otlp_attribute(
    attribute: &Value,
    source: &'static str,
    depth: usize,
    out: &mut Vec<ExtractedFieldObservation>,
) -> bool {
    let Some(attribute) = attribute.as_object().filter(|map| map.len() == 2) else {
        return false;
    };
    let Some(key) = attribute
        .get("key")
        .and_then(Value::as_str)
        .filter(|key| !key.is_empty())
    else {
        return false;
    };
    let Some(value) = attribute.get("value") else {
        return false;
    };

    // Resource, scope, span and log attributes share a canonical namespace.
    let path = format!("otel.{}", normalize_segment(key));
    extract_otlp_value(value, source, &path, depth, out)
}

pub fn extract_fields_from_value(
    value: &Value,
    source: &'static str,
    prefix: &str,
    depth: usize,
    out: &mut Vec<ExtractedFieldObservation>,
) {
    if depth > 16 {
        return;
    }
    match value {
        Value::Null => {
            if !prefix.is_empty() {
                push_scalar(out, prefix, source, "null", "null");
            }
        }
        Value::Bool(b) => {
            push_scalar(
                out,
                prefix,
                source,
                "boolean",
                if *b { "true" } else { "false" },
            );
        }
        Value::Number(n) => {
            push_scalar(out, prefix, source, "number", &n.to_string());
        }
        Value::String(s) => {
            push_scalar(out, prefix, source, "string", s);
        }
        Value::Array(arr) => {
            let array_path = if prefix.is_empty() {
                "[]".to_string()
            } else {
                format!("{prefix}[]")
            };
            if arr.is_empty() {
                out.push(ExtractedFieldObservation {
                    path: array_path,
                    source,
                    value_type: "empty_array",
                    sample: "[]".to_string(),
                    entropy: 0.0,
                });
            } else {
                let attributes = prefix.rsplit('.').next() == Some("attributes");
                for item in arr.iter().take(100) {
                    if attributes && extract_otlp_attribute(item, source, depth + 1, out) {
                        continue;
                    }
                    extract_fields_from_value(item, source, &array_path, depth + 1, out);
                }
            }
        }
        Value::Object(map) => {
            if map.is_empty() {
                if !prefix.is_empty() {
                    out.push(ExtractedFieldObservation {
                        path: prefix.to_string(),
                        source,
                        value_type: "empty_object",
                        sample: "{}".to_string(),
                        entropy: 0.0,
                    });
                }
            } else {
                for (raw_key, child) in map {
                    let seg = normalize_segment(raw_key);
                    let next_path = if prefix.is_empty() {
                        seg.to_string()
                    } else {
                        format!("{prefix}.{seg}")
                    };
                    extract_fields_from_value(child, source, &next_path, depth + 1, out);
                }
            }
        }
    }
}

pub fn extract_informative_headers(
    headers: &BTreeMap<String, String>,
) -> Vec<ExtractedFieldObservation> {
    let mut out = Vec::new();
    for (k, v) in headers {
        if v.is_empty() {
            continue;
        }
        let lower = k.to_ascii_lowercase();
        let path = format!("header.{lower}");
        let keep = is_credential_path(&path)
            || INFORMATIVE_HEADERS.contains(&lower.as_str())
            || INFORMATIVE_HEADER_PREFIXES
                .iter()
                .any(|p| lower.starts_with(p));
        if keep {
            push_scalar(&mut out, &path, "header", "string", v);
        }
    }
    out
}
