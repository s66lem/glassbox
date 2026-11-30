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

fn normalize_segment(key: &str) -> &str {
    if uuid_key_re().is_match(key) {
        "<uuid>"
    } else if hex_key_re().is_match(key) {
        "<hex-id>"
    } else {
        key
    }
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
                out.push(ExtractedFieldObservation {
                    path: prefix.to_string(),
                    source,
                    value_type: "null",
                    sample: "null".to_string(),
                    entropy: 0.0,
                });
            }
        }
        Value::Bool(b) => {
            out.push(ExtractedFieldObservation {
                path: if prefix.is_empty() {
                    "$value".to_string()
                } else {
                    prefix.to_string()
                },
                source,
                value_type: "boolean",
                sample: b.to_string(),
                entropy: 0.0,
            });
        }
        Value::Number(n) => {
            out.push(ExtractedFieldObservation {
                path: if prefix.is_empty() {
                    "$value".to_string()
                } else {
                    prefix.to_string()
                },
                source,
                value_type: "number",
                sample: n.to_string(),
                entropy: 0.0,
            });
        }
        Value::String(s) => {
            out.push(ExtractedFieldObservation {
                path: if prefix.is_empty() {
                    "$value".to_string()
                } else {
                    prefix.to_string()
                },
                source,
                value_type: "string",
                sample: truncate_sample(s),
                entropy: shannon_entropy(s),
            });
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
                for item in arr.iter().take(100) {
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
        let keep = INFORMATIVE_HEADERS.contains(&lower.as_str())
            || INFORMATIVE_HEADER_PREFIXES
                .iter()
                .any(|p| lower.starts_with(p));
        if keep {
            out.push(ExtractedFieldObservation {
                path: format!("header.{lower}"),
                source: "header",
                value_type: "string",
                sample: truncate_sample(v),
                entropy: shannon_entropy(v),
            });
        }
    }
    out
}
