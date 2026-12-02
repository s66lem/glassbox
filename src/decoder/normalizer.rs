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
    pub saw_credential: bool,
    pub saw_email: bool,
    pub saw_home_path: bool,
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
    "ghs_",
    "ghu_",
    "ghr_",
    "github_pat_",
    "sk-",
    "AKIA",
    "ASIA",
    "xoxb-",
    "xoxp-",
    "AIza",
    "npm_",
    "glpat-",
];

pub(crate) fn is_credential_path(path: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(^|\.)(authorization|proxy[-_]authorization|cookie|set[-_]cookie|x[-_]?sentry[-_]?auth|x[-_]?amz[-_]?(?:security[-_]?token|signature|credential)|x[-_]?[a-z0-9_-]*[-_]?(?:api[-_]?key|auth[-_]?token|access[-_]?token|token|secret|key|signature)|(?:[a-z0-9_-]*[-_])?(?:secret|secret[-_]?key|access[-_]?key|private[-_]?key|api[-_]?key|apikey|dsn|passwd|password|jwt)|(?:access|refresh|auth|id|session|private|bearer|api|oauth|csrf|xsrf|github|gitlab|personal[-_]?access)[-_]?token|(?:client|api|webhook|app|signing|sentry|private|session|oauth|aws)[-_]?(?:secret|key)|bearer|token)(\[\])*(\.|$)").unwrap()
    })
    .is_match(path)
}

pub(crate) fn is_redacted_sample(sample: &str) -> bool {
    matches!(sample, REDACTED | "Bearer <redacted>" | "Basic <redacted>")
        || sample.contains("<redacted>")
        || sample
            .strip_suffix(REDACTED_SUFFIX)
            .is_some_and(|prefix| prefix == "eyJ" || TOKEN_PREFIXES.contains(&prefix))
}

fn looks_like_basic_b64(token: &str) -> bool {
    if token.len() < 8
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
    {
        return false;
    }
    // Real HTTP Basic auth decodes to `user:pass` (contains `:`), or carries digits/base64 symbols.
    use base64::Engine as _;
    let padded = match token.len() % 4 {
        2 => format!("{token}=="),
        3 => format!("{token}="),
        _ => token.to_string(),
    };
    if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(&padded) {
        if decoded.contains(&b':') && decoded.iter().all(|&b| (0x20..=0x7e).contains(&b)) {
            return true;
        }
    }
    token.len() >= 12
        && token
            .bytes()
            .any(|b| b.is_ascii_digit() || matches!(b, b'+' | b'/' | b'='))
}

fn looks_like_bearer_token(token: &str) -> bool {
    if token.len() < 12 {
        return false;
    }
    // Reject plain English words like "authentication" or "Configuration" after "Bearer ".
    let has_digit_or_sym = token.bytes().any(|b| !b.is_ascii_alphabetic());
    if has_digit_or_sym {
        return true;
    }
    // All-alphabetic token must have non-TitleCase mixed casing (e.g. random base62/ID) and length >= 16.
    let upper_count = token.bytes().filter(|b| b.is_ascii_uppercase()).count();
    let lower_count = token.bytes().filter(|b| b.is_ascii_lowercase()).count();
    token.len() >= 16 && upper_count >= 2 && lower_count >= 2
}

fn redact_url_secrets(raw: &str) -> Option<String> {
    static QUERY_OR_FRAG_RE: OnceLock<Regex> = OnceLock::new();
    let qre = QUERY_OR_FRAG_RE.get_or_init(|| {
        Regex::new(r"(?i)([?&#](?:api[-_]?key|apikey|access[-_]?token|refresh[-_]?token|id[-_]?token|auth[-_]?token|client[-_]?secret|secret|token|password|passwd|jwt|dsn|sig|signature|code|x[-_]?amz[-_]?(?:security[-_]?token|signature|credential)|sentry[-_]?(?:key|secret))=)([^&\s#]{4,})").unwrap()
    });
    static USERINFO_RE: OnceLock<Regex> = OnceLock::new();
    let ure = USERINFO_RE.get_or_init(|| {
        // Match HTTP(S), WS(S), DB/broker connection strings (postgres://, redis://:pass@, mongodb+srv://, amqp://, etc.).
        Regex::new(r"(?i)([a-z][a-z0-9+.-]*://)([^/\s@?#]*:[^/\s@?#]+|[^/\s@:?#]+)(@)").unwrap()
    });

    let has_query = qre.is_match(raw);
    let has_userinfo = ure.is_match(raw);
    if !has_query && !has_userinfo {
        return None;
    }
    let mut s = raw.to_string();
    if has_userinfo {
        s = ure.replace_all(&s, "${1}<redacted>${3}").into_owned();
    }
    if has_query {
        s = qre.replace_all(&s, "${1}<redacted>").into_owned();
    }
    let mut out = truncate_sample(&s);
    // Preserve `<redacted>` marker if truncation cut off the redacted tail of a long URL.
    if !out.contains("<redacted>") {
        let head: String = out.chars().take(106).collect();
        out = format!("{head}...<redacted>");
    }
    Some(out)
}

fn credential_preview(raw: &str) -> Option<String> {
    // 1. Auth scheme tokens (standalone or embedded mid-string), iterating ALL matches so benign
    // prose like "Bearer authentication failed: Bearer <real-token>" cannot shadow a real token.
    static AUTH_RE: OnceLock<Regex> = OnceLock::new();
    let auth_re = AUTH_RE.get_or_init(|| {
        Regex::new(r"(?i)\b(bearer|basic)\s+([A-Za-z0-9._~+/=-]{8,})(?:$|\s|[,;)'\x22])").unwrap()
    });
    for caps in auth_re.captures_iter(raw) {
        let scheme = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let token = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        if scheme.eq_ignore_ascii_case("bearer") && looks_like_bearer_token(token) {
            return Some("Bearer <redacted>".to_string());
        }
        if scheme.eq_ignore_ascii_case("basic") && looks_like_basic_b64(token) {
            return Some("Basic <redacted>".to_string());
        }
    }

    // 2. Known credential/API-key token prefixes with minimum suffix lengths
    // (avoids matching short locales like "sk-SK" or short IDs like "sk-1").
    static TOKEN_RE: OnceLock<Regex> = OnceLock::new();
    let token_re = TOKEN_RE.get_or_init(|| {
        Regex::new(
            r"\b(?:(ghp_|gho_|ghs_|ghu_|ghr_)[A-Za-z0-9]{8,}|(github_pat_)[A-Za-z0-9_]{8,}|(sk-)(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{12,}|(AKIA|ASIA)[A-Za-z0-9]{8,}|(xoxb-|xoxp-)[A-Za-z0-9-]{8,}|(AIza)[A-Za-z0-9_-]{8,}|(npm_)[A-Za-z0-9]{8,}|(glpat-)[A-Za-z0-9_-]{8,}|(eyJ)[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,})",
        )
        .unwrap()
    });
    if let Some(matches) = token_re.captures(raw) {
        for i in 1..matches.len() {
            if let Some(m) = matches.get(i) {
                return Some(format!("{}{REDACTED_SUFFIX}", m.as_str()));
            }
        }
    }

    // 3. Redact userinfo, Sentry DSN keys, query secrets, and OAuth fragments inside URLs.
    redact_url_secrets(raw)
}

fn sample_value(path: &str, raw: &str, value_type: &str) -> (String, f64, bool, bool, bool) {
    let sensitive = is_credential_path(path);
    if !sensitive && value_type != "string" {
        return (raw.to_string(), 0.0, false, false, false);
    }
    let entropy = shannon_entropy(raw);
    let mut saw_credential = sensitive;
    let sample = if sensitive {
        redact_credential_scalar(raw)
    } else if let Some(preview) = credential_preview(raw) {
        saw_credential = true;
        preview
    } else {
        truncate_sample(raw)
    };
    let saw_email = !saw_credential && crate::classifier::fields::email_re().is_match(raw);
    let saw_home_path = !saw_credential && crate::classifier::fields::home_path_re().is_match(raw);
    (sample, entropy, saw_credential, saw_email, saw_home_path)
}

fn push_scalar(
    out: &mut Vec<ExtractedFieldObservation>,
    path: &str,
    source: &'static str,
    value_type: &'static str,
    raw: &str,
) {
    let (sample, entropy, saw_credential, saw_email, saw_home_path) =
        sample_value(path, raw, value_type);
    out.push(ExtractedFieldObservation {
        path: if path.is_empty() { "$value" } else { path }.to_string(),
        source,
        value_type,
        sample,
        entropy,
        saw_credential,
        saw_email,
        saw_home_path,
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
        ("bytesValue", Value::String(raw)) => push_scalar(out, path, source, "string", raw),
        ("kvlistValue", kvlist) => {
            let Some(values) = kvlist.get("values").and_then(Value::as_array) else {
                return false;
            };
            for item in values.iter().take(100) {
                if let (Some(k), Some(v)) = (
                    item.get("key").and_then(Value::as_str).filter(|k| !k.is_empty()),
                    item.get("value"),
                ) {
                    let child = format!("{path}.{}", normalize_segment(k));
                    if !extract_otlp_value(v, source, &child, depth + 1, out) {
                        extract_fields_from_value(v, source, &child, depth + 1, out);
                    }
                }
            }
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
                    saw_credential: false,
                    saw_email: false,
                    saw_home_path: false,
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
                        saw_credential: false,
                        saw_email: false,
                        saw_home_path: false,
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

fn auth_token_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(bearer|basic)\s+([A-Za-z0-9._~+/=-]{8,})(?:$|\s|[,;)'\x22])").unwrap()
    })
}

fn known_token_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"\b(?:(ghp_|gho_|ghs_|ghu_|ghr_)[A-Za-z0-9]{8,}|(github_pat_)[A-Za-z0-9_]{8,}|(sk-)(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{12,}|(AKIA|ASIA)[A-Za-z0-9]{8,}|(xoxb-|xoxp-)[A-Za-z0-9-]{8,}|(AIza)[A-Za-z0-9_-]{8,}|(npm_)[A-Za-z0-9]{8,}|(glpat-)[A-Za-z0-9_-]{8,}|(eyJ)[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,})",
        )
        .unwrap()
    })
}

/// Strict whole-value redaction for credential-named headers, query keys, and JSON fields.
/// Preserves safe scheme/prefix previews ONLY when the entire value is a single credential token,
/// never leaving surrounding secret material intact when a value also embeds a URL.
pub(crate) fn redact_credential_scalar(raw: &str) -> String {
    let trimmed = raw.trim();
    let mut parts = trimmed.split_whitespace();
    if let (Some(scheme), Some(token), None) = (parts.next(), parts.next(), parts.next()) {
        if scheme.eq_ignore_ascii_case("bearer") && looks_like_bearer_token(token) {
            return "Bearer <redacted>".to_string();
        }
        if scheme.eq_ignore_ascii_case("basic") && looks_like_basic_b64(token) {
            return "Basic <redacted>".to_string();
        }
    }
    if let Some(caps) = known_token_re().captures(trimmed) {
        if let Some(whole) = caps.get(0) {
            if whole.start() == 0 && whole.end() == trimmed.len() {
                for i in 1..caps.len() {
                    if let Some(m) = caps.get(i) {
                        return format!("{}{REDACTED_SUFFIX}", m.as_str());
                    }
                }
            }
        }
    }
    REDACTED.to_string()
}

pub(crate) fn redact_unstructured_text(raw: &str) -> String {
    static USERINFO_RE: OnceLock<Regex> = OnceLock::new();
    static QUERY_OR_FRAG_RE: OnceLock<Regex> = OnceLock::new();
    static JSON_KV_SECRET_RE: OnceLock<Regex> = OnceLock::new();
    static GQL_ARG_SECRET_RE: OnceLock<Regex> = OnceLock::new();
    static FORM_KV_SECRET_RE: OnceLock<Regex> = OnceLock::new();

    let ure = USERINFO_RE.get_or_init(|| {
        Regex::new(r"(?i)([a-z][a-z0-9+.-]*://)([^/\s@?#]*:[^/\s@?#]+|[^/\s@:?#]+)(@)").unwrap()
    });
    let qre = QUERY_OR_FRAG_RE.get_or_init(|| {
        Regex::new(r"(?i)([?&#](?:api[-_]?key|apikey|access[-_]?token|refresh[-_]?token|id[-_]?token|auth[-_]?token|session[-_]?token|csrf[-_]?token|xsrf[-_]?token|client[-_]?secret|private[-_]?key|access[-_]?key|secret[-_]?key|secret|token|password|passwd|jwt|dsn|sig|signature|code|x[-_]?amz[-_]?(?:security[-_]?token|signature|credential)|sentry[-_]?(?:key|secret))=)([^&\s#]+)").unwrap()
    });
    let jre = JSON_KV_SECRET_RE.get_or_init(|| {
        Regex::new(r#"(?i)("(?:[a-z0-9_-]*[-_])?(?:password|passwd|secret|secret[-_]?key|access[-_]?key|private[-_]?key|api[-_]?key|apikey|access[-_]?token|refresh[-_]?token|id[-_]?token|auth[-_]?token|session[-_]?token|csrf[-_]?token|xsrf[-_]?token|jwt|token|authorization|dsn|cookie)"\s*:\s*)"([^"]*)""#).unwrap()
    });
    let gre = GQL_ARG_SECRET_RE.get_or_init(|| {
        Regex::new(r#"(?i)(\b(?:[a-z0-9_-]*[-_])?(?:password|passwd|secret|secret[-_]?key|access[-_]?key|private[-_]?key|api[-_]?key|apikey|access[-_]?token|refresh[-_]?token|id[-_]?token|auth[-_]?token|session[-_]?token|jwt|token|authorization|dsn)\s*:\s*)"([^"]*)""#).unwrap()
    });
    let fre = FORM_KV_SECRET_RE.get_or_init(|| {
        Regex::new(r#"(?i)(\b(?:[a-z0-9_-]*[-_])?(?:password|passwd|secret|secret[-_]?key|access[-_]?key|private[-_]?key|api[-_]?key|apikey|access[-_]?token|refresh[-_]?token|id[-_]?token|auth[-_]?token|session[-_]?token|csrf[-_]?token|xsrf[-_]?token|jwt|token|dsn)=)([^\s&;,"']+)"#).unwrap()
    });

    let mut s = raw.to_string();
    if ure.is_match(&s) {
        s = ure.replace_all(&s, "${1}<redacted>${3}").into_owned();
    }
    if qre.is_match(&s) {
        s = qre.replace_all(&s, "${1}<redacted>").into_owned();
    }
    if jre.is_match(&s) {
        s = jre.replace_all(&s, r#"${1}"<redacted>""#).into_owned();
    }
    if gre.is_match(&s) {
        s = gre.replace_all(&s, r#"${1}"<redacted>""#).into_owned();
    }
    if fre.is_match(&s) {
        s = fre.replace_all(&s, "${1}<redacted>").into_owned();
    }
    if auth_token_re().is_match(&s) {
        s = auth_token_re()
            .replace_all(&s, |caps: &regex::Captures<'_>| {
                let whole = caps.get(0).map(|m| m.as_str()).unwrap_or("");
                let scheme = caps.get(1).map(|m| m.as_str()).unwrap_or("");
                let token = caps.get(2).map(|m| m.as_str()).unwrap_or("");
                let trail = &whole[caps.get(2).map(|m| m.end() - caps.get(0).unwrap().start()).unwrap_or(whole.len())..];
                if scheme.eq_ignore_ascii_case("bearer") && looks_like_bearer_token(token) {
                    format!("Bearer <redacted>{trail}")
                } else if scheme.eq_ignore_ascii_case("basic") && looks_like_basic_b64(token) {
                    format!("Basic <redacted>{trail}")
                } else {
                    whole.to_string()
                }
            })
            .into_owned();
    }
    if known_token_re().is_match(&s) {
        s = known_token_re()
            .replace_all(&s, |caps: &regex::Captures<'_>| {
                for i in 1..caps.len() {
                    if let Some(m) = caps.get(i) {
                        return format!("{}{REDACTED_SUFFIX}", m.as_str());
                    }
                }
                REDACTED.to_string()
            })
            .into_owned();
    }
    s
}

fn redact_query_pairs_str(qs: &str) -> String {
    let mut ser = form_urlencoded::Serializer::new(String::new());
    for (k, v) in form_urlencoded::parse(qs.as_bytes()) {
        let path = format!("query.{k}");
        let safe_val = if is_credential_path(&path) {
            REDACTED.to_string()
        } else {
            redact_query_value(&v)
        };
        ser.append_pair(&k, &safe_val);
    }
    ser.finish()
}

pub(crate) fn redact_query_value(v: &str) -> String {
    // Unpack embedded JSON or base64-encoded JSON query payloads so nested credentials are scrubbed.
    let trimmed = v.trim();
    if (trimmed.starts_with('{') && trimmed.ends_with('}'))
        || (trimmed.starts_with('[') && trimmed.ends_with(']'))
    {
        if let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
            let redacted = redact_json_value(&parsed, "query", 0);
            if let Ok(s) = serde_json::to_string(&redacted) {
                return s;
            }
        }
    }
    if trimmed.len() >= 16
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
    {
        use base64::Engine as _;
        let mut norm = trimmed.replace('-', "+").replace('_', "/");
        let rem = norm.len() % 4;
        if rem != 0 {
            norm.push_str(&"=".repeat(4 - rem));
        }
        if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(&norm) {
            if !bytes.is_empty() {
                let decomp = crate::decoder::decompress::decompress_payload(&bytes, None);
                if !decomp.warnings.is_empty() {
                    return REDACTED.to_string();
                }
                if let Ok(text) = std::str::from_utf8(&decomp.bytes) {
                    let t = text.trim();
                    if (t.starts_with('{') && t.ends_with('}'))
                        || (t.starts_with('[') && t.ends_with(']'))
                    {
                        if let Ok(parsed) = serde_json::from_str::<Value>(t) {
                            let redacted = redact_json_value(&parsed, "query", 0);
                            if let Ok(s) = serde_json::to_string(&redacted) {
                                return s;
                            }
                        }
                    }
                }
            }
        }
    }
    redact_unstructured_text(v)
}

pub(crate) fn redact_url_full(raw: &str) -> String {
    let (before_frag, frag_opt) = match raw.split_once('#') {
        Some((a, b)) => (a, Some(b)),
        None => (raw, None),
    };
    let (base, query_opt) = match before_frag.split_once('?') {
        Some((a, b)) => (a, Some(b)),
        None => (before_frag, None),
    };

    let mut out = redact_unstructured_text(base);
    if let Some(q) = query_opt {
        out.push('?');
        out.push_str(&redact_query_pairs_str(q));
    }
    if let Some(f) = frag_opt {
        out.push('#');
        if f.contains('=') {
            out.push_str(&redact_query_pairs_str(f));
        } else {
            out.push_str(&redact_unstructured_text(f));
        }
    }
    out
}

pub(crate) fn redact_json_value(val: &Value, path: &str, depth: usize) -> Value {
    if depth > 16 {
        return Value::String("<redacted: max depth exceeded>".to_string());
    }
    match val {
        Value::String(s) => {
            if is_credential_path(path) {
                Value::String(redact_credential_scalar(s))
            } else {
                Value::String(redact_unstructured_text(s))
            }
        }
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|item| redact_json_value(item, path, depth + 1))
                .collect(),
        ),
        Value::Object(map) => {
            // Lift OTLP `{ "key": "...", "value": { "stringValue": "..." } }` attribute objects
            // so credential-named OTLP attributes (e.g. `api_key`, `auth_token`) are redacted.
            if map.len() == 2 {
                if let (Some(Value::String(otel_key)), Some(otel_val)) =
                    (map.get("key"), map.get("value"))
                {
                    if !otel_key.is_empty() && otel_val.is_object() {
                        let otel_path = format!("otel.{otel_key}");
                        let mut out = serde_json::Map::with_capacity(2);
                        out.insert("key".to_string(), Value::String(otel_key.clone()));
                        let redacted_val = if let Some(inner_map) = otel_val.as_object() {
                            let mut inner_out = serde_json::Map::with_capacity(inner_map.len());
                            for (vk, vv) in inner_map {
                                inner_out.insert(
                                    vk.clone(),
                                    redact_json_value(vv, &otel_path, depth + 1),
                                );
                            }
                            Value::Object(inner_out)
                        } else {
                            redact_json_value(otel_val, &otel_path, depth + 1)
                        };
                        out.insert("value".to_string(), redacted_val);
                        return Value::Object(out);
                    }
                }
            }
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let child_path = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                out.insert(k.clone(), redact_json_value(v, &child_path, depth + 1));
            }
            Value::Object(out)
        }
        other => other.clone(),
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
