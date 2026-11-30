use crate::decoder::decompress::decompress_payload;
use crate::decoder::msgpack::decode_msgpack;
use crate::decoder::protobuf::decode_protobuf_wire;
use crate::types::{DecodedPayload, PayloadEncoding, PayloadFormat};
use base64::Engine as _;
use regex::Regex;
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::sync::OnceLock;

fn b64_chars_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9+/=_-]+$").unwrap())
}

fn boundary_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)boundary=([^;\s"]+|"[^"]+")"#).unwrap())
}

fn part_name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)name="([^"]+)""#).unwrap())
}

fn try_unpack_embedded_value(raw: &str) -> Value {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Value::String(raw.to_string());
    }

    if (trimmed.starts_with('{') && trimmed.ends_with('}'))
        || (trimmed.starts_with('[') && trimmed.ends_with(']'))
    {
        if let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
            return parsed;
        }
    }

    if trimmed.len() >= 16 && b64_chars_re().is_match(trimmed) {
        let mut normalized = trimmed.replace('-', "+").replace('_', "/");
        let rem = normalized.len() % 4;
        if rem != 0 {
            normalized.push_str(&"=".repeat(4 - rem));
        }
        if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(&normalized) {
            if !bytes.is_empty() {
                let decomp = decompress_payload(&bytes, None);
                if let Ok(text) = std::str::from_utf8(&decomp.bytes) {
                    let t = text.trim();
                    if (t.starts_with('{') && t.ends_with('}'))
                        || (t.starts_with('[') && t.ends_with(']'))
                    {
                        if let Ok(parsed) = serde_json::from_str::<Value>(t) {
                            return parsed;
                        }
                    }
                }
            }
        }
    }

    Value::String(raw.to_string())
}

pub fn decode_query_string(query: &str) -> Option<Value> {
    if query.is_empty() {
        return None;
    }
    let mut out = Map::new();
    let mut count = 0usize;
    for (k, v) in form_urlencoded::parse(query.as_bytes()) {
        count += 1;
        let unpacked = try_unpack_embedded_value(&v);
        match out.get_mut(k.as_ref()) {
            None => {
                out.insert(k.into_owned(), unpacked);
            }
            Some(Value::Array(arr)) => {
                arr.push(unpacked);
            }
            Some(existing) => {
                let prev = existing.take();
                *existing = Value::Array(vec![prev, unpacked]);
            }
        }
    }
    if count > 0 {
        Some(Value::Object(out))
    } else {
        None
    }
}

fn try_parse_json_lines(text: &str) -> Option<Vec<Value>> {
    let lines: Vec<&str> = text
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .collect();
    if lines.len() < 2 {
        return None;
    }
    let mut parsed = Vec::with_capacity(lines.len());
    for line in lines {
        parsed.push(serde_json::from_str::<Value>(line).ok()?);
    }
    Some(parsed)
}

fn is_sentry_envelope(content_type: &str, lines: &[Value]) -> bool {
    if content_type.contains("sentry-envelope") {
        return true;
    }
    if lines.len() < 2 {
        return false;
    }
    if let Some(obj) = lines[0].as_object() {
        return obj.contains_key("event_id")
            || obj.contains_key("dsn")
            || obj.contains_key("sent_at")
            || obj.contains_key("sdk");
    }
    false
}

fn parse_multipart(text: &str, content_type: &str) -> Option<Value> {
    let caps = boundary_re().captures(content_type)?;
    let boundary = caps.get(1)?.as_str().trim_matches('"');
    let delim = format!("--{boundary}");
    let mut out = Map::new();
    let mut count = 0usize;

    for part in text.split(&delim) {
        let trimmed = part.trim();
        if trimmed.is_empty() || trimmed == "--" {
            continue;
        }
        let (sep_idx, sep_len) = if let Some(i) = part.find("\r\n\r\n") {
            (i, 4)
        } else if let Some(i) = part.find("\n\n") {
            (i, 2)
        } else {
            continue;
        };
        let header_block = &part[..sep_idx];
        let body_block = part[sep_idx + sep_len..]
            .trim_end_matches('\n')
            .trim_end_matches('\r');
        let Some(name_caps) = part_name_re().captures(header_block) else {
            continue;
        };
        let name = name_caps.get(1).unwrap().as_str().to_string();
        count += 1;
        out.insert(name, try_unpack_embedded_value(body_block));
    }

    if count > 0 {
        Some(Value::Object(out))
    } else {
        None
    }
}

fn is_mostly_text(buf: &[u8]) -> bool {
    if buf.is_empty() {
        return true;
    }
    let sample = &buf[..buf.len().min(4096)];
    let mut non_text = 0usize;
    for &b in sample {
        if b == 0 {
            return false;
        }
        if b < 0x09 || (b > 0x0d && b < 0x20) {
            non_text += 1;
        }
    }
    (non_text as f64) / (sample.len() as f64) < 0.05
}

pub fn decode_request_body(
    raw_body: &[u8],
    headers: &BTreeMap<String, String>,
) -> DecodedPayload {
    if raw_body.is_empty() {
        return DecodedPayload {
            encodings: vec![PayloadEncoding::Identity],
            format: PayloadFormat::Empty,
            raw_bytes: 0,
            decoded_bytes: 0,
            structured: None,
            decode_warnings: Vec::new(),
        };
    }

    let content_encoding = headers.get("content-encoding").map(|s| s.as_str());
    let content_type_raw = headers
        .get("content-type")
        .map(|s| s.as_str())
        .unwrap_or("");
    let content_type = content_type_raw.to_ascii_lowercase();

    let decomp = decompress_payload(raw_body, content_encoding);
    let buffer = decomp.bytes;
    let encodings = decomp.encodings;
    let mut warnings = decomp.warnings;

    if content_type.contains("msgpack") {
        if let Some(mp) = decode_msgpack(&buffer) {
            return DecodedPayload {
                encodings,
                format: PayloadFormat::Msgpack,
                raw_bytes: raw_body.len(),
                decoded_bytes: buffer.len(),
                structured: Some(mp),
                decode_warnings: warnings,
            };
        }
    }

    if content_type.contains("protobuf")
        || content_type.contains("x-proto")
        || content_type.contains("grpc")
    {
        if let Some(pb) = decode_protobuf_wire(&buffer) {
            return DecodedPayload {
                encodings,
                format: PayloadFormat::Protobuf,
                raw_bytes: raw_body.len(),
                decoded_bytes: buffer.len(),
                structured: Some(pb),
                decode_warnings: warnings,
            };
        }
    }

    if is_mostly_text(&buffer) {
        let full_text = String::from_utf8_lossy(&buffer);
        let text = full_text.trim();

        if content_type.contains("multipart/form-data") {
            if let Some(mp) = parse_multipart(&full_text, content_type_raw) {
                return DecodedPayload {
                    encodings,
                    format: PayloadFormat::Multipart,
                    raw_bytes: raw_body.len(),
                    decoded_bytes: buffer.len(),
                    structured: Some(mp),
                    decode_warnings: warnings,
                };
            }
        }

        if content_type.contains("json") || text.starts_with('{') || text.starts_with('[') {
            if let Ok(parsed) = serde_json::from_str::<Value>(text) {
                return DecodedPayload {
                    encodings,
                    format: PayloadFormat::Json,
                    raw_bytes: raw_body.len(),
                    decoded_bytes: buffer.len(),
                    structured: Some(parsed),
                    decode_warnings: warnings,
                };
            }
        }

        if let Some(lines) = try_parse_json_lines(text) {
            let is_sentry = is_sentry_envelope(&content_type, &lines);
            let format = if is_sentry {
                PayloadFormat::SentryEnvelope
            } else {
                PayloadFormat::Ndjson
            };
            let structured = if is_sentry {
                let mut m = Map::new();
                m.insert("envelopeHeader".to_string(), lines[0].clone());
                m.insert("items".to_string(), Value::Array(lines[1..].to_vec()));
                Value::Object(m)
            } else {
                Value::Array(lines)
            };
            return DecodedPayload {
                encodings,
                format,
                raw_bytes: raw_body.len(),
                decoded_bytes: buffer.len(),
                structured: Some(structured),
                decode_warnings: warnings,
            };
        }

        if content_type.contains("application/x-www-form-urlencoded")
            || (!text.contains('\n') && text.contains('=') && !text.contains(' '))
        {
            if let Some(form) = decode_query_string(text) {
                return DecodedPayload {
                    encodings,
                    format: PayloadFormat::Form,
                    raw_bytes: raw_body.len(),
                    decoded_bytes: buffer.len(),
                    structured: Some(form),
                    decode_warnings: warnings,
                };
            }
        }

        let mut m = Map::new();
        m.insert(
            "rawText".to_string(),
            Value::String(text.chars().take(1024).collect()),
        );
        return DecodedPayload {
            encodings,
            format: PayloadFormat::Text,
            raw_bytes: raw_body.len(),
            decoded_bytes: buffer.len(),
            structured: Some(Value::Object(m)),
            decode_warnings: warnings,
        };
    }

    // Binary heuristics: MessagePack then schemaless Protobuf
    if let Some(mp) = decode_msgpack(&buffer) {
        return DecodedPayload {
            encodings,
            format: PayloadFormat::Msgpack,
            raw_bytes: raw_body.len(),
            decoded_bytes: buffer.len(),
            structured: Some(mp),
            decode_warnings: warnings,
        };
    }

    if let Some(pb) = decode_protobuf_wire(&buffer) {
        return DecodedPayload {
            encodings,
            format: PayloadFormat::Protobuf,
            raw_bytes: raw_body.len(),
            decoded_bytes: buffer.len(),
            structured: Some(pb),
            decode_warnings: warnings,
        };
    }

    warnings.push(
        "Opaque binary payload; could not decode as JSON, form, MessagePack, or Protobuf."
            .to_string(),
    );
    DecodedPayload {
        encodings,
        format: PayloadFormat::Binary,
        raw_bytes: raw_body.len(),
        decoded_bytes: buffer.len(),
        structured: None,
        decode_warnings: warnings,
    }
}
