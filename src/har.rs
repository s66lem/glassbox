use crate::decoder::normalizer::{
    is_credential_path, redact_json_value, redact_text_credentials, redact_url_full,
};
use crate::decoder::payload::decode_request_body;
use crate::site::atomic_write_file;
use crate::types::{CaptureManifest, CaptureRecord};
use anyhow::{Context, Result};
use base64::Engine as _;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;

fn redact_headers_to_har(headers: &BTreeMap<String, String>) -> Vec<Value> {
    headers
        .iter()
        .map(|(k, v)| {
            let lower = k.to_ascii_lowercase();
            let path = format!("header.{lower}");
            let safe_val = if is_credential_path(&path) {
                let preview = redact_text_credentials(v);
                if preview == *v {
                    "<redacted>".to_string()
                } else {
                    preview
                }
            } else {
                redact_text_credentials(v)
            };
            json!({ "name": k, "value": safe_val })
        })
        .collect()
}

fn redact_query_to_har(query: &str) -> Vec<Value> {
    if query.is_empty() {
        return Vec::new();
    }
    form_urlencoded::parse(query.as_bytes())
        .map(|(k, v)| {
            let path = format!("query.{k}");
            let safe_val = if is_credential_path(&path) {
                "<redacted>".to_string()
            } else {
                redact_text_credentials(&v)
            };
            json!({ "name": k.into_owned(), "value": safe_val })
        })
        .collect()
}

fn build_redacted_post_data(rec: &CaptureRecord) -> Option<Value> {
    if rec.request_body_base64.is_empty() && rec.request_body_bytes == 0 {
        return None;
    }
    let mime = rec
        .request_headers
        .get("content-type")
        .cloned()
        .unwrap_or_else(|| "application/octet-stream".to_string());
    let raw_body = base64::engine::general_purpose::STANDARD
        .decode(&rec.request_body_base64)
        .unwrap_or_default();
    if raw_body.is_empty() {
        return Some(json!({ "mimeType": mime, "text": "" }));
    }

    let decoded = decode_request_body(&raw_body, &rec.request_headers);
    if let Some(ref structured) = decoded.structured {
        let redacted = redact_json_value(structured, "", 0);
        let text = serde_json::to_string(&redacted).unwrap_or_default();
        return Some(json!({
            "mimeType": mime,
            "text": text,
            "comment": format!("Decoded & redacted from {:?}", decoded.format)
        }));
    }

    if let Ok(text) = std::str::from_utf8(&raw_body) {
        let safe_text = redact_text_credentials(text);
        return Some(json!({
            "mimeType": mime,
            "text": safe_text,
        }));
    }

    Some(json!({
        "mimeType": mime,
        "text": format!("<binary payload: {} bytes omitted for safety>", raw_body.len()),
    }))
}

/// Builds a redacted HAR 1.2 JSON document from captured records.
/// Every URL, query parameter, header, and decoded request body is scrubbed of credentials
/// before serialization so exported `.har` files are safe to share or inspect in DevTools.
pub fn build_har_log(manifest: Option<&CaptureManifest>, records: &[CaptureRecord]) -> Value {
    let entries: Vec<Value> = records
        .iter()
        .map(|rec| {
            let safe_url = redact_url_full(&rec.url);
            let req_headers = redact_headers_to_har(&rec.request_headers);
            let resp_headers = rec
                .response_headers
                .as_ref()
                .map(redact_headers_to_har)
                .unwrap_or_default();
            let query_string = redact_query_to_har(&rec.query);
            let post_data = build_redacted_post_data(rec);

            let http_version = match rec.protocol.as_str() {
                "ws" | "wss" => "WebSocket",
                _ => "HTTP/1.1",
            };

            let mut request_obj = json!({
                "method": rec.method,
                "url": safe_url,
                "httpVersion": http_version,
                "cookies": [],
                "headers": req_headers,
                "queryString": query_string,
                "headersSize": -1,
                "bodySize": rec.request_body_bytes,
            });
            if let Some(pd) = post_data {
                request_obj["postData"] = pd;
            }

            let resp_status = rec.response_status.unwrap_or(0);
            let resp_size = rec.response_body_bytes.map(|n| n as i64).unwrap_or(-1);
            let resp_mime = rec
                .response_headers
                .as_ref()
                .and_then(|h| h.get("content-type"))
                .cloned()
                .unwrap_or_default();

            let mut entry = json!({
                "startedDateTime": rec.timestamp,
                "time": rec.duration_ms,
                "request": request_obj,
                "response": {
                    "status": resp_status,
                    "statusText": "",
                    "httpVersion": http_version,
                    "cookies": [],
                    "headers": resp_headers,
                    "content": {
                        "size": resp_size.max(0),
                        "mimeType": resp_mime,
                    },
                    "redirectURL": "",
                    "headersSize": -1,
                    "bodySize": resp_size,
                },
                "cache": {},
                "timings": {
                    "send": 0,
                    "wait": rec.duration_ms,
                    "receive": 0,
                },
                "_glassbox": {
                    "scenario": rec.scenario,
                    "elapsedMs": rec.elapsed_ms,
                    "process": rec.process,
                    "outcome": rec.outcome,
                    "error": rec.error,
                }
            });
            if let Some(ref err) = rec.error {
                entry["comment"] = json!(err);
            }
            entry
        })
        .collect();

    let comment = manifest.map(|m| {
        format!(
            "Glassbox clean-room capture of {} {} (redacted HAR 1.2 export)",
            m.app_name,
            crate::version_label(&m.version)
        )
    });

    let mut log = json!({
        "version": "1.2",
        "creator": {
            "name": "Glassbox",
            "version": env!("CARGO_PKG_VERSION"),
        },
        "entries": entries,
    });
    if let Some(c) = comment {
        log["comment"] = json!(c);
    }
    json!({ "log": log })
}

pub fn write_har(
    path: &Path,
    manifest: Option<&CaptureManifest>,
    records: &[CaptureRecord],
) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(&build_har_log(manifest, records))?;
    atomic_write_file(path, &bytes)
        .with_context(|| format!("Failed to write HAR file {}", path.display()))
}
