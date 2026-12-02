use crate::decoder::decompress::decompress_payload;
use base64::Engine as _;
use serde_json::{json, Map, Number, Value};

fn read_varint(buf: &[u8], mut offset: usize) -> Option<(u64, usize)> {
    let mut result: u64 = 0;
    let mut shift: u32 = 0;
    while offset < buf.len() && shift <= 63 {
        let byte = buf[offset];
        offset += 1;
        result |= ((byte & 0x7f) as u64) << shift;
        if (byte & 0x80) == 0 {
            return Some((result, offset));
        }
        shift += 7;
    }
    None
}

fn is_mostly_printable_utf8(buf: &[u8]) -> bool {
    if buf.is_empty() {
        return true;
    }
    let Ok(text) = std::str::from_utf8(buf) else {
        return false;
    };
    let total = text.chars().count();
    if total == 0 {
        return true;
    }
    let printable = text
        .chars()
        .filter(|&c| c == '\t' || c == '\n' || c == '\r' || (c >= ' ' && c != '\x7f'))
        .count();
    (printable as f64) / (total as f64) >= 0.95
}

fn append_field(target: &mut Map<String, Value>, key: String, val: Value) {
    match target.get_mut(&key) {
        None => {
            target.insert(key, val);
        }
        Some(Value::Array(arr)) => {
            arr.push(val);
        }
        Some(existing) => {
            let prev = existing.take();
            *existing = Value::Array(vec![prev, val]);
        }
    }
}

enum RawField<'a> {
    Varint(u64),
    Fixed64([u8; 8]),
    Bytes(&'a [u8]),
    Fixed32,
}

fn parse_raw_fields(buf: &[u8]) -> Option<Vec<(u64, RawField<'_>)>> {
    let mut offset = 0usize;
    let mut fields = Vec::new();
    while offset < buf.len() {
        let (tag, next) = read_varint(buf, offset)?;
        offset = next;
        let wire_type = tag & 0x7;
        let field_num = tag >> 3;
        if field_num == 0 || field_num > 536_870_911 {
            return None;
        }
        match wire_type {
            0 => {
                let (v, next) = read_varint(buf, offset)?;
                offset = next;
                fields.push((field_num, RawField::Varint(v)));
            }
            1 => {
                if offset + 8 > buf.len() {
                    return None;
                }
                let arr: [u8; 8] = buf[offset..offset + 8].try_into().ok()?;
                offset += 8;
                fields.push((field_num, RawField::Fixed64(arr)));
            }
            2 => {
                let (len_u64, next) = read_varint(buf, offset)?;
                offset = next;
                let len = usize::try_from(len_u64).ok()?;
                if offset.checked_add(len)? > buf.len() {
                    return None;
                }
                let slice = &buf[offset..offset + len];
                offset += len;
                fields.push((field_num, RawField::Bytes(slice)));
            }
            5 => {
                if offset + 4 > buf.len() {
                    return None;
                }
                offset += 4;
                fields.push((field_num, RawField::Fixed32));
            }
            _ => return None,
        }
    }
    Some(fields)
}

fn decode_level(buf: &[u8], depth: usize) -> Option<Value> {
    if buf.is_empty() || depth > 8 {
        return None;
    }

    let mut out = Map::new();
    let mut offset = 0;
    let mut field_count = 0usize;

    while offset < buf.len() {
        let (tag, next) = read_varint(buf, offset)?;
        offset = next;

        let wire_type = tag & 0x7;
        let field_num = tag >> 3;
        if field_num == 0 || field_num > 536_870_911 {
            return None;
        }
        let key = format!("f{field_num}");
        field_count += 1;

        match wire_type {
            0 => {
                let (v, next) = read_varint(buf, offset)?;
                offset = next;
                append_field(&mut out, key, Value::Number(Number::from(v)));
            }
            1 => {
                if offset + 8 > buf.len() {
                    return None;
                }
                let arr: [u8; 8] = buf[offset..offset + 8].try_into().ok()?;
                offset += 8;
                let as_f64 = f64::from_le_bytes(arr);
                let as_u64 = u64::from_le_bytes(arr);
                let val = if as_f64.is_finite() && as_f64.abs() > 1e-12 && as_f64.abs() < 1e15 {
                    Number::from_f64(as_f64)
                        .map(Value::Number)
                        .unwrap_or_else(|| Value::Number(Number::from(as_u64)))
                } else {
                    Value::Number(Number::from(as_u64))
                };
                append_field(&mut out, key, val);
            }
            2 => {
                let (len_u64, next) = read_varint(buf, offset)?;
                offset = next;
                let len = usize::try_from(len_u64).ok()?;
                if offset.checked_add(len)? > buf.len() {
                    return None;
                }
                let slice = &buf[offset..offset + len];
                offset += len;

                let decoded = if slice.is_empty() {
                    Value::String(String::new())
                } else if is_mostly_printable_utf8(slice) {
                    let s = std::str::from_utf8(slice).unwrap();
                    if (s.starts_with('{') && s.ends_with('}'))
                        || (s.starts_with('[') && s.ends_with(']'))
                    {
                        serde_json::from_str(s).unwrap_or_else(|_| Value::String(s.to_string()))
                    } else {
                        Value::String(s.to_string())
                    }
                } else if let Some(n) = (slice.len() >= 2)
                    .then(|| decode_level(slice, depth + 1))
                    .flatten()
                {
                    n
                } else {
                    Value::String(format!("<bytes:{}>", slice.len()))
                };
                append_field(&mut out, key, decoded);
            }
            5 => {
                if offset + 4 > buf.len() {
                    return None;
                }
                let arr: [u8; 4] = buf[offset..offset + 4].try_into().ok()?;
                offset += 4;
                append_field(
                    &mut out,
                    key,
                    Value::Number(Number::from(u32::from_le_bytes(arr))),
                );
            }
            _ => return None,
        }
    }

    if field_count > 0 {
        Some(Value::Object(out))
    } else {
        None
    }
}

pub fn decode_protobuf_wire(buf: &[u8]) -> Option<Value> {
    decode_level(buf, 0)
}

// --- Typed OpenTelemetry (OTLP) Protobuf Decoder ---

fn decode_otlp_any_value(buf: &[u8], depth: usize) -> Option<Value> {
    if depth > 8 {
        return None;
    }
    let fields = parse_raw_fields(buf)?;
    for (num, val) in fields {
        match (num, val) {
            (1, RawField::Bytes(b)) => {
                let s = std::str::from_utf8(b).ok()?;
                return Some(json!({ "stringValue": s }));
            }
            (2, RawField::Varint(v)) => {
                return Some(json!({ "boolValue": v != 0 }));
            }
            (3, RawField::Varint(v)) => {
                return Some(json!({ "intValue": (v as i64).to_string() }));
            }
            (4, RawField::Fixed64(arr)) => {
                let f = f64::from_le_bytes(arr);
                if f.is_finite() {
                    return Some(json!({ "doubleValue": f }));
                }
                return Some(json!({ "doubleValue": f.to_string() }));
            }
            (5, RawField::Bytes(b)) => {
                let items = parse_raw_fields(b)?;
                let mut vals = Vec::new();
                for (anum, aval) in items {
                    if anum == 1 {
                        if let RawField::Bytes(inner) = aval {
                            if let Some(v) = decode_otlp_any_value(inner, depth + 1) {
                                vals.push(v);
                            }
                        }
                    }
                }
                return Some(json!({ "arrayValue": { "values": vals } }));
            }
            (6, RawField::Bytes(b)) => {
                let items = parse_raw_fields(b)?;
                let mut kvs = Vec::new();
                for (knum, kval) in items {
                    if knum == 1 {
                        if let RawField::Bytes(inner) = kval {
                            if let Some(kv) = decode_otlp_key_value(inner, depth + 1) {
                                kvs.push(kv);
                            }
                        }
                    }
                }
                return Some(json!({ "kvlistValue": { "values": kvs } }));
            }
            (7, RawField::Bytes(b)) => {
                let encoded = base64::engine::general_purpose::STANDARD.encode(b);
                return Some(json!({ "bytesValue": encoded }));
            }
            _ => {}
        }
    }
    None
}

fn decode_otlp_key_value(buf: &[u8], depth: usize) -> Option<Value> {
    if depth > 8 {
        return None;
    }
    let fields = parse_raw_fields(buf)?;
    let mut key: Option<String> = None;
    let mut value: Option<Value> = None;
    for (num, raw) in fields {
        match (num, raw) {
            (1, RawField::Bytes(b)) => {
                let s = std::str::from_utf8(b).ok()?;
                if !s.is_empty() && is_mostly_printable_utf8(b) {
                    key = Some(s.to_string());
                }
            }
            (2, RawField::Bytes(b)) => {
                value = decode_otlp_any_value(b, depth + 1);
            }
            _ => {}
        }
    }
    let key = key?;
    let value = value.unwrap_or_else(|| json!({ "stringValue": "" }));
    Some(json!({ "key": key, "value": value }))
}

fn decode_otlp_resource(buf: &[u8]) -> Option<(Value, usize)> {
    let fields = parse_raw_fields(buf)?;
    let mut attrs = Vec::new();
    for (num, raw) in fields {
        if num == 1 {
            if let RawField::Bytes(b) = raw {
                if let Some(kv) = decode_otlp_key_value(b, 0) {
                    attrs.push(kv);
                }
            }
        }
    }
    let count = attrs.len();
    Some((json!({ "attributes": attrs }), count))
}

fn decode_otlp_scope(buf: &[u8]) -> Option<(Value, usize)> {
    let fields = parse_raw_fields(buf)?;
    let mut obj = Map::new();
    let mut attrs = Vec::new();
    for (num, raw) in fields {
        match (num, raw) {
            (1, RawField::Bytes(b)) if is_mostly_printable_utf8(b) => {
                if let Ok(s) = std::str::from_utf8(b) {
                    obj.insert("name".to_string(), Value::String(s.to_string()));
                }
            }
            (2, RawField::Bytes(b)) if is_mostly_printable_utf8(b) => {
                if let Ok(s) = std::str::from_utf8(b) {
                    obj.insert("version".to_string(), Value::String(s.to_string()));
                }
            }
            (3, RawField::Bytes(b)) => {
                if let Some(kv) = decode_otlp_key_value(b, 0) {
                    attrs.push(kv);
                }
            }
            _ => {}
        }
    }
    let count = attrs.len();
    if !attrs.is_empty() {
        obj.insert("attributes".to_string(), Value::Array(attrs));
    }
    if obj.is_empty() {
        return None;
    }
    Some((Value::Object(obj), count))
}

fn extract_datapoint_attributes(buf: &[u8], attr_field_num: u64) -> Vec<Value> {
    let mut attrs = Vec::new();
    let Some(fields) = parse_raw_fields(buf) else {
        return attrs;
    };
    for (num, raw) in fields {
        if num == attr_field_num {
            if let RawField::Bytes(b) = raw {
                if let Some(kv) = decode_otlp_key_value(b, 0) {
                    attrs.push(kv);
                }
            }
        }
    }
    attrs
}

fn decode_otlp_item(buf: &[u8]) -> (Value, usize) {
    let mut obj = Map::new();
    let mut attrs = Vec::new();
    let Some(fields) = parse_raw_fields(buf) else {
        return (Value::Object(obj), 0);
    };

    for (num, raw) in fields {
        match (num, raw) {
            (1, RawField::Bytes(b)) if b.len() != 16 && is_mostly_printable_utf8(b) => {
                if let Ok(s) = std::str::from_utf8(b) {
                    if !s.is_empty() {
                        obj.insert("name".to_string(), Value::String(s.to_string()));
                    }
                }
            }
            (2, RawField::Bytes(b)) if b.len() != 8 && is_mostly_printable_utf8(b) => {
                if let Ok(s) = std::str::from_utf8(b) {
                    if !s.is_empty() {
                        obj.insert("description".to_string(), Value::String(s.to_string()));
                    }
                }
            }
            (3, RawField::Bytes(b)) if is_mostly_printable_utf8(b) => {
                if let Ok(s) = std::str::from_utf8(b) {
                    if !s.is_empty() {
                        obj.insert("severityText".to_string(), Value::String(s.to_string()));
                    }
                }
            }
            (5, RawField::Bytes(b)) => {
                if is_mostly_printable_utf8(b) {
                    if let Ok(s) = std::str::from_utf8(b) {
                        if !s.is_empty() {
                            obj.insert("name".to_string(), Value::String(s.to_string()));
                        }
                    }
                } else if let Some(any_val) = decode_otlp_any_value(b, 0) {
                    obj.insert("body".to_string(), any_val);
                } else if let Some(sub) = parse_raw_fields(b) {
                    for (snum, sraw) in sub {
                        if snum == 1 {
                            if let RawField::Bytes(dp) = sraw {
                                attrs.extend(extract_datapoint_attributes(dp, 7));
                            }
                        }
                    }
                }
            }
            (6, RawField::Bytes(b)) => {
                if let Some(kv) = decode_otlp_key_value(b, 0) {
                    attrs.push(kv);
                }
            }
            (7, RawField::Bytes(b)) => {
                if let Some(sub) = parse_raw_fields(b) {
                    for (snum, sraw) in sub {
                        if snum == 1 {
                            if let RawField::Bytes(dp) = sraw {
                                attrs.extend(extract_datapoint_attributes(dp, 7));
                            }
                        }
                    }
                }
            }
            (9, RawField::Bytes(b)) => {
                if let Some(kv) = decode_otlp_key_value(b, 0) {
                    attrs.push(kv);
                } else if let Some(sub) = parse_raw_fields(b) {
                    for (snum, sraw) in sub {
                        if snum == 1 {
                            if let RawField::Bytes(dp) = sraw {
                                attrs.extend(extract_datapoint_attributes(dp, 9));
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let count = attrs.len();
    if !attrs.is_empty() {
        obj.insert("attributes".to_string(), Value::Array(attrs));
    }
    (Value::Object(obj), count)
}

/// Decodes OpenTelemetry Protobuf payloads (`ExportTraceServiceRequest`,
/// `ExportMetricsServiceRequest`, `ExportLogsServiceRequest`) into canonical OTLP JSON so
/// `normalizer::extract_otlp_attribute` extracts named `otel.<key>` attributes automatically.
pub fn decode_otlp_protobuf(buf: &[u8]) -> Option<Value> {
    if buf.is_empty() {
        return None;
    }
    let top_fields = parse_raw_fields(buf)?;
    let mut resource_entries = Vec::new();
    let mut total_otlp_attrs = 0usize;

    for (num, raw) in top_fields {
        if num != 1 {
            return None;
        }
        let RawField::Bytes(res_buf) = raw else {
            return None;
        };
        let res_fields = parse_raw_fields(res_buf)?;
        let mut entry = Map::new();
        let mut scopes = Vec::new();
        for (rnum, rraw) in res_fields {
            match (rnum, rraw) {
                (1, RawField::Bytes(b)) => {
                    if let Some((res_val, cnt)) = decode_otlp_resource(b) {
                        total_otlp_attrs += cnt;
                        entry.insert("resource".to_string(), res_val);
                    }
                }
                (2, RawField::Bytes(b)) => {
                    if let Some(sc_fields) = parse_raw_fields(b) {
                        let mut sc_obj = Map::new();
                        let mut items = Vec::new();
                        for (snum, sraw) in sc_fields {
                            match (snum, sraw) {
                                (1, RawField::Bytes(ib)) => {
                                    if let Some((scope_val, cnt)) = decode_otlp_scope(ib) {
                                        total_otlp_attrs += cnt;
                                        sc_obj.insert("scope".to_string(), scope_val);
                                    }
                                }
                                (2, RawField::Bytes(item_b)) => {
                                    let (item_val, cnt) = decode_otlp_item(item_b);
                                    total_otlp_attrs += cnt;
                                    if item_val
                                        .as_object()
                                        .map(|m| !m.is_empty())
                                        .unwrap_or(false)
                                    {
                                        items.push(item_val);
                                    }
                                }
                                (3, RawField::Bytes(sb)) if is_mostly_printable_utf8(sb) => {
                                    if let Ok(s) = std::str::from_utf8(sb) {
                                        sc_obj.insert(
                                            "schemaUrl".to_string(),
                                            Value::String(s.to_string()),
                                        );
                                    }
                                }
                                _ => {}
                            }
                        }
                        if !items.is_empty() {
                            sc_obj.insert("records".to_string(), Value::Array(items));
                        }
                        if !sc_obj.is_empty() {
                            scopes.push(Value::Object(sc_obj));
                        }
                    }
                }
                (3, RawField::Bytes(sb)) if is_mostly_printable_utf8(sb) => {
                    if let Ok(s) = std::str::from_utf8(sb) {
                        entry.insert("schemaUrl".to_string(), Value::String(s.to_string()));
                    }
                }
                _ => {}
            }
        }
        if !scopes.is_empty() {
            entry.insert("scopeRecords".to_string(), Value::Array(scopes));
        }
        if !entry.is_empty() {
            resource_entries.push(Value::Object(entry));
        }
    }

    if resource_entries.is_empty() || total_otlp_attrs == 0 {
        return None;
    }

    Some(json!({ "resourceRecords": resource_entries }))
}

/// Decodes gRPC 5-byte length-prefixed framing (`[compressed: u8][length: u32 BE][message]`)
/// with optional per-frame `grpc-encoding` decompression. Returns `(decoded_value, is_otlp)`.
pub fn decode_grpc_framed(buf: &[u8], grpc_encoding: Option<&str>) -> Option<(Value, bool)> {
    if buf.len() < 5 {
        return None;
    }
    let mut offset = 0usize;
    let mut messages = Vec::new();
    let mut any_otlp = false;
    const MAX_GRPC_FRAMES: usize = 64;

    while offset < buf.len() && messages.len() < MAX_GRPC_FRAMES {
        if offset + 5 > buf.len() {
            return None;
        }
        let compressed = buf[offset];
        if compressed > 1 {
            return None;
        }
        let len = u32::from_be_bytes([
            buf[offset + 1],
            buf[offset + 2],
            buf[offset + 3],
            buf[offset + 4],
        ]) as usize;
        offset += 5;
        let end = offset.checked_add(len)?;
        if end > buf.len() {
            return None;
        }
        let raw_msg = &buf[offset..end];
        offset = end;

        let msg_bytes = if compressed == 1 {
            let enc = grpc_encoding
                .filter(|e| !e.eq_ignore_ascii_case("identity") && !e.is_empty())
                .or(Some("gzip"));
            decompress_payload(raw_msg, enc).bytes
        } else {
            raw_msg.to_vec()
        };

        if let Some(otlp) = decode_otlp_protobuf(&msg_bytes) {
            any_otlp = true;
            messages.push(otlp);
        } else if let Some(pb) = decode_protobuf_wire(&msg_bytes) {
            messages.push(pb);
        } else if let Ok(v) = serde_json::from_slice::<Value>(&msg_bytes) {
            messages.push(v);
        } else {
            return None;
        }
    }

    if messages.is_empty() {
        return None;
    }
    let val = if messages.len() == 1 {
        messages.pop().unwrap()
    } else {
        Value::Array(messages)
    };
    Some((val, any_otlp))
}
