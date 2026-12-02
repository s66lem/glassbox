use crate::decoder::decompress::decompress_payload;
use base64::Engine as _;
use serde_json::{json, Map, Number, Value};

const MAX_PB_FIELDS: usize = 10_000;
const MAX_GRPC_FRAMES: usize = 64;
const MAX_GRPC_TOTAL_DECOMPRESSED: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtlpSignal {
    Traces,
    Metrics,
    Logs,
    Unknown,
}

impl OtlpSignal {
    pub fn from_path(path: Option<&str>) -> Self {
        let Some(p) = path else {
            return Self::Unknown;
        };
        // Exact gRPC full method paths (case-sensitive per gRPC/Protobuf specification)
        // and exact standard OTLP HTTP/protobuf routes (no trailing-slash normalization).
        match p {
            "/opentelemetry.proto.collector.trace.v1.TraceService/Export" | "/v1/traces" => {
                Self::Traces
            }
            "/opentelemetry.proto.collector.metrics.v1.MetricsService/Export" | "/v1/metrics" => {
                Self::Metrics
            }
            "/opentelemetry.proto.collector.logs.v1.LogsService/Export" | "/v1/logs" => Self::Logs,
            _ => Self::Unknown,
        }
    }
}

fn read_varint(buf: &[u8], mut offset: usize) -> Option<(u64, usize)> {
    let mut result: u64 = 0;
    let mut shift: u32 = 0;
    while offset < buf.len() && shift <= 63 {
        let byte = buf[offset];
        offset += 1;
        // 10th byte (shift == 63) may only carry bit 0 for a valid 64-bit varint.
        if shift == 63 && (byte & 0xfe) != 0 {
            return None;
        }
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

fn parse_raw_fields_bounded<'a>(
    buf: &'a [u8],
    budget: &mut usize,
) -> Option<Vec<(u64, RawField<'a>)>> {
    let mut offset = 0usize;
    let mut fields = Vec::new();
    while offset < buf.len() {
        if *budget == 0 {
            return None;
        }
        *budget -= 1;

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

fn decode_level_bounded(buf: &[u8], depth: usize, budget: &mut usize) -> Option<Value> {
    if buf.is_empty() || depth > 8 {
        return None;
    }

    let mut out = Map::new();
    let mut offset = 0;
    let mut field_count = 0usize;

    while offset < buf.len() {
        if *budget == 0 {
            return None;
        }
        *budget -= 1;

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
                    .then(|| decode_level_bounded(slice, depth + 1, budget))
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
    let mut budget = MAX_PB_FIELDS;
    decode_level_bounded(buf, 0, &mut budget)
}

// --- Typed OpenTelemetry (OTLP) Protobuf Decoder ---

fn decode_otlp_any_value(buf: &[u8], depth: usize, budget: &mut usize) -> Option<Value> {
    if depth > 8 {
        return None;
    }
    let fields = parse_raw_fields_bounded(buf, budget)?;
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
                let items = parse_raw_fields_bounded(b, budget)?;
                let mut vals = Vec::new();
                for (anum, aval) in items {
                    if anum == 1 {
                        if let RawField::Bytes(inner) = aval {
                            if let Some(v) = decode_otlp_any_value(inner, depth + 1, budget) {
                                vals.push(v);
                            }
                        }
                    }
                }
                return Some(json!({ "arrayValue": { "values": vals } }));
            }
            (6, RawField::Bytes(b)) => {
                let items = parse_raw_fields_bounded(b, budget)?;
                let mut kvs = Vec::new();
                for (knum, kval) in items {
                    if knum == 1 {
                        if let RawField::Bytes(inner) = kval {
                            if let Some(kv) = decode_otlp_key_value(inner, depth + 1, budget) {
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

fn decode_otlp_key_value(buf: &[u8], depth: usize, budget: &mut usize) -> Option<Value> {
    if depth > 8 {
        return None;
    }
    let fields = parse_raw_fields_bounded(buf, budget)?;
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
                value = decode_otlp_any_value(b, depth + 1, budget);
            }
            _ => {}
        }
    }
    let key = key?;
    let value = value.unwrap_or_else(|| json!({ "stringValue": "" }));
    Some(json!({ "key": key, "value": value }))
}

fn decode_otlp_resource(buf: &[u8], budget: &mut usize) -> Option<(Value, usize)> {
    let fields = parse_raw_fields_bounded(buf, budget)?;
    let mut attrs = Vec::new();
    for (num, raw) in fields {
        if num == 1 {
            if let RawField::Bytes(b) = raw {
                if let Some(kv) = decode_otlp_key_value(b, 0, budget) {
                    attrs.push(kv);
                }
            }
        }
    }
    let count = attrs.len();
    Some((json!({ "attributes": attrs }), count))
}

fn decode_otlp_scope(buf: &[u8], budget: &mut usize) -> Option<(Value, usize)> {
    let fields = parse_raw_fields_bounded(buf, budget)?;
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
                if let Some(kv) = decode_otlp_key_value(b, 0, budget) {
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

fn extract_datapoint_attributes(buf: &[u8], attr_field_num: u64, budget: &mut usize) -> Vec<Value> {
    let mut attrs = Vec::new();
    let Some(fields) = parse_raw_fields_bounded(buf, budget) else {
        return attrs;
    };
    for (num, raw) in fields {
        if num == attr_field_num {
            if let RawField::Bytes(b) = raw {
                if let Some(kv) = decode_otlp_key_value(b, 0, budget) {
                    attrs.push(kv);
                }
            }
        }
    }
    attrs
}

fn decode_otlp_span(buf: &[u8], budget: &mut usize) -> (Value, usize) {
    let mut obj = Map::new();
    let mut attrs = Vec::new();
    let Some(fields) = parse_raw_fields_bounded(buf, budget) else {
        return (Value::Object(obj), 0);
    };
    for (num, raw) in fields {
        match (num, raw) {
            (5, RawField::Bytes(b)) if is_mostly_printable_utf8(b) => {
                if let Ok(s) = std::str::from_utf8(b) {
                    if !s.is_empty() {
                        obj.insert("name".to_string(), Value::String(s.to_string()));
                    }
                }
            }
            // Span.attributes = 9
            (9, RawField::Bytes(b)) => {
                if let Some(kv) = decode_otlp_key_value(b, 0, budget) {
                    attrs.push(kv);
                }
            }
            // Span.events = 11 -> Event.attributes = 3
            (11, RawField::Bytes(b)) => {
                attrs.extend(extract_datapoint_attributes(b, 3, budget));
            }
            // Span.links = 13 -> Link.attributes = 4
            (13, RawField::Bytes(b)) => {
                attrs.extend(extract_datapoint_attributes(b, 4, budget));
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

fn decode_otlp_metric(buf: &[u8], budget: &mut usize) -> (Value, usize) {
    let mut obj = Map::new();
    let mut attrs = Vec::new();
    let Some(fields) = parse_raw_fields_bounded(buf, budget) else {
        return (Value::Object(obj), 0);
    };
    for (num, raw) in fields {
        match (num, raw) {
            (1, RawField::Bytes(b)) if is_mostly_printable_utf8(b) => {
                if let Ok(s) = std::str::from_utf8(b) {
                    if !s.is_empty() {
                        obj.insert("name".to_string(), Value::String(s.to_string()));
                    }
                }
            }
            (2, RawField::Bytes(b)) if is_mostly_printable_utf8(b) => {
                if let Ok(s) = std::str::from_utf8(b) {
                    if !s.is_empty() {
                        obj.insert("description".to_string(), Value::String(s.to_string()));
                    }
                }
            }
            (3, RawField::Bytes(b)) if is_mostly_printable_utf8(b) => {
                if let Ok(s) = std::str::from_utf8(b) {
                    if !s.is_empty() {
                        obj.insert("unit".to_string(), Value::String(s.to_string()));
                    }
                }
            }
            // Gauge (5) & Sum (7) & Summary (11) -> repeated DataPoint (1) -> attributes (7)
            (5 | 7 | 11, RawField::Bytes(b)) => {
                if let Some(sub) = parse_raw_fields_bounded(b, budget) {
                    for (snum, sraw) in sub {
                        if snum == 1 {
                            if let RawField::Bytes(dp) = sraw {
                                attrs.extend(extract_datapoint_attributes(dp, 7, budget));
                            }
                        }
                    }
                }
            }
            // Histogram (9) -> repeated HistogramDataPoint (1) -> attributes (9)
            (9, RawField::Bytes(b)) => {
                if let Some(sub) = parse_raw_fields_bounded(b, budget) {
                    for (snum, sraw) in sub {
                        if snum == 1 {
                            if let RawField::Bytes(dp) = sraw {
                                attrs.extend(extract_datapoint_attributes(dp, 9, budget));
                            }
                        }
                    }
                }
            }
            // ExponentialHistogram (10) -> repeated ExponentialHistogramDataPoint (1) -> attributes (1)
            (10, RawField::Bytes(b)) => {
                if let Some(sub) = parse_raw_fields_bounded(b, budget) {
                    for (snum, sraw) in sub {
                        if snum == 1 {
                            if let RawField::Bytes(dp) = sraw {
                                attrs.extend(extract_datapoint_attributes(dp, 1, budget));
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

fn decode_otlp_log_record(buf: &[u8], budget: &mut usize) -> (Value, usize) {
    let mut obj = Map::new();
    let mut attrs = Vec::new();
    let Some(fields) = parse_raw_fields_bounded(buf, budget) else {
        return (Value::Object(obj), 0);
    };
    for (num, raw) in fields {
        match (num, raw) {
            (3, RawField::Bytes(b)) if is_mostly_printable_utf8(b) => {
                if let Ok(s) = std::str::from_utf8(b) {
                    if !s.is_empty() {
                        obj.insert("severityText".to_string(), Value::String(s.to_string()));
                    }
                }
            }
            (5, RawField::Bytes(b)) => {
                if let Some(any_val) = decode_otlp_any_value(b, 0, budget) {
                    obj.insert("body".to_string(), any_val);
                }
            }
            (6, RawField::Bytes(b)) => {
                if let Some(kv) = decode_otlp_key_value(b, 0, budget) {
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
    (Value::Object(obj), count)
}

fn decode_otlp_item_heuristic(buf: &[u8], budget: &mut usize) -> (Value, usize) {
    // Try metric gauge/sum/histogram first if fields 5/7/9/10 contain structured datapoints,
    // otherwise inspect span/log structures.
    let (metric_val, metric_cnt) = decode_otlp_metric(buf, budget);
    let (span_val, span_cnt) = decode_otlp_span(buf, budget);
    let (log_val, log_cnt) = decode_otlp_log_record(buf, budget);
    if metric_cnt >= span_cnt && metric_cnt >= log_cnt && metric_cnt > 0 {
        (metric_val, metric_cnt)
    } else if span_cnt >= log_cnt && span_cnt > 0 {
        (span_val, span_cnt)
    } else if log_cnt > 0 {
        (log_val, log_cnt)
    } else if !span_val.as_object().map(Map::is_empty).unwrap_or(true) {
        (span_val, 0)
    } else if !metric_val.as_object().map(Map::is_empty).unwrap_or(true) {
        (metric_val, 0)
    } else {
        (log_val, 0)
    }
}

/// Decodes OpenTelemetry Protobuf payloads (`ExportTraceServiceRequest`,
/// `ExportMetricsServiceRequest`, `ExportLogsServiceRequest`) into canonical OTLP JSON so
/// `normalizer::extract_otlp_attribute` extracts named `otel.<key>` attributes automatically.
pub fn decode_otlp_protobuf_for_path(buf: &[u8], path: Option<&str>) -> Option<Value> {
    let mut budget = MAX_PB_FIELDS;
    decode_otlp_protobuf_bounded(buf, OtlpSignal::from_path(path), &mut budget)
}

pub fn decode_otlp_protobuf(buf: &[u8]) -> Option<Value> {
    decode_otlp_protobuf_for_path(buf, None)
}

fn decode_otlp_protobuf_bounded(
    buf: &[u8],
    signal: OtlpSignal,
    budget: &mut usize,
) -> Option<Value> {
    if buf.is_empty() {
        return None;
    }
    let top_fields = parse_raw_fields_bounded(buf, budget)?;
    let mut resource_entries = Vec::new();
    let mut total_otlp_attrs = 0usize;
    let mut saw_structure = false;

    for (num, raw) in top_fields {
        if num != 1 {
            return None;
        }
        let RawField::Bytes(res_buf) = raw else {
            return None;
        };
        let res_fields = parse_raw_fields_bounded(res_buf, budget)?;
        let mut entry = Map::new();
        let mut scopes = Vec::new();
        for (rnum, rraw) in res_fields {
            match (rnum, rraw) {
                (1, RawField::Bytes(b)) => {
                    if let Some((res_val, cnt)) = decode_otlp_resource(b, budget) {
                        total_otlp_attrs += cnt;
                        saw_structure = true;
                        entry.insert("resource".to_string(), res_val);
                    }
                }
                (2, RawField::Bytes(b)) => {
                    if let Some(sc_fields) = parse_raw_fields_bounded(b, budget) {
                        let mut sc_obj = Map::new();
                        let mut items = Vec::new();
                        for (snum, sraw) in sc_fields {
                            match (snum, sraw) {
                                (1, RawField::Bytes(ib)) => {
                                    if let Some((scope_val, cnt)) = decode_otlp_scope(ib, budget) {
                                        total_otlp_attrs += cnt;
                                        saw_structure = true;
                                        sc_obj.insert("scope".to_string(), scope_val);
                                    }
                                }
                                (2, RawField::Bytes(item_b)) => {
                                    let (item_val, cnt) = match signal {
                                        OtlpSignal::Traces => decode_otlp_span(item_b, budget),
                                        OtlpSignal::Metrics => decode_otlp_metric(item_b, budget),
                                        OtlpSignal::Logs => decode_otlp_log_record(item_b, budget),
                                        OtlpSignal::Unknown => {
                                            decode_otlp_item_heuristic(item_b, budget)
                                        }
                                    };
                                    total_otlp_attrs += cnt;
                                    if item_val
                                        .as_object()
                                        .map(|m| !m.is_empty())
                                        .unwrap_or(false)
                                    {
                                        saw_structure = true;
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
                        let items_key = match signal {
                            OtlpSignal::Traces => "spans",
                            OtlpSignal::Metrics => "metrics",
                            OtlpSignal::Logs => "logRecords",
                            OtlpSignal::Unknown => "records",
                        };
                        if !items.is_empty() {
                            sc_obj.insert(items_key.to_string(), Value::Array(items));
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
        let scopes_key = match signal {
            OtlpSignal::Traces => "scopeSpans",
            OtlpSignal::Metrics => "scopeMetrics",
            OtlpSignal::Logs => "scopeLogs",
            OtlpSignal::Unknown => "scopeRecords",
        };
        if !scopes.is_empty() {
            entry.insert(scopes_key.to_string(), Value::Array(scopes));
        }
        if !entry.is_empty() {
            resource_entries.push(Value::Object(entry));
        }
    }

    if resource_entries.is_empty() {
        return None;
    }
    // Under explicit OTLP routes, accept valid 0-attribute exports; under heuristics require >=1 attribute.
    if signal == OtlpSignal::Unknown && total_otlp_attrs == 0 {
        return None;
    }
    if signal != OtlpSignal::Unknown && !saw_structure {
        return None;
    }

    let root_key = match signal {
        OtlpSignal::Traces => "resourceSpans",
        OtlpSignal::Metrics => "resourceMetrics",
        OtlpSignal::Logs => "resourceLogs",
        OtlpSignal::Unknown => "resourceRecords",
    };
    Some(json!({ root_key: resource_entries }))
}

/// Payload codec inside gRPC 5-byte length-prefixed frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrpcPayloadCodec {
    /// Default `application/grpc` or `application/grpc+proto` (OTLP/Protobuf only).
    Proto,
    /// `application/grpc+json` (strict UTF-8 JSON only).
    Json,
}

/// Decodes gRPC 5-byte length-prefixed framing (`[compressed: u8][length: u32 BE][message]`)
/// with bounded cumulative decompression and field budgets. Returns `(decoded_value, is_otlp)`.
pub fn decode_grpc_framed(
    buf: &[u8],
    grpc_encoding: Option<&str>,
    path: Option<&str>,
) -> Option<(Value, bool)> {
    decode_grpc_framed_with_codec(buf, grpc_encoding, path, GrpcPayloadCodec::Proto)
}

pub fn decode_grpc_framed_with_codec(
    buf: &[u8],
    grpc_encoding: Option<&str>,
    path: Option<&str>,
    codec: GrpcPayloadCodec,
) -> Option<(Value, bool)> {
    if buf.len() < 5 {
        return None;
    }
    let signal = OtlpSignal::from_path(path);
    let mut offset = 0usize;
    let mut messages = Vec::new();
    let mut any_otlp = false;
    let mut total_decompressed = 0usize;
    let mut field_budget = MAX_PB_FIELDS;

    while offset < buf.len() {
        if messages.len() >= MAX_GRPC_FRAMES {
            // Do not silently drop trailing frames past the frame limit.
            return None;
        }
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
            let decomp = decompress_payload(raw_msg, enc);
            if !decomp.warnings.is_empty() {
                return None;
            }
            decomp.bytes
        } else {
            raw_msg.to_vec()
        };

        total_decompressed = total_decompressed.checked_add(msg_bytes.len())?;
        if total_decompressed > MAX_GRPC_TOTAL_DECOMPRESSED {
            return None;
        }

        match codec {
            GrpcPayloadCodec::Json => {
                let v = serde_json::from_slice::<Value>(&msg_bytes).ok()?;
                messages.push(v);
            }
            GrpcPayloadCodec::Proto => {
                if let Some(otlp) = decode_otlp_protobuf_bounded(&msg_bytes, signal, &mut field_budget)
                {
                    any_otlp = true;
                    messages.push(otlp);
                } else {
                    let pb = decode_level_bounded(&msg_bytes, 0, &mut field_budget)?;
                    messages.push(pb);
                }
            }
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
