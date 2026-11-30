use serde_json::{Map, Number, Value};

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
                } else {
                    if is_mostly_printable_utf8(slice) {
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
                    }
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
