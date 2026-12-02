use serde_json::{Map, Number, Value};

const MAX_DEPTH: usize = 16;
const MAX_ITEMS: usize = 10_000;

struct CborCursor<'a> {
    buf: &'a [u8],
    pos: usize,
    items: usize,
}

impl<'a> CborCursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self {
            buf,
            pos: 0,
            items: 0,
        }
    }

    fn read_u8(&mut self) -> Option<u8> {
        let b = *self.buf.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn read_slice(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        if end > self.buf.len() {
            return None;
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Some(s)
    }

    fn read_arg(&mut self, info: u8) -> Option<u64> {
        match info {
            0..=23 => Some(info as u64),
            24 => Some(self.read_u8()? as u64),
            25 => Some(u16::from_be_bytes(self.read_slice(2)?.try_into().ok()?) as u64),
            26 => Some(u32::from_be_bytes(self.read_slice(4)?.try_into().ok()?) as u64),
            27 => Some(u64::from_be_bytes(self.read_slice(8)?.try_into().ok()?)),
            _ => None,
        }
    }

    fn decode_value(&mut self, depth: usize) -> Option<Value> {
        if depth > MAX_DEPTH || self.items >= MAX_ITEMS {
            return None;
        }
        self.items += 1;

        let initial = self.read_u8()?;
        let major = initial >> 5;
        let info = initial & 0x1f;

        match major {
            // 0: unsigned integer
            0 => {
                let n = self.read_arg(info)?;
                Some(Value::Number(Number::from(n)))
            }
            // 1: negative integer (-1 - n)
            1 => {
                let n = self.read_arg(info)?;
                if let Ok(ni) = i64::try_from(n) {
                    Some(Value::Number(Number::from(-1i64 - ni)))
                } else {
                    Some(Value::String(format!("-{}", (n as u128) + 1)))
                }
            }
            // 2: byte string
            2 => {
                let bytes = if info == 31 {
                    let mut acc = Vec::new();
                    loop {
                        let peek = *self.buf.get(self.pos)?;
                        if peek == 0xff {
                            self.pos += 1;
                            break;
                        }
                        if (peek >> 5) != 2 || (peek & 0x1f) == 31 {
                            return None;
                        }
                        self.pos += 1;
                        let len = usize::try_from(self.read_arg(peek & 0x1f)?).ok()?;
                        if acc.len().saturating_add(len) > 1024 * 1024 {
                            return None;
                        }
                        acc.extend_from_slice(self.read_slice(len)?);
                    }
                    acc
                } else {
                    let len = usize::try_from(self.read_arg(info)?).ok()?;
                    self.read_slice(len)?.to_vec()
                };
                if let Ok(s) = std::str::from_utf8(&bytes) {
                    if !s.is_empty()
                        && s.chars()
                            .all(|c| c == '\t' || c == '\n' || c == '\r' || (c >= ' ' && c != '\x7f'))
                    {
                        return Some(Value::String(s.to_string()));
                    }
                }
                Some(Value::String(format!("<bytes:{}>", bytes.len())))
            }
            // 3: UTF-8 text string
            3 => {
                if info == 31 {
                    let mut acc = String::new();
                    loop {
                        let peek = *self.buf.get(self.pos)?;
                        if peek == 0xff {
                            self.pos += 1;
                            break;
                        }
                        if (peek >> 5) != 3 || (peek & 0x1f) == 31 {
                            return None;
                        }
                        self.pos += 1;
                        let len = usize::try_from(self.read_arg(peek & 0x1f)?).ok()?;
                        if acc.len().saturating_add(len) > 1024 * 1024 {
                            return None;
                        }
                        let chunk = std::str::from_utf8(self.read_slice(len)?).ok()?;
                        acc.push_str(chunk);
                    }
                    Some(Value::String(acc))
                } else {
                    let len = usize::try_from(self.read_arg(info)?).ok()?;
                    let s = std::str::from_utf8(self.read_slice(len)?).ok()?;
                    Some(Value::String(s.to_string()))
                }
            }
            // 4: array
            4 => {
                let mut arr = Vec::new();
                if info == 31 {
                    loop {
                        let peek = *self.buf.get(self.pos)?;
                        if peek == 0xff {
                            self.pos += 1;
                            break;
                        }
                        arr.push(self.decode_value(depth + 1)?);
                    }
                } else {
                    let len = usize::try_from(self.read_arg(info)?).ok()?;
                    if len > MAX_ITEMS {
                        return None;
                    }
                    arr.reserve(len.min(256));
                    for _ in 0..len {
                        arr.push(self.decode_value(depth + 1)?);
                    }
                }
                Some(Value::Array(arr))
            }
            // 5: map
            5 => {
                let mut map = Map::new();
                if info == 31 {
                    loop {
                        let peek = *self.buf.get(self.pos)?;
                        if peek == 0xff {
                            self.pos += 1;
                            break;
                        }
                        let k = cbor_key_to_string(self.decode_value(depth + 1)?);
                        let v = self.decode_value(depth + 1)?;
                        map.insert(k, v);
                    }
                } else {
                    let len = usize::try_from(self.read_arg(info)?).ok()?;
                    if len > MAX_ITEMS {
                        return None;
                    }
                    for _ in 0..len {
                        let k = cbor_key_to_string(self.decode_value(depth + 1)?);
                        let v = self.decode_value(depth + 1)?;
                        map.insert(k, v);
                    }
                }
                Some(Value::Object(map))
            }
            // 6: semantic tag — unwrap inner value
            6 => {
                let _tag = self.read_arg(info)?;
                self.decode_value(depth + 1)
            }
            // 7: simple values & IEEE 754 floats
            7 => match info {
                20 => Some(Value::Bool(false)),
                21 => Some(Value::Bool(true)),
                22 | 23 => Some(Value::Null),
                24 => {
                    let s = self.read_u8()?;
                    Some(Value::Number(Number::from(s)))
                }
                25 => {
                    let bits = u16::from_be_bytes(self.read_slice(2)?.try_into().ok()?);
                    let f = f16_to_f64(bits);
                    number_or_null(f)
                }
                26 => {
                    let f = f32::from_be_bytes(self.read_slice(4)?.try_into().ok()?) as f64;
                    number_or_null(f)
                }
                27 => {
                    let f = f64::from_be_bytes(self.read_slice(8)?.try_into().ok()?);
                    number_or_null(f)
                }
                0..=19 => Some(Value::Number(Number::from(info))),
                _ => None,
            },
            _ => None,
        }
    }
}

fn cbor_key_to_string(val: Value) -> String {
    match val {
        Value::String(s) => s,
        other => other.to_string(),
    }
}

fn number_or_null(f: f64) -> Option<Value> {
    if f.is_finite() {
        Number::from_f64(f).map(Value::Number)
    } else {
        Some(Value::Null)
    }
}

fn f16_to_f64(bits: u16) -> f64 {
    let sign = if (bits & 0x8000) != 0 { -1.0 } else { 1.0 };
    let exp = ((bits >> 10) & 0x1f) as i32;
    let mant = (bits & 0x03ff) as f64;
    if exp == 0 {
        sign * mant * 2f64.powi(-24)
    } else if exp == 31 {
        if mant == 0.0 {
            sign * f64::INFINITY
        } else {
            f64::NAN
        }
    } else {
        sign * (1.0 + mant / 1024.0) * 2f64.powi(exp - 15)
    }
}

/// Decodes an RFC 8949 CBOR payload into JSON. Requires exact full-buffer consumption
/// and a structured root (Object or Array) to prevent false-positive heuristic matches.
pub fn decode_cbor(buf: &[u8]) -> Option<Value> {
    if buf.is_empty() {
        return None;
    }
    let mut cur = CborCursor::new(buf);
    let val = cur.decode_value(0)?;
    if cur.pos != buf.len() {
        return None;
    }
    match val {
        Value::Object(_) | Value::Array(_) => Some(val),
        _ => None,
    }
}
