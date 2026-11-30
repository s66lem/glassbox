use serde_json::{Map, Number, Value};

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        if end > self.buf.len() {
            return None;
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Some(s)
    }

    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.take(8)?.try_into().ok()?))
    }

    fn i8(&mut self) -> Option<i8> {
        Some(self.u8()? as i8)
    }

    fn i16(&mut self) -> Option<i16> {
        Some(i16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }

    fn i32(&mut self) -> Option<i32> {
        Some(i32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }

    fn i64(&mut self) -> Option<i64> {
        Some(i64::from_be_bytes(self.take(8)?.try_into().ok()?))
    }

    fn str_val(&mut self, len: usize) -> Option<Value> {
        let bytes = self.take(len)?;
        Some(Value::String(String::from_utf8_lossy(bytes).to_string()))
    }

    fn bin_val(&mut self, len: usize) -> Option<Value> {
        let _ = self.take(len)?;
        Some(Value::String(format!("<bytes:{len}>")))
    }

    fn ext_val(&mut self, len: usize) -> Option<Value> {
        let ext_type = self.i8()?;
        let _ = self.take(len)?;
        let mut m = Map::new();
        m.insert("extType".to_string(), Value::Number(Number::from(ext_type)));
        m.insert("bytes".to_string(), Value::Number(Number::from(len)));
        Some(Value::Object(m))
    }

    fn array_val(&mut self, len: usize, depth: usize) -> Option<Value> {
        let mut out = Vec::with_capacity(len.min(1024));
        for _ in 0..len {
            out.push(read_value(self, depth + 1)?);
        }
        Some(Value::Array(out))
    }

    fn map_val(&mut self, len: usize, depth: usize) -> Option<Value> {
        let mut out = Map::new();
        for _ in 0..len {
            let k = read_value(self, depth + 1)?;
            let key_str = match k {
                Value::String(s) => s,
                other => other.to_string(),
            };
            let v = read_value(self, depth + 1)?;
            out.insert(key_str, v);
        }
        Some(Value::Object(out))
    }
}

fn read_value(c: &mut Cursor<'_>, depth: usize) -> Option<Value> {
    if depth > 32 {
        return None;
    }
    let b = c.u8()?;
    match b {
        0x00..=0x7f => Some(Value::Number(Number::from(b))),
        0x80..=0x8f => c.map_val((b & 0x0f) as usize, depth),
        0x90..=0x9f => c.array_val((b & 0x0f) as usize, depth),
        0xa0..=0xbf => c.str_val((b & 0x1f) as usize),
        0xc0 => Some(Value::Null),
        0xc2 => Some(Value::Bool(false)),
        0xc3 => Some(Value::Bool(true)),
        0xc4 => {
            let n = c.u8()? as usize;
            c.bin_val(n)
        }
        0xc5 => {
            let n = c.u16()? as usize;
            c.bin_val(n)
        }
        0xc6 => {
            let n = c.u32()? as usize;
            c.bin_val(n)
        }
        0xc7 => {
            let n = c.u8()? as usize;
            c.ext_val(n)
        }
        0xc8 => {
            let n = c.u16()? as usize;
            c.ext_val(n)
        }
        0xc9 => {
            let n = c.u32()? as usize;
            c.ext_val(n)
        }
        0xca => {
            let v = f32::from_be_bytes(c.take(4)?.try_into().ok()?) as f64;
            Some(Number::from_f64(v).map(Value::Number).unwrap_or(Value::Null))
        }
        0xcb => {
            let v = f64::from_be_bytes(c.take(8)?.try_into().ok()?);
            Some(Number::from_f64(v).map(Value::Number).unwrap_or(Value::Null))
        }
        0xcc => Some(Value::Number(Number::from(c.u8()?))),
        0xcd => Some(Value::Number(Number::from(c.u16()?))),
        0xce => Some(Value::Number(Number::from(c.u32()?))),
        0xcf => Some(Value::Number(Number::from(c.u64()?))),
        0xd0 => Some(Value::Number(Number::from(c.i8()?))),
        0xd1 => Some(Value::Number(Number::from(c.i16()?))),
        0xd2 => Some(Value::Number(Number::from(c.i32()?))),
        0xd3 => Some(Value::Number(Number::from(c.i64()?))),
        0xd4 => c.ext_val(1),
        0xd5 => c.ext_val(2),
        0xd6 => c.ext_val(4),
        0xd7 => c.ext_val(8),
        0xd8 => c.ext_val(16),
        0xd9 => {
            let n = c.u8()? as usize;
            c.str_val(n)
        }
        0xda => {
            let n = c.u16()? as usize;
            c.str_val(n)
        }
        0xdb => {
            let n = c.u32()? as usize;
            c.str_val(n)
        }
        0xdc => {
            let n = c.u16()? as usize;
            c.array_val(n, depth)
        }
        0xdd => {
            let n = c.u32()? as usize;
            c.array_val(n, depth)
        }
        0xde => {
            let n = c.u16()? as usize;
            c.map_val(n, depth)
        }
        0xdf => {
            let n = c.u32()? as usize;
            c.map_val(n, depth)
        }
        0xe0..=0xff => Some(Value::Number(Number::from(b as i8))),
        _ => None,
    }
}

pub fn decode_msgpack(buf: &[u8]) -> Option<Value> {
    if buf.is_empty() {
        return None;
    }
    let mut cursor = Cursor { buf, pos: 0 };
    let val = read_value(&mut cursor, 0)?;
    if cursor.pos != buf.len() {
        return None;
    }
    match val {
        Value::Object(_) | Value::Array(_) => Some(val),
        _ => None,
    }
}
