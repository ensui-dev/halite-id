//! A minimal CBOR (RFC 8949) reader for WebAuthn: unsigned and negative integers, byte
//! and text strings, arrays and maps, booleans and null. Definite lengths only (WebAuthn
//! requires them), nesting limited, every length checked against the input.

/// A decoded CBOR value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// An integer (unsigned or negative).
    Int(i128),
    /// A byte string.
    Bytes(Vec<u8>),
    /// A text string.
    Text(String),
    /// An array.
    Array(Vec<Value>),
    /// A map, in the order given.
    Map(Vec<(Value, Value)>),
    /// true / false.
    Bool(bool),
    /// null.
    Null,
}

impl Value {
    /// The value under an integer key of a map.
    #[must_use]
    pub fn get_int(&self, key: i128) -> Option<&Value> {
        match self {
            Self::Map(m) => m.iter().find(|(k, _)| *k == Self::Int(key)).map(|(_, v)| v),
            _ => None,
        }
    }

    /// The value under a text key of a map.
    #[must_use]
    pub fn get_text(&self, key: &str) -> Option<&Value> {
        match self {
            Self::Map(m) => m.iter().find(|(k, _)| matches!(k, Self::Text(t) if t == key)).map(|(_, v)| v),
            _ => None,
        }
    }
}

const MAX_DEPTH: usize = 8;

/// Decodes one value from the start of `input`; returns it and the number of bytes used.
///
/// # Errors
/// A short description of what's wrong.
pub fn decode(input: &[u8]) -> Result<(Value, usize), &'static str> {
    let mut pos = 0;
    let v = item(input, &mut pos, 0)?;
    Ok((v, pos))
}

fn take<'a>(input: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8], &'static str> {
    let end = pos.checked_add(n).ok_or("length overflow")?;
    let s = input.get(*pos..end).ok_or("truncated")?;
    *pos = end;
    Ok(s)
}

fn argument(input: &[u8], pos: &mut usize, info: u8) -> Result<u64, &'static str> {
    Ok(match info {
        0..=23 => u64::from(info),
        24 => u64::from(take(input, pos, 1)?[0]),
        25 => u64::from(u16::from_be_bytes(take(input, pos, 2)?.try_into().map_err(|_| "truncated")?)),
        26 => u64::from(u32::from_be_bytes(take(input, pos, 4)?.try_into().map_err(|_| "truncated")?)),
        27 => u64::from_be_bytes(take(input, pos, 8)?.try_into().map_err(|_| "truncated")?),
        _ => return Err("indefinite lengths and reserved values aren't allowed"),
    })
}

fn item(input: &[u8], pos: &mut usize, depth: usize) -> Result<Value, &'static str> {
    if depth > MAX_DEPTH {
        return Err("nested too deeply");
    }
    let first = take(input, pos, 1)?[0];
    let (major, info) = (first >> 5, first & 0x1f);
    if major == 7 {
        return match info {
            20 => Ok(Value::Bool(false)),
            21 => Ok(Value::Bool(true)),
            22 => Ok(Value::Null),
            _ => Err("unsupported simple value or float"),
        };
    }
    let arg = argument(input, pos, info)?;
    let len = || usize::try_from(arg).map_err(|_| "too long");
    Ok(match major {
        0 => Value::Int(i128::from(arg)),
        1 => Value::Int(-1 - i128::from(arg)),
        2 => Value::Bytes(take(input, pos, len()?)?.to_vec()),
        3 => Value::Text(
            String::from_utf8(take(input, pos, len()?)?.to_vec()).map_err(|_| "text isn't UTF-8")?,
        ),
        4 => {
            let n = len()?;
            if n > input.len() {
                return Err("truncated");
            }
            let mut items = Vec::with_capacity(n);
            for _ in 0..n {
                items.push(item(input, pos, depth + 1)?);
            }
            Value::Array(items)
        }
        5 => {
            let n = len()?;
            if n > input.len() {
                return Err("truncated");
            }
            let mut pairs = Vec::with_capacity(n);
            for _ in 0..n {
                let k = item(input, pos, depth + 1)?;
                let v = item(input, pos, depth + 1)?;
                pairs.push((k, v));
            }
            Value::Map(pairs)
        }
        _ => return Err("tags aren't supported"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_the_rfc_examples() {
        assert_eq!(decode(&[0x00]).unwrap().0, Value::Int(0));
        assert_eq!(decode(&[0x18, 0x64]).unwrap().0, Value::Int(100));
        assert_eq!(decode(&[0x20]).unwrap().0, Value::Int(-1));
        assert_eq!(decode(&[0x38, 0x63]).unwrap().0, Value::Int(-100));
        assert_eq!(decode(&[0x43, 1, 2, 3]).unwrap().0, Value::Bytes(vec![1, 2, 3]));
        assert_eq!(decode(&[0x64, b'I', b'E', b'T', b'F']).unwrap().0, Value::Text("IETF".into()));
        assert_eq!(
            decode(&[0x83, 1, 2, 3]).unwrap().0,
            Value::Array(vec![Value::Int(1), Value::Int(2), Value::Int(3)])
        );
        let (m, used) = decode(&[0xa2, 0x01, 0x02, 0x63, b'f', b'm', b't', 0xf6, 0xff]).unwrap();
        assert_eq!(used, 8, "stops after the first value");
        assert_eq!(m.get_int(1), Some(&Value::Int(2)));
        assert_eq!(m.get_text("fmt"), Some(&Value::Null));
    }

    #[test]
    fn refuses_bad_input() {
        assert!(decode(&[0x43, 1, 2]).is_err(), "truncated bytes");
        assert!(decode(&[0x5f]).is_err(), "indefinite length");
        assert!(
            decode(&[0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]).is_err(),
            "absurd array length"
        );
        assert!(decode(&[0xc0, 0x00]).is_err(), "tags");
        let deep: Vec<u8> = std::iter::repeat_n(0x81, 20).chain([0x00]).collect();
        assert!(decode(&deep).is_err(), "too deep");
        assert!(decode(&[]).is_err());
    }
}
