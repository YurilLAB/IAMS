//! A small CBOR reader (RFC 8949) for the subset authenticators produce.
//!
//! Only definite-length integers, byte and text strings, arrays, maps,
//! booleans and null are understood. Tags, floats, indefinite lengths,
//! duplicate map keys and deep nesting are refused, and nothing is allocated
//! from a length that the input does not actually contain.

/// Nesting allowed in attacker-supplied input.
const MAX_DEPTH: usize = 8;

/// A decoded item borrowing from the input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value<'a> {
    /// Major types 0 and 1.
    Int(i64),
    /// Major type 2.
    Bytes(&'a [u8]),
    /// Major type 3.
    Text(&'a str),
    /// Major type 4.
    Array(Vec<Value<'a>>),
    /// Major type 5, in input order.
    Map(Vec<(Value<'a>, Value<'a>)>),
    /// `true` / `false`.
    Bool(bool),
    /// `null`.
    Null,
}

impl<'a> Value<'a> {
    fn get(&self, key: &Value<'_>) -> Option<&Value<'a>> {
        match self {
            Value::Map(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// Map entry with an integer key.
    pub fn int_key(&self, key: i64) -> Option<&Value<'a>> {
        self.get(&Value::Int(key))
    }

    /// Map entry with a text key.
    pub fn text_key(&self, key: &str) -> Option<&Value<'a>> {
        self.get(&Value::Text(key))
    }

    /// Integer value.
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Value::Int(i) => Some(*i),
            _ => None,
        }
    }

    /// Byte-string value.
    pub fn as_bytes(&self) -> Option<&'a [u8]> {
        match self {
            Value::Bytes(b) => Some(b),
            _ => None,
        }
    }
}

/// Decode one item from the front of `input`, returning it and the rest.
pub fn decode_prefix(input: &[u8]) -> Option<(Value<'_>, &[u8])> {
    let mut r = Reader { rest: input };
    let v = r.value(0)?;
    Some((v, r.rest))
}

/// Decode exactly one item; trailing bytes are an error.
pub fn decode(input: &[u8]) -> Option<Value<'_>> {
    match decode_prefix(input)? {
        (v, []) => Some(v),
        _ => None,
    }
}

struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.rest.split_at_checked(n)?;
        self.rest = tail;
        Some(head)
    }

    /// The argument encoded by the low five bits of the initial byte.
    fn argument(&mut self, info: u8) -> Option<u64> {
        let width = match info {
            0..=23 => return Some(u64::from(info)),
            24 => 1,
            25 => 2,
            26 => 4,
            27 => 8,
            // 28-30 are reserved; 31 is indefinite length.
            _ => return None,
        };
        Some(
            self.take(width)?
                .iter()
                .fold(0, |acc, b| (acc << 8) | u64::from(*b)),
        )
    }

    fn value(&mut self, depth: usize) -> Option<Value<'a>> {
        if depth > MAX_DEPTH {
            return None;
        }
        let first = *self.take(1)?.first()?;
        let (major, info) = (first >> 5, first & 0x1f);
        if major == 7 {
            return match info {
                20 => Some(Value::Bool(false)),
                21 => Some(Value::Bool(true)),
                22 => Some(Value::Null),
                _ => None,
            };
        }
        let arg = self.argument(info)?;
        match major {
            0 => i64::try_from(arg).ok().map(Value::Int),
            // -1 - arg cannot overflow once arg fits in an i64.
            1 => i64::try_from(arg).ok().map(|a| Value::Int(-1 - a)),
            2 => self.take(usize::try_from(arg).ok()?).map(Value::Bytes),
            3 => std::str::from_utf8(self.take(usize::try_from(arg).ok()?)?)
                .ok()
                .map(Value::Text),
            4 => {
                // Each element takes at least one byte, so a claimed count
                // larger than the input fails here before looping.
                let n = usize::try_from(arg)
                    .ok()
                    .filter(|n| *n <= self.rest.len())?;
                let mut items = Vec::new();
                for _ in 0..n {
                    items.push(self.value(depth + 1)?);
                }
                Some(Value::Array(items))
            }
            5 => {
                let n = usize::try_from(arg)
                    .ok()
                    .filter(|n| *n <= self.rest.len() / 2)?;
                let mut entries: Vec<(Value<'a>, Value<'a>)> = Vec::new();
                for _ in 0..n {
                    let key = self.value(depth + 1)?;
                    if !matches!(key, Value::Int(_) | Value::Text(_))
                        || entries.iter().any(|(k, _)| *k == key)
                    {
                        return None;
                    }
                    let value = self.value(depth + 1)?;
                    entries.push((key, value));
                }
                Some(Value::Map(entries))
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_rfc8949_appendix_a_examples() {
        for (hex, want) in [
            (&[0x00][..], Value::Int(0)),
            (&[0x17], Value::Int(23)),
            (&[0x18, 0x64], Value::Int(100)),
            (&[0x19, 0x03, 0xe8], Value::Int(1000)),
            (&[0x20], Value::Int(-1)),
            (&[0x39, 0x03, 0xe7], Value::Int(-1000)),
            (&[0x44, 1, 2, 3, 4], Value::Bytes(&[1, 2, 3, 4])),
            (&[0x64, 0x49, 0x45, 0x54, 0x46], Value::Text("IETF")),
            (&[0xf4], Value::Bool(false)),
            (&[0xf5], Value::Bool(true)),
            (&[0xf6], Value::Null),
            (&[0x80], Value::Array(vec![])),
            (
                &[0xa2, 0x01, 0x02, 0x03, 0x04],
                Value::Map(vec![
                    (Value::Int(1), Value::Int(2)),
                    (Value::Int(3), Value::Int(4)),
                ]),
            ),
        ] {
            assert_eq!(decode(hex), Some(want), "{hex:02x?}");
        }
    }

    #[test]
    fn refuses_everything_outside_the_subset() {
        for (bad, why) in [
            (&[][..], "empty"),
            (&[0x00, 0x00], "trailing bytes"),
            (&[0x18], "truncated argument"),
            (&[0x44, 1, 2, 3], "truncated string"),
            (&[0x5f, 0x41, 0x00, 0xff], "indefinite length"),
            (&[0x1c], "reserved length"),
            (&[0xc0, 0x00], "tag"),
            (&[0xf9, 0x3c, 0x00], "float"),
            (&[0x61, 0xff], "invalid UTF-8"),
            (&[0xa2, 0x01, 0x02, 0x01, 0x03], "duplicate key"),
            (&[0xa1, 0x80, 0x00], "array as map key"),
            (
                &[0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
                "huge array",
            ),
            (
                &[0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
                "huge string",
            ),
            (
                &[0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
                "int over i64",
            ),
        ] {
            assert_eq!(decode(bad), None, "{why}");
        }
        // Deep nesting would otherwise overflow the stack.
        let mut deep = vec![0x81; 50_000];
        deep.push(0x00);
        assert_eq!(decode(&deep), None);
    }
}
