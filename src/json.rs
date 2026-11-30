//! Bounded owned JSON shared by persisted state and the future local protocol.
use std::{collections::BTreeSet, error::Error, fmt};

#[derive(Clone, PartialEq, Debug)]
pub(crate) enum Value {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<Value>),
    Object(Vec<(String, Value)>),
}

/// Preserve field order and let encoding validate object keys and limits.
pub(crate) fn object<'a>(fields: impl IntoIterator<Item = (&'a str, Value)>) -> Value {
    Value::Object(
        fields
            .into_iter()
            .map(|(key, value)| (key.into(), value))
            .collect(),
    )
}

pub(crate) fn string(value: impl Into<String>) -> Value {
    Value::String(value.into())
}

#[derive(Clone, Copy)]
pub(crate) struct Limits {
    bytes: usize,
    pub(crate) array: usize,
    values: usize,
    short_control_escapes: bool,
}
impl Limits {
    pub const SNAPSHOT: Self = Self {
        bytes: 67_108_864,
        array: 65_536,
        values: 4_194_304,
        short_control_escapes: false,
    };
    pub const WIRE: Self = Self {
        bytes: 262_144,
        array: 1_024,
        values: 16_384,
        short_control_escapes: true,
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct InvalidJson;
impl fmt::Display for InvalidJson {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid or unsupported JSON state")
    }
}
impl Error for InvalidJson {}
type Result<T> = std::result::Result<T, InvalidJson>;

pub(crate) fn parse(bytes: &[u8], limits: Limits) -> Result<Value> {
    if bytes.len() > limits.bytes {
        return Err(InvalidJson);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| InvalidJson)?;
    let mut parser = Parser {
        text,
        offset: 0,
        values: 0,
        limits,
    };
    let value = parser.value(0)?;
    parser.space();
    if parser.offset != bytes.len() {
        return Err(InvalidJson);
    }
    Ok(value)
}

struct Parser<'a> {
    text: &'a str,
    offset: usize,
    values: usize,
    limits: Limits,
}
impl Parser<'_> {
    fn space(&mut self) {
        while self
            .peek()
            .is_some_and(|b| matches!(b, b' ' | b'\n' | b'\r' | b'\t'))
        {
            self.offset += 1;
        }
    }
    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.offset).copied()
    }
    fn byte(&mut self, expected: u8) -> Result<()> {
        if self.peek() != Some(expected) {
            return Err(InvalidJson);
        }
        self.offset += 1;
        Ok(())
    }
    fn value(&mut self, depth: usize) -> Result<Value> {
        self.space();
        self.values += 1;
        if self.values > self.limits.values {
            return Err(InvalidJson);
        }
        match self.peek().ok_or(InvalidJson)? {
            b'n' => {
                self.literal("null")?;
                Ok(Value::Null)
            }
            b't' => {
                self.literal("true")?;
                Ok(Value::Bool(true))
            }
            b'f' => {
                self.literal("false")?;
                Ok(Value::Bool(false))
            }
            b'"' => self.string(65_536).map(string),
            b'[' => {
                if depth >= 32 {
                    return Err(InvalidJson);
                }
                self.offset += 1;
                self.space();
                let mut out = Vec::new();
                if self.peek() == Some(b']') {
                    self.offset += 1;
                    return Ok(Value::Array(out));
                }
                loop {
                    if out.len() >= self.limits.array {
                        return Err(InvalidJson);
                    }
                    out.push(self.value(depth + 1)?);
                    self.space();
                    if self.peek() == Some(b']') {
                        self.offset += 1;
                        break;
                    }
                    self.byte(b',')?;
                }
                Ok(Value::Array(out))
            }
            b'{' => {
                if depth >= 32 {
                    return Err(InvalidJson);
                }
                self.offset += 1;
                self.space();
                let mut out = Vec::new();
                let mut keys = BTreeSet::new();
                if self.peek() == Some(b'}') {
                    self.offset += 1;
                    return Ok(object([]));
                }
                loop {
                    if out.len() >= 128 {
                        return Err(InvalidJson);
                    }
                    self.space();
                    let key = self.string(128)?;
                    if !keys.insert(key.clone()) {
                        return Err(InvalidJson);
                    }
                    self.space();
                    self.byte(b':')?;
                    out.push((key, self.value(depth + 1)?));
                    self.space();
                    if self.peek() == Some(b'}') {
                        self.offset += 1;
                        break;
                    }
                    self.byte(b',')?;
                }
                Ok(Value::Object(out))
            }
            b'-' | b'0'..=b'9' => {
                let start = self.offset;
                while self
                    .peek()
                    .is_some_and(|b| matches!(b, b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E'))
                {
                    self.offset += 1;
                }
                let token = &self.text[start..self.offset];
                if token.len() > 64 || !number(token.as_bytes()) {
                    return Err(InvalidJson);
                }
                Ok(Value::Number(token.to_owned()))
            }
            _ => Err(InvalidJson),
        }
    }
    fn literal(&mut self, word: &str) -> Result<()> {
        if !self.text[self.offset..].starts_with(word) {
            return Err(InvalidJson);
        }
        self.offset += word.len();
        Ok(())
    }
    fn hex4(&mut self) -> Result<u16> {
        let mut value = 0;
        for _ in 0..4 {
            let byte = self.peek().ok_or(InvalidJson)?;
            let digit = (byte as char).to_digit(16).ok_or(InvalidJson)?;
            value = (value << 4) | digit as u16;
            self.offset += 1;
        }
        Ok(value)
    }
    fn string(&mut self, limit: usize) -> Result<String> {
        self.byte(b'"')?;
        let mut out = String::new();
        loop {
            let byte = self.peek().ok_or(InvalidJson)?;
            if byte == b'"' {
                self.offset += 1;
                return Ok(out);
            }
            let ch = if byte == b'\\' {
                self.offset += 1;
                let escape = self.peek().ok_or(InvalidJson)?;
                self.offset += 1;
                match escape {
                    b'"' => '"',
                    b'\\' => '\\',
                    b'/' => '/',
                    b'b' => '\u{8}',
                    b'f' => '\u{c}',
                    b'n' => '\n',
                    b'r' => '\r',
                    b't' => '\t',
                    b'u' => {
                        let first = self.hex4()?;
                        let code = if (0xd800..=0xdbff).contains(&first) {
                            self.byte(b'\\')?;
                            self.byte(b'u')?;
                            let second = self.hex4()?;
                            if !(0xdc00..=0xdfff).contains(&second) {
                                return Err(InvalidJson);
                            }
                            0x10000 + ((u32::from(first) - 0xd800) << 10) + u32::from(second)
                                - 0xdc00
                        } else {
                            u32::from(first)
                        };
                        char::from_u32(code).ok_or(InvalidJson)?
                    }
                    _ => return Err(InvalidJson),
                }
            } else {
                if byte < 32 {
                    return Err(InvalidJson);
                }
                let ch = self.text[self.offset..].chars().next().ok_or(InvalidJson)?;
                self.offset += ch.len_utf8();
                ch
            };
            if out.len() + ch.len_utf8() > limit {
                return Err(InvalidJson);
            }
            out.push(ch);
        }
    }
}

fn number(bytes: &[u8]) -> bool {
    let mut i = usize::from(bytes.first() == Some(&b'-'));
    match bytes.get(i) {
        Some(b'0') => i += 1,
        Some(b'1'..=b'9') => {
            i += 1;
            while bytes.get(i).is_some_and(u8::is_ascii_digit) {
                i += 1;
            }
        }
        _ => return false,
    }
    if bytes.get(i) == Some(&b'.') {
        i += 1;
        let start = i;
        while bytes.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
        if i == start {
            return false;
        }
    }
    if matches!(bytes.get(i), Some(b'e' | b'E')) {
        i += 1;
        if matches!(bytes.get(i), Some(b'+' | b'-')) {
            i += 1;
        }
        let start = i;
        while bytes.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
        if i == start {
            return false;
        }
    }
    i == bytes.len()
}

pub(crate) fn encode(value: &Value, limits: Limits) -> Result<Vec<u8>> {
    struct Writer {
        out: Vec<u8>,
        values: usize,
        limits: Limits,
    }
    impl Writer {
        fn put(&mut self, bytes: &[u8]) -> Result<()> {
            if bytes.len() > self.limits.bytes - self.out.len() {
                return Err(InvalidJson);
            }
            self.out.extend_from_slice(bytes);
            Ok(())
        }
        fn string(&mut self, s: &str, limit: usize) -> Result<()> {
            if s.len() > limit {
                return Err(InvalidJson);
            }
            self.put(b"\"")?;
            for ch in s.chars() {
                match ch {
                    '"' => self.put(b"\\\"")?,
                    '\\' => self.put(b"\\\\")?,
                    '\u{8}' if self.limits.short_control_escapes => self.put(b"\\b")?,
                    '\t' if self.limits.short_control_escapes => self.put(b"\\t")?,
                    '\n' if self.limits.short_control_escapes => self.put(b"\\n")?,
                    '\u{c}' if self.limits.short_control_escapes => self.put(b"\\f")?,
                    '\r' if self.limits.short_control_escapes => self.put(b"\\r")?,
                    ch if ch < ' ' => self.put(format!("\\u{:04x}", ch as u32).as_bytes())?,
                    ch => {
                        let mut bytes = [0; 4];
                        self.put(ch.encode_utf8(&mut bytes).as_bytes())?;
                    }
                }
            }
            self.put(b"\"")
        }
        fn value(&mut self, value: &Value, depth: usize) -> Result<()> {
            self.values += 1;
            if self.values > self.limits.values {
                return Err(InvalidJson);
            }
            match value {
                Value::Null => self.put(b"null"),
                Value::Bool(true) => self.put(b"true"),
                Value::Bool(false) => self.put(b"false"),
                Value::Number(n) => {
                    if n.len() > 64 || !number(n.as_bytes()) {
                        return Err(InvalidJson);
                    }
                    self.put(n.as_bytes())
                }
                Value::String(s) => self.string(s, 65_536),
                Value::Array(a) => {
                    if depth >= 32 || a.len() > self.limits.array {
                        return Err(InvalidJson);
                    }
                    self.put(b"[")?;
                    for (i, item) in a.iter().enumerate() {
                        if i != 0 {
                            self.put(b",")?;
                        }
                        self.value(item, depth + 1)?;
                    }
                    self.put(b"]")
                }
                Value::Object(o) => {
                    if depth >= 32 || o.len() > 128 {
                        return Err(InvalidJson);
                    }
                    self.put(b"{")?;
                    let mut keys = BTreeSet::new();
                    for (i, (key, item)) in o.iter().enumerate() {
                        if !keys.insert(key) {
                            return Err(InvalidJson);
                        }
                        if i != 0 {
                            self.put(b",")?;
                        }
                        self.string(key, 128)?;
                        self.put(b":")?;
                        self.value(item, depth + 1)?;
                    }
                    self.put(b"}")
                }
            }
        }
    }
    let mut writer = Writer {
        out: Vec::new(),
        values: 0,
        limits,
    };
    writer.value(value, 0)?;
    Ok(writer.out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn json_grammar_unicode_duplicates_and_fixed_limits() {
        let good = r#"{"a":[null,true,false,-0,1.25e+2],"\ud83d\ude00":"\u0000é"}"#;
        let value = parse(good.as_bytes(), Limits::WIRE).unwrap();
        assert_eq!(
            parse(&encode(&value, Limits::WIRE).unwrap(), Limits::WIRE).unwrap(),
            value
        );
        for bad in [
            r#"{"a":0,"\u0061":1}"#,
            r#""\ud800""#,
            "[1,]",
            "01",
            "1.",
            "+1",
            "1e",
            "true false",
            "\u{feff}null",
        ] {
            assert!(parse(bad.as_bytes(), Limits::WIRE).is_err(), "{bad}");
        }
        assert!(parse(&[b'"', 0xff, b'"'], Limits::WIRE).is_err());
        let deep = format!("{}0{}", "[".repeat(33), "]".repeat(33));
        assert!(parse(deep.as_bytes(), Limits::SNAPSHOT).is_err());
        let large = Value::Array(vec![Value::Null; 1025]);
        assert!(encode(&large, Limits::WIRE).is_err());
        let bytes = encode(&large, Limits::SNAPSHOT).unwrap();
        assert!(parse(&bytes, Limits::WIRE).is_err());
        assert_eq!(parse(&bytes, Limits::SNAPSHOT).unwrap(), large);
    }
}
