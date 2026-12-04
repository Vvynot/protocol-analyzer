//! Small bounded JSON reader for the existing score report schema; rejects duplicate keys.
use std::collections::BTreeMap;
#[derive(Debug)]
pub enum Value {
    Null,
    Bool,
    Number(String),
    String(String),
    Array(Vec<Value>),
    Object(BTreeMap<String, Value>),
}
impl Value {
    pub fn get(&self, k: &str) -> Result<&Value, String> {
        match self {
            Self::Object(m) => m.get(k).ok_or_else(|| format!("Missing {k}")),
            _ => Err("Expected object".into()),
        }
    }
    pub fn string(&self) -> Result<&str, String> {
        match self {
            Self::String(s) => Ok(s),
            _ => Err("Expected string".into()),
        }
    }
    pub fn array(&self) -> Result<&[Value], String> {
        match self {
            Self::Array(a) => Ok(a),
            _ => Err("Expected array".into()),
        }
    }
    pub fn uint(&self) -> Result<u64, String> {
        match self {
            Self::Number(n) => n.parse().map_err(|_| "Expected unsigned integer".into()),
            _ => Err("Expected integer".into()),
        }
    }
    pub fn opt_uint(&self) -> Result<Option<u64>, String> {
        match self {
            Self::Null => Ok(None),
            v => v.uint().map(Some),
        }
    }
    pub fn opt_string(&self) -> Result<Option<String>, String> {
        match self {
            Self::Null => Ok(None),
            v => v.string().map(|s| Some(s.into())),
        }
    }
}
pub fn parse(s: &str) -> Result<Value, String> {
    let mut p = Parser { s, i: 0 };
    let v = p.value(0)?;
    p.ws();
    if p.i != s.len() {
        return Err("Trailing JSON".into());
    }
    Ok(v)
}
struct Parser<'a> {
    s: &'a str,
    i: usize,
}
impl Parser<'_> {
    fn ws(&mut self) {
        while self
            .s
            .as_bytes()
            .get(self.i)
            .is_some_and(|b| matches!(*b, b' ' | b'\t' | b'\r' | b'\n'))
        {
            self.i += 1;
        }
    }
    fn byte(&mut self, b: u8) -> bool {
        self.ws();
        if self.s.as_bytes().get(self.i) == Some(&b) {
            self.i += 1;
            true
        } else {
            false
        }
    }
    fn raw_byte(&mut self, b: u8) -> bool {
        if self.s.as_bytes().get(self.i) == Some(&b) {
            self.i += 1;
            true
        } else {
            false
        }
    }
    fn literal(&mut self, s: &str) -> bool {
        if self.s[self.i..].starts_with(s) {
            self.i += s.len();
            true
        } else {
            false
        }
    }
    fn value(&mut self, depth: usize) -> Result<Value, String> {
        if depth > 32 {
            return Err("JSON nesting limit".into());
        }
        self.ws();
        match self.s.as_bytes().get(self.i).copied() {
            Some(b'"') => Ok(Value::String(self.str()?)),
            Some(b'{') => {
                self.i += 1;
                let mut m = BTreeMap::new();
                if self.byte(b'}') {
                    return Ok(Value::Object(m));
                }
                loop {
                    self.ws();
                    let k = self.str()?;
                    if !self.byte(b':') {
                        return Err("Expected colon".into());
                    }
                    let v = self.value(depth + 1)?;
                    if m.insert(k, v).is_some() {
                        return Err("Duplicate JSON key".into());
                    }
                    if self.byte(b'}') {
                        break;
                    }
                    if !self.byte(b',') {
                        return Err("Expected comma".into());
                    }
                }
                Ok(Value::Object(m))
            }
            Some(b'[') => {
                self.i += 1;
                let mut a = Vec::new();
                if self.byte(b']') {
                    return Ok(Value::Array(a));
                }
                loop {
                    a.push(self.value(depth + 1)?);
                    if self.byte(b']') {
                        break;
                    }
                    if !self.byte(b',') {
                        return Err("Expected comma".into());
                    }
                }
                Ok(Value::Array(a))
            }
            Some(b't') if self.literal("true") => Ok(Value::Bool),
            Some(b'f') if self.literal("false") => Ok(Value::Bool),
            Some(b'n') if self.literal("null") => Ok(Value::Null),
            Some(b'-' | b'0'..=b'9') => {
                let start = self.i;
                if self.raw_byte(b'-') {}
                if self.raw_byte(b'0') {
                    if self
                        .s
                        .as_bytes()
                        .get(self.i)
                        .is_some_and(u8::is_ascii_digit)
                    {
                        return Err("Leading zero".into());
                    }
                } else {
                    let at = self.i;
                    while self
                        .s
                        .as_bytes()
                        .get(self.i)
                        .is_some_and(u8::is_ascii_digit)
                    {
                        self.i += 1;
                    }
                    if at == self.i {
                        return Err("Invalid number".into());
                    }
                }
                if self.raw_byte(b'.') {
                    let at = self.i;
                    while self
                        .s
                        .as_bytes()
                        .get(self.i)
                        .is_some_and(u8::is_ascii_digit)
                    {
                        self.i += 1;
                    }
                    if at == self.i {
                        return Err("Invalid fraction".into());
                    }
                }
                if self
                    .s
                    .as_bytes()
                    .get(self.i)
                    .is_some_and(|b| *b == b'e' || *b == b'E')
                {
                    self.i += 1;
                    if self
                        .s
                        .as_bytes()
                        .get(self.i)
                        .is_some_and(|b| *b == b'+' || *b == b'-')
                    {
                        self.i += 1;
                    }
                    let at = self.i;
                    while self
                        .s
                        .as_bytes()
                        .get(self.i)
                        .is_some_and(u8::is_ascii_digit)
                    {
                        self.i += 1;
                    }
                    if at == self.i {
                        return Err("Invalid exponent".into());
                    }
                }
                Ok(Value::Number(self.s[start..self.i].into()))
            }
            _ => Err("Invalid JSON value".into()),
        }
    }
    fn str(&mut self) -> Result<String, String> {
        if !self.byte(b'"') {
            return Err("Expected string".into());
        }
        let mut out = String::new();
        loop {
            let c = self.s[self.i..]
                .chars()
                .next()
                .ok_or("Unterminated string")?;
            self.i += c.len_utf8();
            match c {
                '"' => break,
                '\\' => {
                    let e = self.s[self.i..].chars().next().ok_or("Incomplete escape")?;
                    self.i += e.len_utf8();
                    match e {
                        '"' | '\\' | '/' => out.push(e),
                        'b' => out.push('\u{8}'),
                        'f' => out.push('\u{c}'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'u' => {
                            let first = self.hex4()?;
                            let n = if (0xd800..=0xdbff).contains(&first) {
                                if !self.literal("\\u") {
                                    return Err("Missing low surrogate".into());
                                }
                                let low = self.hex4()?;
                                if !(0xdc00..=0xdfff).contains(&low) {
                                    return Err("Invalid low surrogate".into());
                                }
                                0x10000 + ((first - 0xd800) << 10) + (low - 0xdc00)
                            } else {
                                first
                            };
                            out.push(char::from_u32(n).ok_or("Invalid unicode")?);
                        }
                        _ => return Err("Invalid escape".into()),
                    }
                }
                c if c < ' ' => return Err("Control in string".into()),
                _ => out.push(c),
            }
        }
        Ok(out)
    }
    fn hex4(&mut self) -> Result<u32, String> {
        let mut n = 0;
        for _ in 0..4 {
            let c = self
                .s
                .as_bytes()
                .get(self.i)
                .copied()
                .ok_or("Short unicode")?;
            self.i += 1;
            n = n * 16 + (c as char).to_digit(16).ok_or("Invalid unicode")?;
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_numbers_and_duplicate_keys() {
        assert_eq!(
            parse("[1  , 0, 2e1]").unwrap().array().unwrap()[0]
                .uint()
                .unwrap(),
            1
        );
        assert!(parse("[01]").is_err());
        assert!(parse("[1 . 2]").is_err());
        assert!(parse("{\"a\": 1, \"a\": 2}").is_err());
        assert!(parse("[1,]").is_err());
    }
}
