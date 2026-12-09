//! Zero-dependency depth-bounded JSON parser (`depth <= MAX_JSON_DEPTH`).

use crate::ipc::IpcError;

use super::json_mini::{JsonVal, MAX_JSON_DEPTH};
use super::json_str::parse_json_string;

/// Parses a compact JSON document into [`JsonVal`], rejecting nesting deeper
/// than [`MAX_JSON_DEPTH`] (32) and any trailing non-whitespace bytes.
pub fn parse_json(input: &str) -> Result<JsonVal, IpcError> {
    let mut parser = Parser { src: input, pos: 0 };
    parser.skip_ws();
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.src.len() {
        return Err(IpcError::JsonSyntax("trailing bytes after root value".into()));
    }
    Ok(val)
}

struct Parser<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> Parser<'a> {
    #[inline]
    fn bytes(&self) -> &'a [u8] { self.src.as_bytes() }

    #[inline]
    fn peek(&self) -> Option<u8> { self.bytes().get(self.pos).copied() }

    fn skip_ws(&mut self) {
        let b = self.bytes();
        while self.pos < b.len() && matches!(b[self.pos], b' ' | b'\t' | b'\r' | b'\n') {
            self.pos += 1;
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonVal, IpcError> {
        self.skip_ws();
        match self.peek() {
            Some(b'n') => self.expect_lit(b"null").map(|()| JsonVal::Null),
            Some(b't') => self.expect_lit(b"true").map(|()| JsonVal::Bool(true)),
            Some(b'f') => self.expect_lit(b"false").map(|()| JsonVal::Bool(false)),
            Some(b'"') => parse_json_string(self.src, &mut self.pos).map(JsonVal::Str),
            Some(b'[') => self.parse_array(depth),
            Some(b'{') => self.parse_object(depth),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(_) => Err(IpcError::JsonSyntax("unexpected token".into())),
            None => Err(IpcError::JsonSyntax("unexpected end of json".into())),
        }
    }

    fn expect_lit(&mut self, lit: &[u8]) -> Result<(), IpcError> {
        if self.bytes().get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(IpcError::JsonSyntax("invalid literal".into()))
        }
    }

    #[inline]
    fn eat_digits(&mut self) -> usize {
        let start = self.pos;
        let b = self.bytes();
        while matches!(b.get(self.pos), Some(b'0'..=b'9')) { self.pos += 1; }
        self.pos - start
    }

    fn parse_number(&mut self) -> Result<JsonVal, IpcError> {
        let start = self.pos;
        if self.peek() == Some(b'-') { self.pos += 1; }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(IpcError::JsonSyntax("leading zero in number".into()));
                }
            }
            Some(b'1'..=b'9') => { self.eat_digits(); }
            _ => return Err(IpcError::JsonSyntax("invalid number".into())),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if self.eat_digits() == 0 { return Err(IpcError::JsonSyntax("invalid float fraction".into())); }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) { self.pos += 1; }
            if self.eat_digits() == 0 { return Err(IpcError::JsonSyntax("invalid float exponent".into())); }
        }
        let raw = &self.src[start..self.pos];
        if is_float {
            if !raw.parse::<f64>().is_ok_and(f64::is_finite) {
                return Err(IpcError::JsonSyntax("non-finite float".into()));
            }
            return Ok(JsonVal::Float(raw.to_owned()));
        }
        raw.parse::<i64>().map(JsonVal::Int).map_err(|_| IpcError::JsonSyntax("i64 overflow".into()))
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonVal, IpcError> {
        let next = depth + 1;
        if next > MAX_JSON_DEPTH { return Err(IpcError::JsonDepthExceeded { max: MAX_JSON_DEPTH }); }
        self.pos += 1;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') { self.pos += 1; return Ok(JsonVal::Array(items)); }
        loop {
            items.push(self.parse_value(next)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => { self.pos += 1; return Ok(JsonVal::Array(items)); }
                _ => return Err(IpcError::JsonSyntax("expected ',' or ']'".into())),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonVal, IpcError> {
        let next = depth + 1;
        if next > MAX_JSON_DEPTH { return Err(IpcError::JsonDepthExceeded { max: MAX_JSON_DEPTH }); }
        self.pos += 1;
        self.skip_ws();
        let mut entries = Vec::new();
        if self.peek() == Some(b'}') { self.pos += 1; return Ok(JsonVal::Object(entries)); }
        loop {
            self.skip_ws();
            let key = parse_json_string(self.src, &mut self.pos)?;
            self.skip_ws();
            if self.peek() != Some(b':') { return Err(IpcError::JsonSyntax("expected ':'".into())); }
            self.pos += 1;
            entries.push((key, self.parse_value(next)?));
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => { self.pos += 1; return Ok(JsonVal::Object(entries)); }
                _ => return Err(IpcError::JsonSyntax("expected ',' or '}'".into())),
            }
        }
    }
}
