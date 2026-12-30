//! Zero-dependency depth- and node-bounded JSON parser rejecting duplicate keys.

use std::collections::HashSet;

use crate::ipc::IpcError;

use super::json_mini::{JsonVal, MAX_JSON_DEPTH};
use super::json_num::validate_rfc8259_number;
use super::json_str::parse_json_string;

/// Maximum total value nodes permitted per parsed JSON document.
pub const MAX_JSON_NODES: usize = 65_536;

/// Parses compact JSON into [`JsonVal`], rejecting depth > [`MAX_JSON_DEPTH`],
/// node count > [`MAX_JSON_NODES`], duplicate object keys, and trailing bytes.
pub fn parse_json(input: &str) -> Result<JsonVal, IpcError> {
    let mut parser = Parser { src: input, pos: 0, nodes: 0 };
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
    nodes: usize,
}

impl<'a> Parser<'a> {
    #[inline] fn bytes(&self) -> &'a [u8] { self.src.as_bytes() }
    #[inline] fn peek(&self) -> Option<u8> { self.bytes().get(self.pos).copied() }

    fn skip_ws(&mut self) {
        let b = self.bytes();
        while self.pos < b.len() && matches!(b[self.pos], b' ' | b'\t' | b'\r' | b'\n') { self.pos += 1; }
    }

    fn bump_node(&mut self) -> Result<(), IpcError> {
        self.nodes += 1;
        if self.nodes > MAX_JSON_NODES {
            return Err(IpcError::JsonSyntax(format!("json node count exceeds {MAX_JSON_NODES}")));
        }
        Ok(())
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonVal, IpcError> {
        self.bump_node()?;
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

    fn parse_number(&mut self) -> Result<JsonVal, IpcError> {
        let start = self.pos;
        let b = self.bytes();
        while self.pos < b.len() && matches!(b[self.pos], b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E') {
            self.pos += 1;
        }
        let raw = &self.src[start..self.pos];
        if validate_rfc8259_number(raw)? {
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
        let mut seen = HashSet::new();
        if self.peek() == Some(b'}') { self.pos += 1; return Ok(JsonVal::Object(entries)); }
        loop {
            self.skip_ws();
            let key = parse_json_string(self.src, &mut self.pos)?;
            if !seen.insert(key.clone()) {
                return Err(IpcError::JsonSyntax(format!("duplicate object key '{key}'")));
            }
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