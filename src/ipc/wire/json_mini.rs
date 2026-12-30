//! Tiny, zero-dependency, stack-safe compact JSON value representation.
//!
//! Enforces strict nesting depth `<= MAX_JSON_DEPTH` (32) during both
//! parsing and serialization to defeat recursive stack-overflow DoS.

use crate::ipc::IpcError;

pub use super::json_parse::{parse_json, MAX_JSON_NODES};
pub use super::json_ser::{to_json_string, try_to_json_string};

/// Maximum permitted container nesting depth for JSON arrays and objects.
pub const MAX_JSON_DEPTH: usize = 32;

/// Compact zero-dependency JSON value AST.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonVal {
    Null,
    Bool(bool),
    Int(i64),
    Float(String),
    Str(String),
    Array(Vec<JsonVal>),
    Object(Vec<(String, JsonVal)>),
}

impl JsonVal {
    /// Looks up a field on a `JsonVal::Object` (last matching key or first).
    pub fn get(&self, key: &str) -> Option<&JsonVal> {
        match self {
            Self::Object(entries) => {
                entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
            }
            _ => None,
        }
    }

    /// Returns the string slice if this value is `JsonVal::Str`.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Returns the boolean if this value is `JsonVal::Bool`.
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// Returns the integer if this value is `JsonVal::Int`.
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            _ => None,
        }
    }

    /// Returns the numeric value as `f64` for `JsonVal::Int` or `JsonVal::Float`.
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Int(n) => Some(*n as f64),
            Self::Float(s) => s.parse::<f64>().ok(),
            _ => None,
        }
    }

    /// Returns the slice of elements if this value is `JsonVal::Array`.
    pub fn as_array(&self) -> Option<&[JsonVal]> {
        match self {
            Self::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    /// Returns the field pairs if this value is `JsonVal::Object`.
    pub fn as_object(&self) -> Option<&[(String, JsonVal)]> {
        match self {
            Self::Object(entries) => Some(entries.as_slice()),
            _ => None,
        }
    }

    /// Requires a string field from an object, returning `IpcError::InvalidSchema`.
    pub fn req_str(&self, key: &str) -> Result<&str, IpcError> {
        self.get(key)
            .and_then(Self::as_str)
            .ok_or_else(|| IpcError::InvalidSchema(format!("missing string field '{key}'")))
    }

    /// Requires a boolean field from an object.
    pub fn req_bool(&self, key: &str) -> Result<bool, IpcError> {
        self.get(key)
            .and_then(Self::as_bool)
            .ok_or_else(|| IpcError::InvalidSchema(format!("missing bool field '{key}'")))
    }

    /// Requires an integer field from an object.
    pub fn req_i64(&self, key: &str) -> Result<i64, IpcError> {
        self.get(key)
            .and_then(Self::as_i64)
            .ok_or_else(|| IpcError::InvalidSchema(format!("missing int field '{key}'")))
    }

    /// Reads an optional string field (`Null` or absent => `Ok(None)`).
    pub fn opt_str(&self, key: &str) -> Result<Option<String>, IpcError> {
        match self.get(key) {
            None | Some(Self::Null) => Ok(None),
            Some(Self::Str(s)) => Ok(Some(s.clone())),
            Some(_) => Err(IpcError::InvalidSchema(format!(
                "field '{key}' must be string or null"
            ))),
        }
    }

    /// Reads an optional boolean field (`Null` or absent => `Ok(None)`).
    pub fn opt_bool(&self, key: &str) -> Result<Option<bool>, IpcError> {
        match self.get(key) {
            None | Some(Self::Null) => Ok(None),
            Some(Self::Bool(b)) => Ok(Some(*b)),
            Some(_) => Err(IpcError::InvalidSchema(format!(
                "field '{key}' must be bool or null"
            ))),
        }
    }
}
