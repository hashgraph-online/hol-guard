//! Bounded reads of the configuration files that declare an AI tool's MCP servers.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use serde_json::{Map, Value};

/// The largest configuration file the hook reads. A bigger one keeps the review.
const MAX_CONFIG_BYTES: u64 = 16 * 1024 * 1024;

/// The JSON object a configuration file holds: `Some(None)` when the file does not exist, `None`
/// when it exists but cannot be read as a JSON object within the size bound.
pub(super) fn json_object(path: &Path) -> Option<Option<Map<String, Value>>> {
    let Some(text) = bounded_text(path)? else {
        return Some(None);
    };
    match serde_json::from_str(&text).ok()? {
        Value::Object(map) => Some(Some(map)),
        _ => None,
    }
}

pub(super) fn bounded_text(path: &Path) -> Option<Option<String>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Some(None),
        Err(_) => return None,
    };
    let mut text = String::new();
    file.take(MAX_CONFIG_BYTES + 1)
        .read_to_string(&mut text)
        .ok()?;
    if text.len() as u64 > MAX_CONFIG_BYTES {
        return None;
    }
    Some(Some(text))
}
