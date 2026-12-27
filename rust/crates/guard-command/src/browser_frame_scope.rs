//! Which browser calls are aimed at a frame rather than the top page.
//!
//! The page a driver reports is the top one. A frame may belong to another site, so nothing decided
//! from the reported page, a site grant or the local development quiet rule, covers such a call.

use serde_json::{Map, Value};

/// Argument names that aim a call at a frame rather than the top page.
const FRAME_KEYS: [&str; 7] = [
    "frame",
    "frameid",
    "frame_id",
    "framename",
    "frameselector",
    "frame_selector",
    "iframe",
];
/// Argument names that hold an element reference from a page snapshot,
/// including both ends of a drag.
const REF_KEYS: [&str; 5] = ["ref", "element", "uid", "startref", "endref"];
/// How deep the frame screen looks into nested arguments (form field lists).
const MAX_DEPTH: usize = 4;

/// Whether `arguments` aim a call at a frame, by a frame argument or by a reference to an element
/// inside one. Arguments nested too deeply to read count as aimed at a frame.
pub fn frame_scoped(arguments: &Map<String, Value>) -> bool {
    aimed_at_frame(arguments, 0)
}

/// A snapshot reference to an element inside a frame: `f<frame>e<element>`.
fn frame_ref(value: &str) -> bool {
    let Some(rest) = value.strip_prefix('f') else {
        return false;
    };
    let Some((frame, element)) = rest.split_once('e') else {
        return false;
    };
    !frame.is_empty()
        && !element.is_empty()
        && frame.bytes().all(|byte| byte.is_ascii_digit())
        && element.bytes().all(|byte| byte.is_ascii_digit())
}

fn aimed_at_frame(arguments: &Map<String, Value>, depth: usize) -> bool {
    if depth > MAX_DEPTH {
        return true;
    }
    arguments.iter().any(|(key, value)| {
        let key = key.to_ascii_lowercase();
        if FRAME_KEYS.contains(&key.as_str()) && !value.is_null() {
            return true;
        }
        match value {
            Value::String(text) => REF_KEYS.contains(&key.as_str()) && frame_ref(text.trim()),
            Value::Object(nested) => aimed_at_frame(nested, depth + 1),
            Value::Array(items) => items.iter().any(|item| {
                item.as_object()
                    .is_some_and(|nested| aimed_at_frame(nested, depth + 1))
            }),
            _ => false,
        }
    })
}
