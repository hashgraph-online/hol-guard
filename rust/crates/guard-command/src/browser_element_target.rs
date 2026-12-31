//! Tells a page element from a file in an argument named `target`.
//!
//! `target` usually names a file, so it adds the file risk. Playwright MCP also uses the name for
//! the element a click or typing acts on, and fills it with a reference from its last page
//! snapshot, such as `e12` or `f1e12` in a frame. That names no file and no web address. Anything else in the field,
//! such as a selector or a path, keeps the file risk.

use guard_contracts::BrowserIntentV1;
use serde_json::Value;
use std::borrow::Cow;

const TARGET: &str = "target";

/// Whether a browser call's `target` is a reference to an element of the page it acts on.
pub(crate) fn names_element(intent: BrowserIntentV1, arguments: &Value) -> bool {
    matches!(intent, BrowserIntentV1::Interact | BrowserIntentV1::Inspect)
        && arguments
            .get(TARGET)
            .and_then(Value::as_str)
            .is_some_and(is_snapshot_reference)
}

/// Whether `key` is the `target` field and `text` an element reference, so it is no web address.
pub(crate) fn is_element_address(key: &str, text: &str) -> bool {
    key == TARGET && is_snapshot_reference(text)
}

/// `e` and a number, after `f` and a number for an element inside a frame.
fn is_snapshot_reference(text: &str) -> bool {
    let numbered = |part: &str| {
        (1..=9).contains(&part.len()) && part.bytes().all(|byte| byte.is_ascii_digit())
    };
    let element = match text.strip_prefix('f') {
        Some(framed) => match framed.split_once('e') {
            Some((frame, element)) if numbered(frame) => element,
            _ => return false,
        },
        None => match text.strip_prefix('e') {
            Some(element) => element,
            None => return false,
        },
    };
    numbered(element)
}

/// The arguments the file rule reads: without `target` when it names an element.
pub(crate) fn arguments(arguments: &Value, element: bool) -> Cow<'_, Value> {
    without_target(arguments, element, Value::as_object_mut)
}

/// The tool schema the file rule reads: without the `target` property when it names an element.
pub(crate) fn schema(schema: &Value, element: bool) -> Cow<'_, Value> {
    without_target(schema, element, |schema| {
        schema.get_mut("properties")?.as_object_mut()
    })
}

fn without_target(
    value: &Value,
    element: bool,
    fields: fn(&mut Value) -> Option<&mut serde_json::Map<String, Value>>,
) -> Cow<'_, Value> {
    if !element {
        return Cow::Borrowed(value);
    }
    let mut value = value.clone();
    if let Some(fields) = fields(&mut value) {
        fields.remove(TARGET);
    }
    Cow::Owned(value)
}

#[cfg(test)]
#[path = "browser_element_target_tests.rs"]
mod tests;
