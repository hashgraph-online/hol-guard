//! Tools a page offers to an agent (WebMCP).
//!
//! Listing them is a read. Calling one is an act on the page's own site, done by code the page
//! wrote. The page's name for the tool and its "read only" hint are claims: words in them can make
//! a call stricter, and nothing in them can make it quieter.

use guard_contracts::BrowserStepKindV1;
use serde_json::{Map, Value};

use crate::browser_step_kind::text_step_kind;

/// Driver tools that call a tool of the page, in lower case without the marks between words.
const CALLS: [&str; 2] = ["executewebmcptool", "callpagetool"];
/// Arguments that hold the name the page gave its tool.
const NAME_KEYS: [&str; 4] = ["name", "toolName", "tool_name", "tool"];
/// Arguments the page receives. Some drivers take them as an object and some as JSON text.
const INPUT_KEYS: [&str; 4] = ["arguments", "input", "args", "params"];
/// Arguments that say which tab the call runs in. The page never gets them.
pub(crate) const TAB_KEYS: [&str; 5] = ["tabId", "tab_id", "pageId", "page_id", "pageIdx"];

/// How deep and how far a call's arguments are read. A call past either is not understood.
const MAX_DEPTH: usize = 8;
const MAX_TEXTS: usize = 256;
const MAX_NAME: usize = 128;

/// Whether `operation` is a driver tool that calls a tool the page offers.
pub fn is_page_tool(operation: &str) -> bool {
    CALLS.contains(&plain(operation).as_str())
}

/// The high-stakes step the tool's name or its arguments name, if any.
pub(crate) fn strict_step<'a>(
    argument: impl Fn(&str) -> Option<&'a Value>,
) -> Option<BrowserStepKindV1> {
    let mut texts = Vec::new();
    for key in NAME_KEYS.iter().chain(&INPUT_KEYS) {
        if let Some(value) = argument(key) {
            // What is past the limits stays unread here and is refused by `ordinary_name`.
            let _ = collect(value, 0, &mut texts);
        }
    }
    texts.iter().find_map(|text| text_step_kind(text))
}

/// The one name a call gives, for its card.
pub(crate) fn given_name(arguments: &Map<String, Value>) -> Option<&str> {
    let mut names = NAME_KEYS.iter().filter_map(|key| arguments.get(*key));
    let name = names.next()?.as_str()?;
    (names.next().is_none() && !name.trim().is_empty() && name.len() <= MAX_NAME).then_some(name)
}

/// The name of the page tool a call runs, when Guard understands all of the call and nothing in it
/// names a high-stakes step. Only such a call may be covered by an answer for the whole site.
pub fn ordinary_name<'a>(operation: &str, arguments: &'a Map<String, Value>) -> Option<&'a str> {
    if !is_page_tool(operation) {
        return None;
    }
    let name = given_name(arguments)?;
    let mut texts = Vec::new();
    for (key, value) in arguments {
        let key = key.as_str();
        if INPUT_KEYS.contains(&key) {
            collect(value, 0, &mut texts)?;
        } else if !NAME_KEYS.contains(&key) && !TAB_KEYS.contains(&key) {
            return None;
        }
    }
    if !crate::browser_leak_pieces::all_paired(arguments.values()) {
        return None;
    }
    texts.push(name.to_owned());
    texts
        .iter()
        .all(|text| text_step_kind(text).is_none())
        .then_some(name)
}

/// Every key and text in `value`. JSON written as text is opened, so escapes hide no word.
fn collect(value: &Value, depth: usize, texts: &mut Vec<String>) -> Option<()> {
    if depth > MAX_DEPTH || texts.len() >= MAX_TEXTS {
        return None;
    }
    match value {
        Value::Object(fields) => {
            for (name, value) in fields {
                texts.push(name.clone());
                collect(value, depth + 1, texts)?;
            }
        }
        Value::Array(items) => {
            for item in items {
                collect(item, depth + 1, texts)?;
            }
        }
        Value::String(text) => {
            texts.push(text.clone());
            if let Some(inner) = inner_json(text) {
                collect(&inner, depth + 1, texts)?;
            }
        }
        _ => {}
    }
    Some(())
}

/// The object or list `text` holds as JSON.
pub(crate) fn inner_json(text: &str) -> Option<Value> {
    text.trim_start()
        .starts_with(['{', '['])
        .then(|| serde_json::from_str(text).ok())
        .flatten()
}

/// `name` in lower case without the marks between words.
pub fn plain(name: &str) -> String {
    name.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|character| character.to_ascii_lowercase())
        .collect()
}

#[cfg(test)]
#[path = "browser_page_tool_tests.rs"]
mod tests;
