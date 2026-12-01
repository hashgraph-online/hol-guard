//! A search whose pattern names a credential file.
//!
//! A grep pattern is text to find, not a path to read, so the path screen
//! never looks at it. A pattern that is nothing but the absolute path of a
//! credential file that exists on this machine is still a request about that
//! file: it is how an agent probes a protected location without naming it as
//! a path argument. Ordinary searches for code, identifiers, URLs or relative
//! paths never take this shape, and a pattern with any regular-expression
//! operator in it is a search for text, so both keep the ordinary screen.

use super::policy_enforcement_facts_tools::tool_matches;
use guard_secure_fs::{credential_named_path, sensitive_path_family};
use serde_json::Value;
use std::path::Path;

/// The longest pattern read as a path. A longer one is not a file name.
const MAX_PATTERN_BYTES: usize = 4096;

/// Whether `payload` is a grep call whose whole pattern names an existing
/// credential file by its absolute path.
pub(super) fn pattern_names_credential_file(payload: &Value) -> bool {
    let Some(tool) = payload.get("tool_name").and_then(Value::as_str) else {
        return false;
    };
    if !tool_matches(tool, &["grep", "rg"]) {
        return false;
    }
    let Some(pattern) = payload
        .get("tool_input")
        .and_then(|input| input.get("pattern"))
        .and_then(Value::as_str)
    else {
        return false;
    };
    let Some(path) = literal_absolute_path(pattern) else {
        return false;
    };
    let path = Path::new(&path);
    // The same two name screens a read of the path meets: the credential file
    // families, and a file kept in a credential directory.
    (sensitive_path_family(path).is_some() || credential_named_path(path))
        && path
            .symlink_metadata()
            .is_ok_and(|metadata| metadata.is_file() || metadata.is_symlink())
}

/// The text `pattern` matches when it is a plain absolute path: escapes of
/// punctuation are removed, and any other regular-expression operator,
/// whitespace or relative form means it is not one.
fn literal_absolute_path(pattern: &str) -> Option<String> {
    if pattern.len() > MAX_PATTERN_BYTES {
        return None;
    }
    let mut literal = String::with_capacity(pattern.len());
    let mut characters = pattern.chars();
    while let Some(character) = characters.next() {
        match character {
            '\\' => {
                let escaped = characters.next()?;
                if escaped.is_ascii_alphanumeric() {
                    // `\d`, `\w`, `\s` and the like are classes, not text.
                    return None;
                }
                literal.push(escaped);
            }
            '*' | '+' | '?' | '[' | ']' | '(' | ')' | '{' | '}' | '|' | '^' | '$' => return None,
            character if character.is_whitespace() || character.is_control() => return None,
            character => literal.push(character),
        }
    }
    let path = Path::new(&literal);
    (path.is_absolute() && path.parent().is_some()).then_some(literal)
}

#[cfg(test)]
#[path = "policy_enforcement_facts_search_tests.rs"]
mod tests;
