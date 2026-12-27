//! Short values of one page-tool call, put together in every order.
//!
//! The page's own handler decides in which order it uses the fields of a call, so a number split
//! over two fields must be seen whichever half comes first.

use std::collections::BTreeSet;

use serde_json::Value;

/// A longer value, or one with spaces, is read as it stands.
const MAX_PIECE: usize = 23;
/// Up to this many pieces are put together in every order and number. More are paired.
const EVERY_ORDER: usize = 5;
/// A call with more than this is not understood, so no answer for a whole site covers it.
const MAX_PAIRED: usize = 64;

/// Every way to join the short values in `values`, one on each line. `None` for less than two.
pub(crate) fn joined_pieces<'a>(values: impl Iterator<Item = &'a Value>) -> Option<String> {
    let mut pieces = Vec::new();
    for value in values {
        collect(value, &mut pieces);
    }
    if pieces.len() < 2 {
        return None;
    }
    let mut lines = BTreeSet::new();
    if pieces.len() <= EVERY_ORDER {
        arrange(&pieces, &mut Vec::new(), &mut lines);
    } else {
        lines.insert(pieces.concat());
        lines.insert(pieces.iter().rev().map(String::as_str).collect());
        let paired = &pieces[..pieces.len().min(MAX_PAIRED)];
        for (at, first) in paired.iter().enumerate() {
            for (other, second) in paired.iter().enumerate() {
                if at != other {
                    lines.insert(format!("{first}{second}"));
                }
            }
        }
    }
    Some(lines.into_iter().collect::<Vec<_>>().join("\n"))
}

/// Whether every pair of the short values in `values` is read.
pub(crate) fn all_paired<'a>(values: impl Iterator<Item = &'a Value>) -> bool {
    let mut pieces = Vec::new();
    for value in values {
        collect(value, &mut pieces);
    }
    pieces.len() <= MAX_PAIRED
}

fn collect(value: &Value, pieces: &mut Vec<String>) {
    match value {
        Value::Object(fields) => fields.values().for_each(|value| collect(value, pieces)),
        Value::Array(items) => items.iter().for_each(|item| collect(item, pieces)),
        Value::Number(number) => pieces.push(number.to_string()),
        Value::String(text) => {
            if let Some(inner) = crate::browser_page_tool::inner_json(text) {
                return collect(&inner, pieces);
            }
            let text = text.trim();
            if (1..=MAX_PIECE).contains(&text.len()) && !text.contains(char::is_whitespace) {
                pieces.push(text.to_owned());
            }
        }
        _ => {}
    }
}

fn arrange(pieces: &[String], used: &mut Vec<usize>, lines: &mut BTreeSet<String>) {
    if used.len() > 1 {
        lines.insert(used.iter().map(|at| pieces[*at].as_str()).collect());
    }
    for at in 0..pieces.len() {
        if !used.contains(&at) {
            used.push(at);
            arrange(pieces, used, lines);
            used.pop();
        }
    }
}
