//! Short values of one page-tool call, put together in every order.
//!
//! The page's own handler decides in which order it uses the fields of a call, so a number split
//! over two fields must be seen whichever half comes first. The page also names the fields, so a
//! field name can be one half as well.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

/// A longer value, or one with spaces, is read as it stands.
const MAX_PIECE: usize = 23;
/// Up to this many values are put together in every order and number. More are paired.
const EVERY_ORDER: usize = 5;
/// A call with more than this is not understood, so no answer for a whole site covers it.
const MAX_PAIRED: usize = 64;

#[derive(Default)]
struct Pieces {
    values: Vec<String>,
    /// Each field name, and how often it stands in the call. One name cannot be both halves unless
    /// it stands there twice.
    names: BTreeMap<String, usize>,
}

impl Pieces {
    fn of<'a>(values: impl Iterator<Item = &'a Value>) -> Self {
        let mut pieces = Self::default();
        values.for_each(|value| pieces.collect(value));
        pieces
    }

    fn collect(&mut self, value: &Value) {
        match value {
            Value::Object(fields) => {
                for (name, value) in fields {
                    if let Some(name) = piece(name) {
                        *self.names.entry(name).or_default() += 1;
                    }
                    self.collect(value);
                }
            }
            Value::Array(items) => items.iter().for_each(|item| self.collect(item)),
            Value::Number(number) => self.values.push(number.to_string()),
            Value::String(text) => match crate::browser_page_tool::inner_json(text) {
                Some(inner) => self.collect(&inner),
                None => self.values.extend(piece(text)),
            },
            _ => {}
        }
    }
}

fn piece(text: &str) -> Option<String> {
    let text = text.trim();
    let short = (1..=MAX_PIECE).contains(&text.len()) && !text.contains(char::is_whitespace);
    short.then(|| text.to_owned())
}

/// Every way to join the short values and field names in `values`, one on each line. `None` when
/// there is nothing to join.
pub(crate) fn joined_pieces<'a>(values: impl Iterator<Item = &'a Value>) -> Option<String> {
    let Pieces { values, names } = Pieces::of(values);
    let mut lines = BTreeSet::new();
    if values.len() <= EVERY_ORDER {
        arrange(&values, &mut Vec::new(), &mut lines);
    } else {
        lines.insert(values.concat());
        lines.insert(values.iter().rev().map(String::as_str).collect());
    }
    let paired: Vec<&String> = values.iter().chain(names.keys()).take(MAX_PAIRED).collect();
    for (at, first) in paired.iter().enumerate() {
        for (other, second) in paired.iter().enumerate() {
            if at != other {
                lines.insert(format!("{first}{second}"));
            }
        }
    }
    for (name, _) in names.iter().filter(|(_, count)| **count > 1) {
        lines.insert(format!("{name}{name}"));
    }
    (!lines.is_empty()).then(|| lines.into_iter().collect::<Vec<_>>().join("\n"))
}

/// Whether every pair of the short values and field names in `values` is read.
pub(crate) fn all_paired<'a>(values: impl Iterator<Item = &'a Value>) -> bool {
    let pieces = Pieces::of(values);
    pieces.values.len() + pieces.names.len() <= MAX_PAIRED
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn joined(call: &Value) -> Vec<String> {
        joined_pieces([call].into_iter())
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn a_field_name_joins_itself_only_when_it_stands_there_twice() {
        let once = json!({"a": {"4821": true}, "b": {"note": true}});
        let twice = json!({"a": {"4821": true}, "b": {"4821": true}});
        assert!(!joined(&once).contains(&"48214821".to_owned()));
        assert!(joined(&twice).contains(&"48214821".to_owned()));
    }
}
