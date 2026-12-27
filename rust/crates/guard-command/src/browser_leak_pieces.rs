//! Short values of one page-tool call, put together in every order.
//!
//! The page's own handler decides in which order it uses the fields of a call, so a number split
//! over two fields must be seen whichever half comes first. The page also names the fields, so a
//! field name can be one half as well.

use std::collections::BTreeSet;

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
    names: BTreeSet<String>,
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
                    self.names.extend(piece(name));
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
    let paired: Vec<&String> = values.iter().chain(&names).take(MAX_PAIRED).collect();
    for (at, first) in paired.iter().enumerate() {
        for (other, second) in paired.iter().enumerate() {
            if at != other {
                lines.insert(format!("{first}{second}"));
            }
        }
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
