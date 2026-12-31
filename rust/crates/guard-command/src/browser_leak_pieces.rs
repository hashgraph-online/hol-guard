//! Short values of one page-tool call, put together in every order.
//!
//! The page's own handler decides in which order it uses the fields of a call, so a number split
//! over two fields must be seen whichever half comes first. The page also names the fields, so a
//! field name can be one half as well.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

/// A longer value, or words without a digit, are read as they stand.
const MAX_PIECE: usize = 23;
/// The digits of a longer value are read alone, up to this many. With more of them no answer for a
/// whole site covers the call, so no value with digits is passed over in silence.
const MAX_DIGITS: usize = 64;
/// Up to this many values are put together in every order and number. More are paired.
const EVERY_ORDER: usize = 5;
// The same number bounds the values and names with a digit in a call that a site's answer covers.
// Those are what a number or a code is cut into, so every way to join them is read.
/// A call with more than this is not understood, so no answer for a whole site covers it.
const MAX_PAIRED: usize = 64;

#[derive(Default)]
struct Pieces {
    values: Vec<String>,
    /// Each field name, and how often it stands in the call. One name cannot be both halves unless
    /// it stands there twice.
    names: BTreeMap<String, usize>,
    /// A text here has more digits than Guard reads.
    unread: bool,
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
                    if let Some(name) = self.piece(name) {
                        *self.names.entry(name).or_default() += 1;
                    }
                    self.collect(value);
                }
            }
            Value::Array(items) => items.iter().for_each(|item| self.collect(item)),
            Value::Number(number) => self.values.push(number.to_string()),
            Value::String(text) => match crate::browser_page_tool::inner_json(text) {
                Some(inner) => self.collect(&inner),
                None => {
                    let piece = self.piece(text);
                    self.values.extend(piece);
                }
            },
            _ => {}
        }
    }

    fn piece(&mut self, text: &str) -> Option<String> {
        let text = text.trim();
        let short = |text: &str| (1..=MAX_PIECE).contains(&text.len());
        if short(text) && !text.contains(char::is_whitespace) {
            return Some(text.to_owned());
        }
        // A page can drop the spaces and marks inside a part of a number, so they do not hide it.
        if !text.contains(char::is_numeric) {
            return None;
        }
        let bare: String = text.chars().filter(|c| c.is_alphanumeric()).collect();
        if short(&bare) {
            return Some(bare);
        }
        // Of a longer text only the digits can be a part, so a long wrapping hides none.
        let digits: String = bare.chars().filter(|c| c.is_numeric()).collect();
        self.unread |= digits.len() > MAX_DIGITS;
        (1..=MAX_DIGITS).contains(&digits.len()).then_some(digits)
    }
}

/// Every way to join the short values and field names in `values`, one on each line. `None` when
/// there is nothing to join.
pub(crate) fn joined_pieces<'a>(values: impl Iterator<Item = &'a Value>) -> Option<String> {
    let Pieces { values, names, .. } = Pieces::of(values);
    let mut lines = BTreeSet::new();
    if values.len() <= EVERY_ORDER {
        arrange(&values, &mut Vec::new(), &mut lines);
    } else {
        lines.insert(values.concat());
        lines.insert(values.iter().rev().map(String::as_str).collect());
    }
    let digits = with_digit(&values, &names);
    if digits.len() <= EVERY_ORDER {
        arrange(&digits, &mut Vec::new(), &mut lines);
        // Letters around the digits do not hide a number, in one part or in several.
        let bare: Vec<String> = digits
            .iter()
            .map(|text| text.chars().filter(|c| c.is_numeric()).collect())
            .collect();
        arrange(&bare, &mut Vec::new(), &mut lines);
        lines.extend(bare);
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

/// Whether every pair of the short values and field names in `values` is read, and every order of
/// those with a digit.
pub(crate) fn all_read<'a>(values: impl Iterator<Item = &'a Value>) -> bool {
    let pieces = Pieces::of(values);
    !pieces.unread
        && pieces.values.len() + pieces.names.len() <= MAX_PAIRED
        && with_digit(&pieces.values, &pieces.names).len() <= EVERY_ORDER
}

/// The values and names that hold a digit. A name stands here as often as in the call.
fn with_digit(values: &[String], names: &BTreeMap<String, usize>) -> Vec<String> {
    let names = names
        .iter()
        .flat_map(|(name, count)| std::iter::repeat_n(name, *count));
    let all = values.iter().chain(names);
    all.filter(|text| text.contains(char::is_numeric))
        .cloned()
        .collect()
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

    /// Words around the parts of a number do not hide it, in any order. With more parts than Guard
    /// puts together, no answer for the site covers the call.
    #[test]
    fn a_number_cut_in_three_is_read_among_other_values() {
        let call = json!({"a": "482", "b": "red", "c": "17", "d": "blue", "e": "906",
            "f": "green", "g": "pink"});
        assert!(joined(&call).contains(&"90648217".to_owned()));
        assert!(all_read([&call].into_iter()));
        assert!(!all_read([&json!([4, 8, 2, 1, 7, 9])].into_iter()));
    }

    /// Letters around the digits of a part do not hide the number, in one value or in several.
    #[test]
    fn letters_around_the_digits_do_not_hide_a_number() {
        let split = json!({"query": ["a234b", "x", "c567", "y", "890d", "z"]});
        assert!(joined(&split).contains(&"567890234".to_owned()));
        let word = "a".repeat(30);
        let long =
            json!({"query": [format!("{word}234"), "x", format!("567{word}"), "y", "890", "z"]});
        assert!(joined(&long).contains(&"567890234".to_owned()));
        let wrapped = |count: usize| json!({"query": format!("{}a{}", "7".repeat(count), "3")});
        assert!(joined(&wrapped(23)).contains(&format!("{}3", "7".repeat(23))));
        assert!(all_read([&wrapped(63)].into_iter()));
        assert!(!all_read([&wrapped(64)].into_iter()));
        let whole = json!({"query": "a567b890c234"});
        assert!(joined(&whole).contains(&"567890234".to_owned()));
    }

    /// Spaces and marks inside a part do not hide it either, and such a part counts as one.
    #[test]
    fn a_part_with_spaces_or_marks_is_still_a_part() {
        let padded = format!("8 {} 90", "- ".repeat(20));
        let call = json!({"query": ["2 34", "x", "5 67", "y", padded, "z"]});
        assert!(joined(&call).contains(&"567890234".to_owned()));
        assert!(all_read([&call].into_iter()));
        let many = json!(["1 2", "3 4", "5 6", "7 8", "9 0", "1 3"]);
        assert!(!all_read([&many].into_iter()));
        assert_eq!(
            joined(&json!(["red shoes", "blue hat"])),
            Vec::<String>::new()
        );
    }
}
