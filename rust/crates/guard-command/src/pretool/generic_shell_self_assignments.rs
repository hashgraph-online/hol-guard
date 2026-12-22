//! Bounded expansion of a command's own plain assignments, for inspection only.
//!
//! Ordinary scripts hold variables whose value names the variable itself (a loop body kept in
//! one, `P="$P:$P/bin"`). Substituting such a value over and over multiplies the text on every
//! round, so each value is entered once per reference and all the work is charged to one budget.

use std::collections::{HashMap, HashSet};

use super::nested::NESTING_DEPTH;

/// Work allowed beyond the command's own length: bytes written and references followed.
pub(super) const EXPANSION_BUDGET: usize = 16 * crate::MAX_COMMAND_BYTES;

/// How deep one value may lead to another.
const MAX_CHAIN: usize = 64;

/// The most values of one name that are read.
const MAX_READINGS: usize = 64;

/// Stands for the `$` of a reference left in place, so a later round does not enter it again.
const HELD: char = '\u{e000}';

/// The expansion passed its budget, so the text the shell would see is not known.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct TooLarge;

/// The readings of `command` with every `$NAME` and `${NAME}` it assigns as a plain `NAME=value`
/// replaced by a value of that name, following values built from other values. A name assigned
/// more than once is read with each of its values in turn, one reading for each; only readings
/// that differ from `command` and from each other are returned.
pub(super) fn with_assignments_expanded(
    command: &str,
    segments: &[Vec<String>],
) -> Result<Vec<String>, TooLarge> {
    let mut values: HashMap<&str, Vec<String>> = HashMap::new();
    // A command is split two ways, so most assignments are seen twice.
    let mut seen: HashSet<&str> = HashSet::new();
    if command.contains('$') {
        for word in segments.iter().flatten() {
            let Some((name, value)) = word.split_once('=') else {
                continue;
            };
            let named = name.starts_with(starts_name) && name.chars().all(continues_name);
            if named && seen.insert(word) {
                values
                    .entry(name)
                    .or_default()
                    .push(value.replace(['\'', '"'], ""));
            }
        }
    }
    if values.is_empty() {
        return Ok(Vec::new());
    }
    let count = values.values().map(Vec::len).max().unwrap_or(0);
    if count > MAX_READINGS {
        return Err(TooLarge);
    }
    let mut expansion = Expansion {
        values: &values,
        first: 0,
        entered: HashMap::new(),
        budget: command.len().saturating_add(EXPANSION_BUDGET),
    };
    let mut readings: Vec<String> = Vec::new();
    for first in 0..count {
        expansion.first = first;
        let reading = expansion.read(command)?;
        if reading != command && !readings.contains(&reading) {
            readings.push(reading);
        }
    }
    Ok(readings)
}

struct Expansion<'a> {
    values: &'a HashMap<&'a str, Vec<String>>,
    /// Which of a name's values this reading starts from.
    first: usize,
    /// How many of a name's values the current chain is inside.
    entered: HashMap<&'a str, usize>,
    budget: usize,
}

impl<'a> Expansion<'a> {
    fn read(&mut self, command: &str) -> Result<String, TooLarge> {
        let mut text = command.to_owned();
        // Another round reads references that only appear once values are joined.
        for _ in 0..NESTING_DEPTH {
            let mut next = String::with_capacity(text.len());
            self.write(&text, &mut next, 0)?;
            if next == text {
                break;
            }
            text = next;
            if !text.contains('$') {
                break;
            }
        }
        Ok(text.replace(HELD, "$"))
    }

    fn write(&mut self, text: &str, out: &mut String, chain: usize) -> Result<(), TooLarge> {
        if chain > MAX_CHAIN {
            return Err(TooLarge);
        }
        let mut rest = text;
        while let Some(at) = rest.find('$') {
            self.push(&rest[..at], out)?;
            rest = &rest[at..];
            let known = reference(rest)
                .and_then(|(name, len)| Some((self.values.get_key_value(name)?, len)));
            let Some(((&name, values), len)) = known else {
                self.push("$", out)?;
                rest = &rest[1..];
                continue;
            };
            let entered = self.entered.get(name).copied().unwrap_or(0);
            if entered < values.len() {
                let value = &values[(self.first + entered) % values.len()];
                self.charge(1)?;
                self.entered.insert(name, entered + 1);
                self.write(value, out, chain + 1)?;
                self.entered.insert(name, entered);
            } else {
                self.charge(HELD.len_utf8())?;
                out.push(HELD);
                self.push(&rest[1..len], out)?;
            }
            rest = &rest[len..];
        }
        self.push(rest, out)
    }

    fn push(&mut self, part: &str, out: &mut String) -> Result<(), TooLarge> {
        self.charge(part.len())?;
        out.push_str(part);
        Ok(())
    }

    fn charge(&mut self, work: usize) -> Result<(), TooLarge> {
        self.budget = self.budget.checked_sub(work).ok_or(TooLarge)?;
        Ok(())
    }
}

/// The name a leading `$NAME` or `${NAME}` refers to, and the length of the reference.
fn reference(text: &str) -> Option<(&str, usize)> {
    let braced = text[1..].starts_with('{');
    let start = 1 + usize::from(braced);
    let name = &text[start..];
    let name = &name[..name.find(|c| !continues_name(c)).unwrap_or(name.len())];
    let end = start + name.len();
    (name.starts_with(starts_name) && (!braced || text[end..].starts_with('}')))
        .then_some((name, end + usize::from(braced)))
}

fn starts_name(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}

fn continues_name(c: char) -> bool {
    starts_name(c) || c.is_ascii_digit()
}

#[cfg(test)]
#[path = "generic_shell_self_assignments_tests.rs"]
mod tests;
