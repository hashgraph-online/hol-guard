//! Bounded expansion of a command's own plain assignments, for inspection only.
//!
//! Ordinary scripts hold variables whose value names the variable itself (a loop body kept in
//! one, `P="$P:$P/bin"`). Substituting such a value over and over multiplies the text on every
//! round, so each value is entered once per reference and all the work is charged to one budget.

use std::collections::{BTreeMap, HashMap, HashSet};

use super::nested::{may_run_named_program, NESTING_DEPTH};
use super::SURFACE_SCHEMES;

/// Work allowed beyond the command's own length: bytes written and references followed.
pub(super) const EXPANSION_BUDGET: usize = 16 * crate::MAX_COMMAND_BYTES;

/// How deep one value may lead to another.
const MAX_CHAIN: usize = 64;

/// The most values of one name that are read.
const MAX_READINGS: usize = 64;

/// The most ways one command's values are combined.
const MAX_MIXES: usize = 256;

/// The expansion passed its budget, so the text the shell would see is not known.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct TooLarge;

/// What a command says once its own assignments are read into it.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Readings {
    /// The whole text, with each name's values taken in turn.
    pub(super) texts: Vec<String>,
    /// The words of single commands that use several reassigned names, with every mix of their
    /// values: which one each name holds depends on order and branches this check does not follow.
    pub(super) commands: Vec<Vec<String>>,
}

/// The readings of `command` with every `$NAME` and `${NAME}` it assigns as a plain `NAME=value`
/// replaced by a value of that name, following values built from other values. A name assigned
/// more than once is read with each of its values in turn, one reading for each; only readings
/// that differ from `command` and from each other are returned.
pub(super) fn with_assignments_expanded(
    command: &str,
    segments: &[Vec<String>],
) -> Result<Readings, TooLarge> {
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
        return Ok(Readings::default());
    }
    let count = values.values().map(Vec::len).max().unwrap_or(0);
    // Nothing here can open an address, so neither the mixes nor a long list of values matter.
    let may_open = segments.iter().any(|words| may_run_named_program(words));
    if count > MAX_READINGS {
        return if may_open {
            Err(TooLarge)
        } else {
            Ok(Readings::default())
        };
    }
    let held = ('\u{e000}'..='\u{f8ff}')
        .chain('\u{f0000}'..='\u{ffffd}')
        .find(|marker| !command.contains(*marker))
        .ok_or(TooLarge)?;
    let mut expansion = Expansion {
        values: &values,
        first: 0,
        mix: BTreeMap::new(),
        held,
        entered: HashMap::new(),
        budget: command.len().saturating_add(EXPANSION_BUDGET),
    };
    let mut texts: Vec<String> = Vec::new();
    for first in 0..count {
        expansion.first = first;
        let reading = expansion.read(command)?;
        if reading != command && !texts.contains(&reading) {
            texts.push(reading);
        }
    }
    let commands = if may_open {
        expansion.mixed(segments)?
    } else {
        Vec::new()
    };
    Ok(Readings { texts, commands })
}

struct Expansion<'a> {
    values: &'a HashMap<&'a str, Vec<String>>,
    /// Which of a name's values this reading starts from.
    first: usize,
    /// The names that start from a value of their own instead.
    mix: BTreeMap<&'a str, usize>,
    /// Stands for the `$` of a reference left in place, so a later round does not enter it
    /// again. The command does not contain it.
    held: char,
    /// How many of a name's values the current chain is inside.
    entered: HashMap<&'a str, usize>,
    budget: usize,
}

impl<'a> Expansion<'a> {
    /// Every mix of values for each command that uses more than one reassigned name and whose
    /// text could spell an address.
    fn mixed(&mut self, segments: &[Vec<String>]) -> Result<Vec<Vec<String>>, TooLarge> {
        let mut commands: Vec<Vec<String>> = Vec::new();
        let mut read: HashSet<Vec<String>> = HashSet::new();
        let mut seen: HashSet<&[String]> = HashSet::new();
        for words in segments {
            if !seen.insert(words.as_slice()) {
                continue;
            }
            let (names, spells) = self.reassigned_names(words)?;
            if names.len() < 2 || !spells {
                continue;
            }
            let mixes = names
                .iter()
                .try_fold(1usize, |mixes, name| {
                    mixes.checked_mul(self.values[name].len())
                })
                .filter(|mixes| *mixes <= MAX_MIXES)
                .ok_or(TooLarge)?;
            for mut mix in 0..mixes {
                self.mix.clear();
                for name in &names {
                    let count = self.values[name].len();
                    self.mix.insert(*name, mix % count);
                    mix /= count;
                }
                let mixed = words
                    .iter()
                    .map(|word| self.read(word))
                    .collect::<Result<Vec<_>, _>>()?;
                // An unquoted variable is split at its blanks, so `$RUN` may hold `sudo open`.
                // A word written with a blank was quoted and stays whole.
                let split = words
                    .iter()
                    .zip(&mixed)
                    .flat_map(|(written, word)| {
                        if written.contains(char::is_whitespace) {
                            vec![word.clone()]
                        } else {
                            word.split_whitespace().map(str::to_owned).collect()
                        }
                    })
                    .collect();
                for reading in [mixed, split] {
                    if read.insert(reading.clone()) {
                        commands.push(reading);
                    }
                }
            }
        }
        self.mix.clear();
        Ok(commands)
    }

    /// The names with several values that `words` refer to, directly or through other values, and
    /// whether all that text together has the characters of one of [`SURFACE_SCHEMES`] and its
    /// colon. Without them no mix of the values is an address, however many there are.
    fn reassigned_names(&mut self, words: &[String]) -> Result<(Vec<&'a str>, bool), TooLarge> {
        let values = self.values;
        let mut found: Vec<&'a str> = Vec::new();
        let mut reached: HashSet<&'a str> = HashSet::new();
        let mut pending: Vec<&str> = words.iter().map(String::as_str).collect();
        let mut letters: HashSet<char> = HashSet::new();
        while let Some(text) = pending.pop() {
            letters.extend(text.chars().map(|c| c.to_ascii_lowercase()));
            for (at, _) in text.match_indices('$') {
                let Some((&name, held)) =
                    reference(&text[at..]).and_then(|(name, _)| values.get_key_value(name))
                else {
                    continue;
                };
                self.charge(name.len())?;
                if !reached.insert(name) {
                    continue;
                }
                if held.len() > 1 {
                    found.push(name);
                }
                for value in held {
                    self.charge(value.len())?;
                    pending.push(value);
                }
            }
        }
        // A backslash may start an escape that stands for any character.
        let spells = letters.contains(&'\\')
            || letters.contains(&':')
                && SURFACE_SCHEMES
                    .iter()
                    .any(|scheme| scheme.chars().all(|c| letters.contains(&c)));
        Ok((found, spells))
    }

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
        Ok(text.replace(self.held, "$"))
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
                let first = self.mix.get(name).copied().unwrap_or(self.first);
                let value = &values[(first + entered) % values.len()];
                self.charge(len)?;
                self.entered.insert(name, entered + 1);
                self.write(value, out, chain + 1)?;
                self.entered.insert(name, entered);
            } else {
                self.charge(self.held.len_utf8())?;
                out.push(self.held);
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

/// Whether the scheme of the address in `word` comes from a variable or a substitution, as in
/// `$A://x`, `${A:-b}:x` or `$A$(printf :)//x`. A path under one, such as `$HOME/x`, does not.
/// `$A//x` is an address only when `A` holds a colon, so `colon` tells whether the command has
/// one to give it.
pub(super) fn scheme_from_shell(word: &str, colon: bool) -> bool {
    let mut filled = false;
    let mut substituted = false;
    let mut depth = 0_usize;
    let mut quoted = false;
    let mut chars = word.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '`' => {
                quoted = !quoted;
                filled = true;
                substituted = true;
            }
            _ if quoted => {}
            '$' => {
                filled = true;
                substituted |= depth == 0 && chars.peek() == Some(&'(');
                if chars.next_if(|c| matches!(c, '{' | '(')).is_some() {
                    depth += 1;
                }
            }
            '{' | '(' if depth > 0 => depth += 1,
            '}' | ')' if depth > 0 => depth -= 1,
            _ if depth > 0 => {}
            ':' => return filled,
            '/' => return filled && (substituted || colon) && chars.peek() == Some(&'/'),
            _ => {}
        }
    }
    false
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
