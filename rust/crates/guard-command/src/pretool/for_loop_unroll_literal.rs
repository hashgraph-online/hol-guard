//! A body item that gives a name of its own a plain value,
//! `n="${p%%:*}"`, and the later reads of that name.
//!
//! By the time a pass is read, a trim of the loop variable is written out as
//! its value and the loop variable itself is a placeholder, so the item is
//! `n="11"`, or `n=` and the placeholder. The shell then reads the same text
//! wherever the pass says `$n`, so each read is written out as that value and
//! the proofs that follow judge the words the loop ran. The assignment stays
//! in the list.
//!
//! Only a value that is one plain word is followed, and only where the item
//! always runs: at the top of the body, outside any `if` or `while`, and not
//! behind `&&` or `||`. Anything else that may change a followed name keeps
//! the loop's review.

/// The longest value followed. Each value may repeat the ones before it, so
/// without a bound a few items could double their way past any budget.
const MAX_VALUE_BYTES: usize = 1024;

use super::{binding, capture, rebinds, starts_with_keyword, subscript, unquoted, MARKER};

/// The plain values the body's names hold so far.
pub(super) struct Values<'a> {
    /// The loop variable, or `None` for a reader that follows no values.
    loop_name: Option<&'a str>,
    /// How many `if`, `while` and `until` statements are open.
    open: usize,
    held: Vec<(String, String)>,
    /// The other items read so far. One that names a variable may have given
    /// it an attribute, as `declare -i n` does, and the shell then stores
    /// something else than the text a later `n=010` gives it.
    others: Vec<String>,
}

impl<'a> Values<'a> {
    pub(super) fn reading(follows: bool, loop_name: &'a str) -> Self {
        Self {
            loop_name: (follows && !loop_name.is_empty()).then_some(loop_name),
            open: 0,
            held: Vec::new(),
            others: Vec::new(),
        }
    }

    /// Reads one finished item. `joined` says `&&` or `||` stands before it.
    /// `None` when it may change a followed name in a way this cannot tell.
    pub(super) fn follow(&mut self, item: &str, joined: bool, captured: &[String]) -> Option<()> {
        let Some(loop_name) = self.loop_name else {
            return Some(());
        };
        let assigned = plain_assignment(item, loop_name);
        if let Some((ident, value)) = assigned.filter(|_| self.open == 0 && !joined) {
            if captured.iter().any(|kept| kept == ident) {
                return None;
            }
            let bound = |other: &String| rebinds(other, ident) || binds_the_item(other);
            if self.others.iter().any(bound) {
                return None;
            }
            if value.len() > MAX_VALUE_BYTES {
                return None;
            }
            self.held.retain(|(held, _)| held != ident);
            self.held.push((ident.to_owned(), value.to_owned()));
            return Some(());
        }
        let rebound = self.held.iter().any(|(ident, _)| rebinds(item, ident));
        if rebound || !self.held.is_empty() && (binds_the_item(item) || evaluates_a_name(item)) {
            return None;
        }
        if ["if", "while", "until"]
            .iter()
            .any(|opener| starts_with_keyword(item, opener))
        {
            self.open += 1;
        } else if ["fi", "done"]
            .iter()
            .any(|closer| starts_with_keyword(item, closer))
        {
            self.open = self.open.saturating_sub(1);
        }
        self.others.push(item.to_owned());
        Some(())
    }

    /// The value `$ident` reads, with `rest` the unquoted text after it. Digits
    /// written out in front of `<` or `>` would name a descriptor, as in
    /// `${n}0>log`, so a read there is not followed. Neither is one that a `=`
    /// follows in the same word: `x${n}=1` starts a program of that name, and
    /// written out it would read as a setting.
    pub(super) fn read(&self, ident: &str, rest: impl Iterator<Item = char>) -> Option<&str> {
        let word: Vec<char> = rest
            .take_while(|c| !(c.is_whitespace() || matches!(c, ';' | '&' | '|' | '(' | ')')))
            .collect();
        let next = word.iter().find(|c| !c.is_ascii_digit());
        if matches!(next, Some('<' | '>')) || word.contains(&'=') {
            return None;
        }
        self.held
            .iter()
            .find(|(held, _)| held == ident)
            .map(|(_, value)| value.as_str())
    }
}

/// Whether an item reads a name as arithmetic, as written or once the shell
/// removes its quotes.
fn evaluates_a_name(item: &str) -> bool {
    let element = subscript::reads_an_element(item);
    subscript::evaluates_a_name(item, element)
        || subscript::evaluates_a_name(&unquoted(item), element)
}

/// Whether an item may bind the name the loop variable spells, as
/// `declare -i "$p"` does. The placeholder hides which name that is, so no
/// followed name can be ruled out.
fn binds_the_item(item: &str) -> bool {
    item.contains(MARKER) && binding::holds_a_binding_word(item)
}

/// Whether `item` is a whole item [`Values::follow`] reads: `NAME=WORD`.
pub(super) fn standalone(item: &str) -> bool {
    plain_assignment(item.trim(), "").is_some()
}

/// The name and value of an item that is `NAME=WORD` and nothing else, with
/// the quotes around the whole word taken off.
fn plain_assignment<'a>(item: &'a str, loop_name: &str) -> Option<(&'a str, &'a str)> {
    let (ident, word) = item.split_once('=')?;
    if ident == loop_name || !capture::kept_name(ident) {
        return None;
    }
    let value = ['"', '\'']
        .into_iter()
        .find_map(|quote| word.strip_prefix(quote)?.strip_suffix(quote))
        .unwrap_or(word);
    let written = value.replace(MARKER, "");
    let plain = written.is_empty()
        || (super::super::words::safe_value(&written) && !written.contains(['~', '^', '=']));
    (!value.is_empty() && plain).then_some((ident, value))
}

#[cfg(test)]
#[path = "for_loop_unroll_literal_tests.rs"]
mod tests;
