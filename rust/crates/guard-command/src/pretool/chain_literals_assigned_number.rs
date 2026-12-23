//! A looked-up number a chain keeps and computes with:
//! `n=$(wc -l < notes.txt); tail -n +$((n-5)) notes.txt`, or the deadline of a
//! wait, `end=$(( $(date +%s) + 60 )); while [ $(date +%s) -lt $end ]; ...`.
//!
//! Arithmetic evaluates the text a name holds, and a subscript in that text,
//! `a[$(cmd)]`, runs the command it names. So `$((n-5))` is only a number when
//! the lookup can print nothing else. The lookups read here are the counts of
//! [`prints_count`] and the line numbers of [`line_number`]; every other value
//! keeps the chain's old reading.
//!
//! The lookup is judged as a command of its own and written in place of the
//! assignment, as [`super`] writes any other. Each later use is written as a
//! number, so it may only stand where which number it is changes nothing Guard
//! decides: printed by `echo` or `printf`, compared by the numeric operators
//! of `[` or `test`, the line count of `head` or `tail`, or the addresses of a
//! `sed -n` script that only prints lines. A second name, `m=$((n+1))`, is held
//! to the same places. Any other use, an operand or a process number, refuses.
//!
//! [`prints_count`]: super::display::compared::counted::prints_count
//! [`line_number`]: super::super::line_number

use super::scan::words_to;
use super::{
    command_begins, commented_or_dollar_quoted, echoed, expansion, exported_name_unread, list_end,
    occurrences, operator_after, operator_before, plain_ahead, plain_name, single_quoted, steers,
    Assignment, Inlined,
};
use crate::pretool::generic::chain_literals::inert::display::compared::{
    counted, NUMERIC_OPERATORS,
};
use crate::shell_structure::arithmetic::{assignment_start, wrapping_close};
use crate::shell_structure::ShellCommandSubstitution;

/// The number each use is written as.
const NUMBER: &str = "12";

/// Words that may stand ahead of a program without being one.
const LEADING_WORDS: [&str; 8] = ["if", "elif", "while", "until", "then", "else", "do", "!"];

/// A range of characters, the end excluded.
type Range = (usize, usize);

/// The first standalone assignment of a looked-up number whose every use is a
/// place for a number; `None` when there is none.
pub(super) fn inline_one(
    chars: &[char],
    masked: &[char],
    spans: &[ShellCommandSubstitution],
) -> Option<Inlined> {
    if commented_or_dollar_quoted(masked, spans) {
        return None;
    }
    // The span scan reads `$((n-5))`, which holds no lookup, as a substitution
    // of its own. It runs nothing, so it is read here as the text it is.
    let written = spans;
    let spans: Vec<ShellCommandSubstitution> = spans
        .iter()
        .filter(|span| {
            !(masked[span.start..].starts_with(&['$', '(', '('])
                && computation_end(masked, &[], span.start) == Some(span.end))
        })
        .cloned()
        .collect();
    let spans = spans.as_slice();
    spans.iter().find_map(|span| {
        let assignment = super::standalone(chars, masked, spans, span)
            .or_else(|| computed(masked, spans, span))
            .filter(|assignment| prints_number(&assignment.body))?;
        inline(chars, masked, written, spans, &assignment)
    })
}

/// The first assignment of a looked-up number alone.
pub(in super::super) fn number_one(command: &str) -> Option<Inlined> {
    let (spans, masked) = super::super::substitution_spans(command)?;
    let chars: Vec<char> = command.chars().collect();
    let masked: Vec<char> = masked.chars().collect();
    (chars.len() == masked.len())
        .then(|| inline_one(&chars, &masked, &spans))
        .flatten()
}

/// Whether `body` can print nothing that arithmetic would run.
fn prints_number(body: &str) -> bool {
    counted::prints_count(body) || super::super::line_number::stand_in(body).is_some()
}

/// `NAME=$(( $(lookup) + 60 ))`: one lookup in an arithmetic that names no
/// variable, as a whole command.
fn computed(
    masked: &[char],
    spans: &[ShellCommandSubstitution],
    span: &ShellCommandSubstitution,
) -> Option<Assignment> {
    let open = (0..span.start)
        .rev()
        .find(|&open| wrapping_close(masked, open).is_some_and(|close| span.end <= close))?;
    let end = wrapping_close(masked, open)? + 1;
    let only_numbers = (open + 3..end - 2)
        .filter(|at| !(span.start..span.end).contains(at))
        .all(|at| masked[at].is_ascii_digit() || " +-*/%()".contains(masked[at]));
    if !only_numbers || span.kind != "dollar" || super::expands(&span.body) {
        return None;
    }
    let name_start = assignment_start(masked, open)?;
    let equals = (name_start..open).find(|&at| masked[at] == '=')?;
    let value_end = end + (open - equals - 1);
    let name: String = masked[name_start..equals].iter().collect();
    if !plain_name(&name) || !plain_ahead(masked, spans, name_start) {
        return None;
    }
    let before = operator_before(masked, name_start)?;
    operator_after(masked, value_end)?;
    Some(Assignment {
        name,
        body: span.body.clone(),
        raw: span.body.clone(),
        name_start,
        value_end,
        before,
    })
}

/// `written` holds the spans as the scan read them.
fn inline(
    chars: &[char],
    masked: &[char],
    written: &[ShellCommandSubstitution],
    spans: &[ShellCommandSubstitution],
    assignment: &Assignment,
) -> Option<Inlined> {
    let from = assignment.value_end;
    let name = &assignment.name;
    if occurrences(masked, name).len() != occurrences(chars, name).len() {
        return None;
    }
    let scope_end = if assignment.before.is_some_and(|(_, and)| and) {
        list_end(masked, spans, from)
    } else {
        masked.len()
    };
    let literal = single_quoted(masked, spans);
    let computations = computations(masked, spans, &literal, from);
    let place = Places::new(masked, spans, &computations);
    let begins = command_begins(masked, written);
    let mut edits: Vec<Range> = Vec::new();
    for at in occurrences(masked, name) {
        // The lookup runs in a subshell, so its own text reads no such name.
        if at < from {
            if at == assignment.name_start
                || !assignment.raw.contains('$') && at > assignment.name_start
            {
                continue;
            }
            return None;
        }
        if let Some(span) = spans.iter().find(|span| span.start <= at && at < span.end) {
            // Another number lookup expands nothing, so `s` in `date +%s` is
            // its own text.
            if span.body.contains(['$', '`']) || !prints_number(&span.body) {
                return None;
            }
            continue;
        }
        if literal[at] {
            return None;
        }
        let computation = computations
            .iter()
            .copied()
            .find(|&(start, end)| start <= at && at < end);
        // An option or a word that spells the name reads no variable, and nor
        // does the `s` printed behind the number in `"$((e - s))s"`.
        if computation.is_none()
            && (computations
                .iter()
                .any(|&(start, end)| end == at && echoed(&place.flat, spans, begins[start], start))
                || super::quoted_escape(masked, spans, at)
                || super::word::plain(chars, written, begins[at], at))
        {
            continue;
        }
        let expanded = expansion(masked, at, name.len());
        let edit = match (computation, expanded) {
            (_, Some(range)) => range,
            (Some(_), None) if masked[at - 1] != '$' && masked[at - 1] != '{' => {
                (at, at + name.len())
            }
            _ => return None,
        };
        let slot = computation.unwrap_or(edit);
        if slot.1 > scope_end || !place.takes_number(slot, true) {
            return None;
        }
        edits.push(edit);
    }
    let last = edits.last()?.1;
    // A computation left with numbers alone is a number.
    for (start, end) in computations {
        let inside = |edit: &Range| start <= edit.0 && edit.1 <= end;
        let settled = (start + 3..end - 2)
            .filter(|at| !edits.iter().any(|edit| edit.0 <= *at && *at < edit.1))
            .all(|at| masked[at].is_ascii_digit() || " +-*/%()".contains(masked[at]));
        if settled && edits.iter().any(inside) {
            edits.retain(|edit| !inside(edit));
            edits.push((start, end));
        }
    }
    edits.sort_unstable();
    if steers(&place.flat, spans, from, last) {
        return None;
    }
    if name.bytes().any(|byte| byte.is_ascii_uppercase())
        && !exported_name_unread(&place.flat, spans, from)
    {
        return None;
    }
    let judged = judged_where_it_runs(chars, masked, spans, assignment)?;
    let mut text: String = chars[..assignment.name_start].iter().collect();
    text.push_str(&assignment.raw);
    let mut cursor = from;
    for (start, end) in edits {
        text.extend(&chars[cursor..start]);
        text.push_str(NUMBER);
        cursor = end;
    }
    text.extend(&chars[cursor..]);
    Some(Inlined {
        text: text.trim().to_owned(),
        judged,
    })
}

/// Each `$(( … ))` after `from` that holds only numbers, names and operators
/// that assign nothing.
fn computations(
    masked: &[char],
    spans: &[ShellCommandSubstitution],
    literal: &[bool],
    from: usize,
) -> Vec<Range> {
    let mut found = Vec::new();
    let mut at = from;
    while at + 3 < masked.len() {
        let opens = masked[at..].starts_with(&['$', '(', '('])
            && !literal[at]
            && masked[at - 1] != '\\'
            && !spans.iter().any(|span| span.start <= at && at < span.end);
        match opens.then(|| computation_end(masked, spans, at)).flatten() {
            Some(end) => {
                found.push((at, end));
                at = end;
            }
            None => at += 1,
        }
    }
    found
}

fn computation_end(
    masked: &[char],
    spans: &[ShellCommandSubstitution],
    open: usize,
) -> Option<usize> {
    let mut depth = 0usize;
    let mut previous = ' ';
    for (at, &character) in masked.iter().enumerate().skip(open + 3) {
        // A lookup inside is judged where it stands once the names are read.
        if spans.iter().any(|span| span.start <= at && at < span.end) {
            previous = ' ';
            continue;
        }
        match character {
            '(' if previous != '$' => depth += 1,
            ')' if depth == 0 => return (masked.get(at + 1) == Some(&')')).then_some(at + 2),
            ')' => depth -= 1,
            // `n++` and `n--` assign.
            '+' | '-' if previous == character => return None,
            c if c.is_ascii_alphanumeric() || " _+-*/%${}".contains(c) => {}
            _ => return None,
        }
        previous = character;
    }
    None
}

/// The chain with each computation and `${NAME}` written as digits, so its
/// parentheses and braces are not read as a group.
struct Places<'a> {
    flat: Vec<char>,
    begins: Vec<usize>,
    spans: &'a [ShellCommandSubstitution],
}

impl<'a> Places<'a> {
    fn new(masked: &[char], spans: &'a [ShellCommandSubstitution], computations: &[Range]) -> Self {
        let mut flat = masked.to_vec();
        for &(start, end) in computations {
            flat[start..end].fill('0');
        }
        for at in 0..flat.len() {
            if flat[at] != '$' || flat.get(at + 1) != Some(&'{') {
                continue;
            }
            let name = flat[at + 2..]
                .iter()
                .take_while(|c| **c == '_' || c.is_ascii_alphanumeric())
                .count();
            if name > 0 && flat.get(at + 2 + name) == Some(&'}') {
                flat[at..at + name + 3].fill('0');
            }
        }
        let begins = command_begins(&flat, spans);
        Self {
            flat,
            begins,
            spans,
        }
    }

    /// Whether the number at `slot` stands where its size decides nothing.
    /// `follow` lets it be the whole value of a second name.
    fn takes_number(&self, slot: Range, follow: bool) -> bool {
        let begin = self.begins[slot.0];
        let word = self.word(slot);
        if echoed(&self.flat, self.spans, begin, slot.0) {
            return true;
        }
        if follow && self.kept_as_number(begin, word, slot) {
            return true;
        }
        let Some(before) = words_to(&self.flat, self.spans, begin, word.0) else {
            return false;
        };
        if self.flat[begin..word.0].iter().any(|c| "<>".contains(*c)) {
            return false;
        }
        let leading = before
            .iter()
            .take_while(|word| LEADING_WORDS.contains(&word.as_str()))
            .count();
        let Some((program, before)) = before[leading..].split_first() else {
            return false;
        };
        let text: String = self.flat[word.0..word.1]
            .iter()
            .filter(|c| **c != '"')
            .collect();
        // What the word holds around the number.
        let whole = self.bare(word) == slot;
        match program.as_str() {
            "[" | "test" => whole && self.compares(program, before, word),
            "head" | "tail" => {
                let last = before.last().map(String::as_str);
                let offset = usize::from(text.starts_with('+'));
                let value = self.bare(word).0 + offset == slot.0 && self.bare(word).1 == slot.1;
                let glued = text.starts_with("-n")
                    && self.bare(word).0 + 2 == slot.0
                    && self.bare(word).1 == slot.1;
                (value && last == Some("-n")) || glued
            }
            "sed" => {
                before.first().is_some_and(|word| word == "-n")
                    && before.len() == 1
                    && self.prints_lines(word)
            }
            _ => false,
        }
    }

    /// `[ LEFT -lt RIGHT ]` with the number on either side.
    fn compares(&self, program: &str, before: &[String], word: Range) -> bool {
        let end = (word.1..self.flat.len())
            .find(|&at| ";&|\n".contains(self.flat[at]))
            .unwrap_or(self.flat.len());
        let Some(after) = words_to(&self.flat, self.spans, word.1, end) else {
            return false;
        };
        let numeric = |word: &String| NUMERIC_OPERATORS.contains(&word.as_str());
        let closed = |rest: &[String]| match program {
            "[" => matches!(rest, [close] if close == "]"),
            _ => rest.is_empty(),
        };
        match before {
            [_, operator] => numeric(operator) && closed(&after),
            [] => after.first().is_some_and(numeric) && after.len() > 1 && closed(&after[2..]),
            _ => false,
        }
    }

    /// Whether the word is a `sed` script of numbers, `$NAME`, `,`, `+`,
    /// `;` and the commands `p` and `q`.
    fn prints_lines(&self, word: Range) -> bool {
        let (start, end) = self.bare(word);
        self.flat[start - 1] == '"'
            && self.flat[start..end].iter().enumerate().all(|(at, c)| {
                c.is_ascii_digit()
                    || ",;pq+".contains(*c)
                    || *c == '$'
                    || self.names_expansion(start + at)
            })
    }

    /// Whether the character at `at` belongs to the name of a `$NAME`.
    fn names_expansion(&self, at: usize) -> bool {
        let named = |c: char| c == '_' || c.is_ascii_alphanumeric();
        let length = self.flat[..=at]
            .iter()
            .rev()
            .take_while(|c| named(**c))
            .count();
        length > 0
            && at
                .checked_sub(length)
                .is_some_and(|dollar| self.flat[dollar] == '$')
    }

    /// `m=$((n+1))` as a whole command, every later use of `m` a place for a
    /// number too.
    fn kept_as_number(&self, begin: usize, word: Range, slot: Range) -> bool {
        let text: String = self.flat[word.0..slot.0].iter().collect();
        let quoted = text.ends_with('"');
        let Some(name) = text.strip_suffix('"').unwrap_or(&text).strip_suffix('=') else {
            return false;
        };
        if !self.flat[begin..word.0]
            .iter()
            .all(|c| c.is_ascii_whitespace())
            || slot.1 + usize::from(quoted) != word.1
            || !super::scan::assignment_name(name)
            || name.contains(['+', '['])
            || !plain_name(name)
            || name.bytes().any(|byte| byte.is_ascii_uppercase())
            || operator_before(&self.flat, word.0).is_none()
            || operator_after(&self.flat, word.1).is_none()
        {
            return false;
        }
        occurrences(&self.flat, name)
            .into_iter()
            .filter(|&at| at != word.0)
            .all(|at| {
                at > word.1
                    && !self
                        .spans
                        .iter()
                        .any(|span| span.start <= at && at < span.end)
                    && expansion(&self.flat, at, name.len())
                        .is_some_and(|slot| self.takes_number(slot, false))
            })
    }

    /// The shell word holding `slot`.
    fn word(&self, slot: Range) -> Range {
        let ends =
            |at: usize| self.flat[at].is_ascii_whitespace() || ";&|<>()".contains(self.flat[at]);
        let start = (0..slot.0)
            .rev()
            .find(|&at| ends(at))
            .map_or(0, |at| at + 1);
        let end = (slot.1..self.flat.len())
            .find(|&at| ends(at))
            .unwrap_or(self.flat.len());
        (start, end)
    }

    /// `word` without the double quotes around the whole of it.
    fn bare(&self, (start, end): Range) -> Range {
        if end - start >= 2 && self.flat[start] == '"' && self.flat[end - 1] == '"' {
            (start + 1, end - 1)
        } else {
            (start, end)
        }
    }
}

/// The assigned command on its own, or behind the commands ahead of it when
/// one of those changes what it runs or reads.
pub(super) fn judged_where_it_runs(
    chars: &[char],
    masked: &[char],
    spans: &[ShellCommandSubstitution],
    assignment: &Assignment,
) -> Option<String> {
    if !steers(masked, spans, 0, assignment.name_start) {
        return Some(assignment.body.clone());
    }
    if spans
        .iter()
        .any(|other| other.start < assignment.name_start)
    {
        return None;
    }
    let prefix: String = chars[..assignment.name_start].iter().collect();
    Some(format!("{prefix}{}", assignment.body))
}

#[cfg(test)]
#[path = "chain_literals_assigned_number_tests.rs"]
mod tests;
