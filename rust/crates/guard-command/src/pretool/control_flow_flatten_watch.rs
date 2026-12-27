//! `while true; do s=$(QUERY); [ "$s" != "$p" ] && { echo "$s"; p=$s; }; sleep N; done`,
//! a watch.
//!
//! A poll (see [`super::poll`]) leaves on its first yes. A watch prints what
//! it reads as it goes: it may compare the fresh value with the one the pass
//! before it kept, print from inside a condition, leave from more than one
//! place, or never leave at all. It is tried only when the poll reading gives
//! up, and it reads less: every pass binds at least one lookup and sleeps at
//! least once, and besides those a body may hold only tests, `echo` and
//! `printf`, and a copy of a value this pass read (`p=$s`).
//!
//! One pass then stands for all of them. A copy is the only thing a pass
//! leaves behind, and the only place a copied name may be read is a string
//! comparison inside `[` or `test`, which prints nothing and opens nothing
//! whatever the value is. Nothing else may read one: not a print, not a
//! lookup, not the step on the way out, and not the list after the loop. So
//! the flat list leaves the copy out: it would only say that a value the list
//! already holds is held twice. Every other step of every arm stands in it,
//! and each command in it still faces the ordinary proofs.

use std::borrow::Cow;

use super::super::for_loop_unroll::body::{body_items_keeping_assignments, pipeline_stages};
use super::super::for_loop_unroll::counted;
use super::loops::{only_waits, opens_no_file, trailing_list};
use super::poll::{
    asks, bound_value, case, changes_state, leaves_poll, plain_step, reads_name, reads_only,
    starts_with_control,
};
use super::{assemble, collect, MAX_FLATTENED_BYTES};
use crate::pretool::generic::chain_literals::shell_variable::ordinary_shell_variable;
use crate::pretool::printf_words::each_printf_only_prints;

#[path = "control_flow_flatten_watch_words.rs"]
mod words;
use words::{after_word, copied_names, copy, is_name, may_read, pauses, plain_word, quoted_name};

type Steps = Vec<(String, &'static str)>;

/// What the loop's opening line says about its passes.
struct Header<'a> {
    /// A question the loop asks before each pass.
    question: Option<&'a str>,
    /// A counted loop's name, and its first word when every word is a number.
    counter: Option<(&'a str, Option<String>)>,
    /// Whether the body runs at least once.
    enters: bool,
    /// Whether the loop stops only from inside its body.
    forever: bool,
}

/// What the list in front of the loop bound: names, and whether each one
/// started out empty.
type Front = Vec<(String, bool)>;

/// The flat list of a watch, or `None` when `rest` (the text after `while` or
/// `until`) is any other loop.
pub(super) fn flatten_watch(rest: &str, until: bool) -> Option<String> {
    watch(rest, until, &Vec::new())
}

/// [`flatten_watch`] for `for NAME in WORD...; do BODY; done`.
pub(super) fn flatten_counted_watch(command: &str) -> Option<String> {
    counted_watch(command, &Vec::new())
}

/// A watch behind the list that sets it up, as in
/// `old=$(git rev-parse HEAD); while true; do ...; done`. The list in front
/// runs once, before the first pass, so it is written out ahead of the flat
/// list. It may bind a name to a plain value or to one lookup; its other
/// commands expand and assign nothing.
pub(in crate::pretool) fn spliced_watch(command: &str) -> Option<String> {
    let text = command.trim();
    if hides_whitespace(text) {
        return None;
    }
    let (items, opener, rest) = body_items_keeping_assignments(text, &["while", "until", "for"])?;
    let mut front = Front::new();
    for (item, _) in &items {
        if let Some((name, value)) = item.split_once('=').filter(|_| assigns(item)) {
            let empty = matches!(value, "" | "\"\"" | "''");
            if !empty && !bound_value(value) {
                return None;
            }
            front.push((name.to_owned(), empty));
        } else if starts_with_control(item) || item.contains(['$', '`', '=']) {
            return None;
        }
    }
    let start = text.len() - rest.len() - opener.len();
    let (before, construct) = text.split_at(start);
    let flat = match opener {
        "for" => counted_watch(construct, &front),
        _ => watch(rest, opener == "until", &front),
    }?;
    let out = format!("{before}{flat}");
    (out.len() <= MAX_FLATTENED_BYTES).then_some(out)
}

fn watch(rest: &str, until: bool, front: &Front) -> Option<String> {
    if hides_whitespace(rest) {
        return None;
    }
    let (test, _, body) = body_items_keeping_assignments(rest, &["do"])?;
    let [(condition, "; ")] = test.as_slice() else {
        return None;
    };
    let forever = if until {
        condition == "false"
    } else {
        matches!(condition.as_str(), "true" | ":")
    };
    if !forever && !asks(condition, &[]) {
        return None;
    }
    let header = Header {
        question: (!forever).then_some(condition.as_str()),
        counter: None,
        enters: forever,
        forever,
    };
    watch_body(body, &header, front)
}

fn counted_watch(command: &str, front: &Front) -> Option<String> {
    if hides_whitespace(command) {
        return None;
    }
    let (name, body, enters) = counted::counted_body(command)?;
    if front.iter().any(|(bound, _)| bound == name) {
        return None;
    }
    let header = Header {
        question: None,
        counter: Some((name, counted::first_number(command))),
        enters,
        forever: false,
    };
    watch_body(body, &header, front)
}

/// Whether `text` holds whitespace a shell keeps in a word. The item reader
/// trims it, which would turn `true` followed by a no-break space into `true`.
fn hides_whitespace(text: &str) -> bool {
    text.chars().any(|c| c.is_whitespace() && !c.is_ascii())
}

/// Whether `item` is `NAME=...` for a name that steers nothing.
fn assigns(item: &str) -> bool {
    item.split_once('=')
        .is_some_and(|(name, _)| is_name(name) && ordinary_shell_variable(name))
}

/// The names a pass has filled so far, and what it may read where.
struct Pass<'a> {
    /// Names this pass bound to a fresh value.
    bound: Vec<String>,
    /// Names that hold a value an earlier pass may have copied.
    copied: Vec<String>,
    front: &'a Front,
    /// A counted loop's name, when its words are numbers.
    counter: Option<&'a str>,
    /// Whether anything read the counter.
    counts: bool,
    leaves: bool,
}

impl Pass<'_> {
    /// `[ ... ]` or `test ...` that compares strings, or a question a poll
    /// may ask.
    fn asks(&mut self, test: &str) -> bool {
        asks(test, &self.bound) || self.compares(test)
    }

    /// Whether `test` is one `[` or `test` over plain words and whole quoted
    /// names, any of which an earlier pass may have filled. A string
    /// comparison and `-n` or `-z` read a value as text. A numeric operator
    /// evaluates its operands, so only the counter may stand there.
    fn compares(&mut self, test: &str) -> bool {
        let words: Vec<&str> = test.split_whitespace().collect();
        let operands = match words.as_slice() {
            ["[", operands @ .., "]"] | ["test", operands @ ..] => operands,
            _ => return false,
        };
        let numeric = |word: &str| {
            quoted_name(word).map_or_else(
                || !word.is_empty() && word.bytes().all(|b| b.is_ascii_digit()),
                |name| self.counter == Some(name),
            )
        };
        let text = |word: &str| {
            quoted_name(word).map_or_else(|| plain_word(word), ordinary_shell_variable)
        };
        let held = match operands {
            ["-n" | "-z", word] => quoted_name(word).is_some_and(ordinary_shell_variable),
            [left, "=" | "==" | "!=", right] => text(left) && text(right),
            [left, "-eq" | "-ne" | "-lt" | "-le" | "-gt" | "-ge", right] => {
                numeric(left) && numeric(right)
            }
            _ => false,
        };
        self.counts |= held
            && self
                .counter
                .is_some_and(|name| operands.iter().any(|word| quoted_name(word) == Some(name)));
        held
    }

    /// `echo` or `printf` of values this pass read, the counter, or a value
    /// the list in front bound that no pass changes.
    fn prints(&mut self, text: &str, copies: &[String]) -> bool {
        let program = text.split_whitespace().next();
        // `printf -v NAME` and `%n` bind a name, and zsh works the argument
        // of `%d` out as arithmetic, which can bind one too.
        let binds = program == Some("printf") && !each_printf_only_prints(text, 1);
        let readable: Vec<String> = self
            .bound
            .iter()
            .map(String::as_str)
            // An empty start value may be filled later in the pass.
            .chain(
                self.front
                    .iter()
                    .filter(|(_, empty)| !empty)
                    .map(|(name, _)| name.as_str()),
            )
            .filter(|name| !copies.iter().any(|copy| copy == name))
            .chain(self.counter)
            .map(str::to_owned)
            .collect();
        let held = matches!(program, Some("echo" | "printf"))
            && !binds
            && pipeline_stages(text).is_some_and(|stages| stages.len() == 1)
            && reads_only(text, &readable, true)
            && opens_no_file(text);
        self.counts |= held && self.counter.is_some_and(|name| reads_name(text, name));
        held
    }

    /// `p=$s` or `p="$s"`: keep a value this pass read for the next one.
    fn copies(&mut self, text: &str) -> bool {
        let Some((name, source)) = copy(text) else {
            return false;
        };
        if self.bound.iter().any(|bound| bound == name)
            || !self.bound.iter().any(|bound| bound == source)
            || self.counter == Some(name)
        {
            return false;
        }
        self.copied.push(name.to_owned());
        true
    }

    /// One arm of a condition. An arm that leaves may take a step a poll
    /// takes on its way out; one that stays only prints and copies.
    fn arm(&mut self, steps: &[(String, &'static str)], all: &[String], out: &mut Steps) -> bool {
        let leaving = steps.last().is_some_and(|(last, _)| leaves_poll(last));
        self.leaves |= leaving;
        let steps = &steps[..steps.len() - usize::from(leaving)];
        for (step, separator) in steps {
            if *separator == "; " && self.copies(step) {
                continue;
            }
            let held = *separator == "; "
                && (self.prints(step, all)
                    || (leaving
                        && plain_step(step, &self.bound)
                        && !step.contains("printf")
                        && !changes_state(step)));
            if !held {
                return false;
            }
            out.push((step.clone(), "; "));
        }
        true
    }

    /// The arms of `case "$s" in done*) echo "$s"; break;; *) sleep 5;; esac`,
    /// read as the arms of a condition are. An arm that stays may also sleep.
    /// Returns whether every pass that stays does. One arm has to leave, and
    /// the pass has to keep a value: any other `case` is the poll's to read.
    fn case(&mut self, exit: &case::CaseExit, all: &[String], out: &mut Steps) -> Option<bool> {
        if self.copied.is_empty() || !reads_only(&exit.word, &self.bound, false) {
            return None;
        }
        let mut leaves = false;
        let mut waits = exit.arms.iter().any(|arm| arm.catch_all);
        for arm in &exit.arms {
            if arm.items.last().is_some_and(|(last, _)| leaves_poll(last)) {
                if !self.arm(&arm.items, all, out) {
                    return None;
                }
                leaves = true;
                continue;
            }
            let mut waited = false;
            for step in &arm.items {
                if step.1 == "; " && only_waits(&step.0) {
                    waited |= pauses(&step.0);
                    out.push(step.clone());
                } else if !self.arm(std::slice::from_ref(step), all, out) {
                    return None;
                }
            }
            waits &= waited;
        }
        leaves.then_some(waits)
    }
}

fn watch_body(after_do: &str, header: &Header, front: &Front) -> Option<String> {
    let (lifted, mut exit) = match case::lift(after_do) {
        Some((text, exit)) => (Cow::Owned(text), Some(exit)),
        None => (Cow::Borrowed(after_do), None),
    };
    let (body, _, tail) = body_items_keeping_assignments(&lifted, &["done"])?;
    let mut copies: Vec<String> = copied_names(&body);
    for arm in exit.iter().flat_map(|exit| &exit.arms) {
        copies.extend(copied_names(&arm.items));
    }
    let loop_name = header.counter.as_ref().map(|(name, _)| *name);
    let number = header.counter.as_ref().and_then(|(_, first)| first.clone());
    let mut pass = Pass {
        bound: Vec::new(),
        copied: Vec::new(),
        front,
        counter: loop_name.filter(|_| number.is_some()),
        counts: false,
        leaves: false,
    };
    let mut parts = Steps::new();
    if let Some(question) = header.question {
        parts.push((question.trim().to_owned(), "; "));
    }
    let (mut lookups, mut waits) = (0usize, 0usize);
    let mut items = body.into_iter().peekable();
    while let Some((text, separator)) = items.next() {
        if let Some(test) = after_word(&text, "if") {
            let mut test = (test.to_owned(), separator);
            loop {
                let first = questions(test, &mut items, &mut pass, &mut parts)?;
                let mut steps = arm_start(after_word(&first.0, "then")?, first.1)?;
                let closing = arm_steps(&mut items, &mut steps)?;
                if !pass.arm(&steps, &copies, &mut parts) {
                    return None;
                }
                if let Some(next) = after_word(&closing.0, "elif") {
                    test = (next.to_owned(), closing.1);
                    continue;
                }
                let closing = match after_word(&closing.0, "else") {
                    Some(step) => {
                        let mut steps = arm_start(step, closing.1)?;
                        let closing = arm_steps(&mut items, &mut steps)?;
                        if !pass.arm(&steps, &copies, &mut parts) {
                            return None;
                        }
                        closing
                    }
                    None => closing,
                };
                if closing.0 != "fi" || closing.1 != "; " {
                    return None;
                }
                break;
            }
        } else if text == case::MARKER && separator == "; " {
            waits += usize::from(pass.case(&exit.take()?, &copies, &mut parts)?);
        } else if separator != "; " {
            // `TEST && STEP` or `TEST && { STEP; ...; }`
            let mut held = (text, separator);
            while held.1 != "; " {
                let next = items.next()?;
                if !pass.asks(&held.0) || (next.1 == "; " && held.1 != " && ") {
                    return None;
                }
                parts.push((held.0, "; "));
                held = next;
            }
            let steps = match held.0.strip_prefix('{') {
                Some(group) => {
                    let (steps, _, after) = body_items_keeping_assignments(group, &["}"])?;
                    if !after.trim().is_empty() {
                        return None;
                    }
                    steps
                }
                None => vec![held],
            };
            if !pass.arm(&steps, &copies, &mut parts) {
                return None;
            }
        } else if let Some((name, value)) = text.split_once('=').filter(|_| assigns(&text)) {
            if pass.copies(&text) {
                continue;
            }
            // A pass that leaves before a lookup keeps the value the pass
            // before it read, which the flat list would not show.
            if pass.leaves
                || loop_name == Some(name)
                || copies.iter().any(|copy| copy == name)
                || front.iter().any(|(bound, empty)| bound == name && !empty)
                || !bound_value(value)
            {
                return None;
            }
            lookups += usize::from(value.contains("$("));
            pass.bound.push(name.to_owned());
            parts.push((text, "; "));
        } else if only_waits(&text) {
            waits += usize::from(pauses(&text));
            parts.push((text, "; "));
        } else if pass.compares(&text) || pass.prints(&text, &copies) {
            parts.push((text, "; "));
        } else {
            return None;
        }
    }
    // A `case` left over stands inside another construct.
    if exit.is_some() || lookups == 0 || waits == 0 {
        return None;
    }
    let after = trailing_list(tail)?;
    let unset = pass.bound.iter().filter(|_| !header.enters);
    let mut hidden = unset
        .chain(&pass.copied)
        .map(String::as_str)
        .chain(loop_name);
    if hidden.any(|name| may_read(&after, name)) {
        return None;
    }
    // Nothing after a loop that never leaves can run, so a list there says
    // this reading missed something.
    if header.forever && !pass.leaves && !after.is_empty() {
        return None;
    }
    if !after.is_empty() {
        collect(&mut parts, after, "")?;
    }
    if let (true, Some(name), Some(first)) = (pass.counts, loop_name, number) {
        parts.insert(0, (format!("{name}={first}"), "; "));
    }
    assemble(&parts, "")
}

/// Read the questions of a condition up to its first step, which is returned
/// with the separator behind it.
fn questions(
    first: (String, &'static str),
    items: &mut impl Iterator<Item = (String, &'static str)>,
    pass: &mut Pass,
    parts: &mut Steps,
) -> Option<(String, &'static str)> {
    let mut held = first;
    loop {
        if !pass.asks(&held.0) {
            return None;
        }
        parts.push((held.0.trim().to_owned(), "; "));
        let next = items.next()?;
        if held.1 == "; " {
            return Some(next);
        }
        held = next;
    }
}

/// The first step of an arm: what stands behind `then` or `else`, or nothing
/// yet when the keyword has a line of its own.
fn arm_start(step: &str, separator: &'static str) -> Option<Steps> {
    match (step, separator) {
        ("", "; ") => Some(Steps::new()),
        ("", _) => None,
        _ => Some(vec![(step.to_owned(), separator)]),
    }
}

/// Read an arm's steps up to the word that closes it, which is returned.
fn arm_steps(
    items: &mut impl Iterator<Item = (String, &'static str)>,
    steps: &mut Steps,
) -> Option<(String, &'static str)> {
    loop {
        let item = items.next()?;
        if matches!(
            item.0.split_whitespace().next(),
            Some("fi" | "else" | "elif")
        ) {
            return Some(item);
        }
        steps.push(item);
    }
}

#[cfg(test)]
#[path = "control_flow_flatten_watch_tests.rs"]
mod tests;
