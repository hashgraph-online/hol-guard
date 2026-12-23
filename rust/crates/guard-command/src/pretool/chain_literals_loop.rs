//! A wait loop or a conditional around the chain: `f=out.log; until grep -q
//! ok "$f"; do sleep 5; done; tail -5 "$f"`.
//!
//! An agent that waits for a log names the file once and polls it. The
//! keywords of `while`, `until` and `if` were read as commands that could set
//! a variable, so every `$f` stayed hidden and the whole chain fell to review
//! although each step reads only that file.
//!
//! A keyword runs nothing. A loop body runs again, and a branch may not run,
//! so a binding stays exact only while nothing inside the construct assigns:
//! a variable assigned before the loop holds the same literal on every pass
//! and in every branch. `rc=$?` alone may stand inside: it is a status on
//! every pass, and [`Constructs::forgotten`] drops the name where the branch
//! or loop that set it ends. Any other item inside a loop or a conditional that assigns
//! anything, as a whole item or as a prefix setting, refuses the pass, and so
//! does a construct the text does not close, a closing keyword that is not an
//! item of its own (a `done` followed only by `2>/dev/null`, `>/dev/null`
//! or `2>&1` still closes), or a keyword left without a command after it.
//!
//! A plain `for NAME in WORD...` header opens a loop too: `P=$PWD/site; for f
//! in index about; do chromium --headless --dump-dom file://$P/$f.html;
//! done`. The header runs no command and sets only `NAME`, whose binding it
//! drops. Its words are plain text, a file pattern, or either one behind a
//! name the chain already bound, as in `M=src; for f in $M/*.ts`, and the name
//! must be an ordinary lowercase variable, the rule the loop unroller applies,
//! so a header never rebinds `PATH`, `IFS`, `PWD` or another name a shell or
//! program reads. Any other `for` refuses the pass.
//!
//! When every header word is plain text the body's `$NAME` is one of those
//! words and nothing else, so [`passes`] hands the caller the bindings of each
//! pass and a quoted `"$f"` no longer hides the rest of the chain.

use std::collections::{HashMap, HashSet};

use super::Binding;

/// Keywords that open a loop or a conditional body.
const OPENERS: &[&str] = &["while", "until", "if"];

/// Keywords that continue an open construct before its next command.
const CONTINUERS: &[&str] = &["do", "then", "elif", "else"];

/// Keywords that close a construct, each standing alone as a list item.
const CLOSERS: &[&str] = &["done", "fi"];

/// How a list item sits in the constructs around it.
pub(super) enum Keyed {
    /// A command after `skip` leading keyword words of its first stage.
    Command { skip: usize },
    /// A lone `done` or `fi`, or one that only discards or merges output.
    Close,
    /// A plain `for NAME in WORD...` header, which sets only `NAME`.
    Header { name: String },
}

/// The most loop words read pass by pass, the bound the loop unroller applies.
const MAX_PASSES: usize = 32;

/// Programs that only read and print, for [`settings_hold`].
const READERS: &[&str] = &[
    "[", "cat", "echo", "file", "grep", "head", "ls", "printf", "rg", "stat", "tail", "test",
    "true", "wc",
];

/// Tracks how many constructs are open while the list is read.
#[derive(Default)]
pub(super) struct Constructs {
    depth: usize,
    /// Names that hold a status saved inside a construct, with its depth.
    statuses: Vec<(usize, String)>,
    /// The depth outside the branch the last item left with `elif` or `else`,
    /// read before a construct the same item opens: `else if true` leaves the
    /// first branch and then goes one deeper.
    branch_left: Option<usize>,
    /// Names the text sets to anything but a status.
    rebound: HashSet<String>,
}

impl Constructs {
    /// The constructs of `list`, told which names it sets to something other
    /// than a status: `f=a.log; for t in x y; do cat $f; f=$?; done` reads
    /// another file on its second pass.
    pub(super) fn over(
        chars: &[char],
        list: &[(Vec<super::lex::Stage>, super::lex::Token)],
    ) -> Self {
        let mut rebound = HashSet::new();
        for (stages, _) in list {
            for stage in stages {
                let words = super::spelled(chars, stage);
                if let [keyword, name, ..] = words.as_slice() {
                    if keyword == "for" {
                        rebound.insert(name.clone());
                    }
                }
                if only_prints(&words, false) || (stages.len() == 1 && saves_statuses(&words)) {
                    continue;
                }
                rebound.extend(words.iter().filter_map(|word| {
                    let (name, _) = word.split_once('=')?;
                    super::identifier(name).then(|| name.to_owned())
                }));
            }
        }
        Self {
            rebound,
            ..Self::default()
        }
    }

    /// Reads one list item's leading keywords. `words` are the texts of the
    /// first stage's words and `assigns` says whether any word of the item
    /// assigns. `None` refuses the pass.
    pub(super) fn item(&mut self, words: &[String], piped: bool, assigns: bool) -> Option<Keyed> {
        self.branch_left = None;
        if opens_a_loop(words) {
            // A nested header changes its name on each outer pass, after the
            // outer body's uses were written in.
            let name = header(words).filter(|_| !piped && !assigns && self.depth == 0)?;
            self.depth += 1;
            return Some(Keyed::Header { name });
        }
        // `done 2>/dev/null` closes the loop and only hides or merges the
        // output of the steps inside it, so it closes as a lone `done` does.
        if let [only, quiet @ ..] = words {
            if CLOSERS.contains(&only.as_str())
                && quiet.len() <= 1
                && quiet
                    .iter()
                    .all(|word| matches!(word.as_str(), "2>/dev/null" | ">/dev/null" | "2>&1"))
            {
                if piped || self.depth == 0 {
                    return None;
                }
                self.depth -= 1;
                return Some(Keyed::Close);
            }
        }
        let mut skip = 0;
        for word in words {
            let word = word.as_str();
            if word == "for" {
                return None;
            }
            if OPENERS.contains(&word) {
                self.depth += 1;
            } else if CONTINUERS.contains(&word) {
                if self.depth == 0 {
                    return None;
                }
                if matches!(word, "elif" | "else") {
                    let outside = self.depth - 1;
                    self.branch_left =
                        Some(self.branch_left.map_or(outside, |left| left.min(outside)));
                }
            } else if word != "!" {
                break;
            }
            skip += 1;
        }
        let saves = !piped
            && saves_statuses(words)
            && !words[skip..].iter().any(|word| {
                word.split_once('=')
                    .is_some_and(|(name, _)| self.rebound.contains(name))
            });
        if skip == words.len() || (self.depth > 0 && assigns && !saves) {
            return None;
        }
        Some(Keyed::Command { skip })
    }

    /// Notes the names a list item inside a construct saves a status under.
    pub(super) fn saved(&mut self, names: &[String]) {
        if self.depth > 0 {
            let depth = self.depth;
            self.statuses
                .extend(names.iter().map(|name| (depth, name.clone())));
        }
    }

    /// The names saved in a branch or loop this item has left. What they hold
    /// after it depends on whether it ran.
    pub(super) fn forgotten(&mut self) -> Vec<String> {
        let kept = self
            .branch_left
            .map_or(self.depth, |left| left.min(self.depth));
        let (left, held) = std::mem::take(&mut self.statuses)
            .into_iter()
            .partition(|(depth, _)| *depth > kept);
        self.statuses = held;
        left.into_iter()
            .map(|(_, name): (usize, String)| name)
            .collect()
    }

    /// Whether every construct the text opened was closed.
    pub(super) fn closed(&self) -> bool {
        self.depth == 0
    }
}

/// Whether every word after an item's keywords is `NAME=$?` for a name the
/// chain may bind.
fn saves_statuses(words: &[String]) -> bool {
    let mut settings = words.iter().skip_while(|word| is_keyword(word)).peekable();
    settings.peek().is_some()
        && settings.all(|word| {
            word.split_once('=').is_some_and(|(name, value)| {
                super::exit_status::bindable(name, super::exit_status::EXIT_STATUS)
                    && super::exit_status::saved(&value.chars().collect::<Vec<char>>())
            })
        })
}

/// Whether an item only prints its words, so `echo rc=$?` and
/// `printf rc=%s "$?"` set nothing. zsh reads a `%d` operand as arithmetic,
/// where `x=5` sets `x`, so such a format takes no operand with a `=`.
pub(super) fn only_prints(words: &[String], piped: bool) -> bool {
    let mut said = words.iter().skip_while(|word| is_keyword(word));
    !piped
        && match said.next().map(String::as_str) {
            Some("echo") => true,
            Some("printf") => said.next().is_some_and(|format| {
                super::exit_status::plain_format(format)
                    && (!super::exit_status::takes_numbers(format)
                        || said.all(|word| !word.contains('=')))
            }),
            _ => false,
        }
}

fn is_keyword(word: &str) -> bool {
    OPENERS.contains(&word) || CONTINUERS.contains(&word) || word == "!"
}

/// Whether a step after the seal, inside a loop body still open, leaves every
/// name alone. The body runs again, so a step that could rebind a name, or a
/// nested header that rebinds its own, would change what an earlier,
/// substituted word reads on the next pass.
pub(super) fn rebinding_free_after_seal(
    chars: &[char],
    keyed: &Keyed,
    stages: &[Vec<(usize, usize)>],
    budget: &super::ReplacementBudget,
) -> Option<()> {
    let skip = match keyed {
        Keyed::Header { .. } => return None,
        Keyed::Close => return Some(()),
        Keyed::Command { skip } => *skip,
    };
    for (index, stage) in stages.iter().enumerate() {
        // Construct keywords such as `if` or `then` lead only the first stage.
        let stage = if index == 0 {
            stage.get(skip..)?
        } else {
            &stage[..]
        };
        let leading = stage
            .iter()
            .take_while(|&&(start, end)| super::assignment(&chars[start..end]).is_some())
            .count();
        match stage.get(leading) {
            Some(&word) => {
                super::rebinding_free(chars, word, &stage[leading + 1..], &HashMap::new(), budget)?;
            }
            // A stage of assignments alone sets a shell name the next pass reads.
            None if !stage.is_empty() => return None,
            None => {}
        }
    }
    Some(())
}

/// Whether an item is a `for` header, whatever its words are.
pub(super) fn opens_a_loop(words: &[String]) -> bool {
    words.first().is_some_and(|word| word == "for")
}

/// The loop name of a `for NAME in WORD...` header over plain words.
fn header(words: &[String]) -> Option<String> {
    let [_, name, keyword, list @ ..] = words else {
        return None;
    };
    // The same names the unroller admits: an ordinary lowercase variable that no shell or
    // program reads, so binding it changes nothing a command in the body runs with.
    let plain_name = crate::pretool::for_loop_unroll::valid_identifier(name)
        && crate::pretool::for_loop_unroll::ordinary_loop_name(name);
    let plain_words = !list.is_empty() && list.iter().all(|word| header_word(word));
    (plain_name && keyword == "in" && plain_words).then(|| name.clone())
}

/// Plain text, a file pattern, or either one with a `$NAME` in it, bare or
/// wholly inside double quotes.
fn header_word(word: &str) -> bool {
    let quoted = word
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'));
    let text = quoted.unwrap_or(word);
    !text.is_empty()
        && text.chars().all(|c| {
            plain_character(c)
                || matches!(c, '$' | '{' | '}')
                || (quoted.is_none() && matches!(c, '*' | '?'))
        })
        && expansions_are_names(text)
}

fn plain_character(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/' | ':' | '+' | ',')
}

/// Every `$` opens a bare `$NAME` or `${NAME}`, and braces stand nowhere else.
fn expansions_are_names(text: &str) -> bool {
    let mut parts = text.split('$');
    let braceless = |text: &str| !text.contains(['{', '}']);
    parts.next().is_some_and(braceless)
        && parts.all(|part| match part.strip_prefix('{') {
            Some(rest) => rest
                .split_once('}')
                .is_some_and(|(name, rest)| super::identifier(name) && braceless(rest)),
            None => {
                part.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') && braceless(part)
            }
        })
}

/// The bindings each pass of a `for` loop over `words` sees, with `name` bound
/// to that pass's word. Empty when a word is a pattern, whose matches the text
/// does not spell. `None` when a word still holds an expansion, so the loop
/// walks a value this pass never read.
pub(super) fn passes(
    name: &str,
    words: &[String],
    bindings: &HashMap<String, Binding>,
) -> Option<Vec<HashMap<String, Binding>>> {
    if words.iter().any(|word| word.contains('$')) {
        return None;
    }
    let values: Vec<String> = words.iter().map(|word| word.replace('"', "")).collect();
    if values.len() > MAX_PASSES
        || !values
            .iter()
            .all(|value| value.chars().all(plain_character))
    {
        return Some(Vec::new());
    }
    Some(
        values
            .into_iter()
            .map(|value| {
                let mut seen = bindings.clone();
                let unconditional = false;
                let exit_status = false;
                seen.insert(
                    name.to_owned(),
                    Binding {
                        value,
                        exit_status,
                        unconditional,
                    },
                );
                seen
            })
            .collect(),
    )
}

/// Whether the settings around a plain `for` loop in the raw `command` keep
/// what the loop reads in the text. The substitution writes values in and
/// drops the settings, so it must not hide what the unrolled reading would
/// judge: a value that expands a parameter other than the working
/// directory, a setting that rides as a prefix into a program's environment,
/// a name a shell or a program reads, or a command word built from a
/// variable, which would name a program the text never spells. A list
/// without a `for` header holds. A setting that names a path from the root or
/// the home directory holds only while every step is one of [`READERS`] and
/// sends its output nowhere but `/dev/null`: the reads are then judged as the
/// paths they name, while a copy into such a folder keeps its review.
pub(super) fn settings_hold(command: &str) -> bool {
    let chars: Vec<char> = command.chars().collect();
    let Some(list) = super::tokenize(&chars).and_then(|tokens| super::items(&tokens)) else {
        return false;
    };
    let text = |&(start, end): &(usize, usize)| -> String { chars[start..end].iter().collect() };
    if !list
        .iter()
        .any(|(stages, _)| stages[0].first().is_some_and(|word| text(word) == "for"))
    {
        return true;
    }
    let mut constructs = Constructs::default();
    let (mut rooted, mut reads_only) = (false, true);
    for (stages, _) in &list {
        let words: Vec<String> = stages[0].iter().map(text).collect();
        let assigns = stages.iter().flatten().any(|word| setting(&text(word)))
            && !only_prints(&words, stages.len() > 1);
        let skip = match constructs.item(&words, stages.len() > 1, assigns) {
            Some(Keyed::Command { skip }) => skip,
            Some(Keyed::Close | Keyed::Header { .. }) => continue,
            None => return false,
        };
        for (index, stage) in stages.iter().enumerate() {
            let stage: Vec<String> = stage[if index == 0 { skip } else { 0 }..]
                .iter()
                .map(text)
                .collect();
            let leading = stage.iter().take_while(|word| setting(word)).count();
            let standalone = leading == stage.len();
            if !standalone && leading > 0 {
                return false;
            }
            if standalone && saves_statuses(&stage) {
                continue;
            }
            for word in &stage[..leading] {
                match setting_start(word) {
                    Some(Start::Workspace) => {}
                    Some(Start::Rooted) => rooted = true,
                    None => return false,
                }
            }
            if let Some(word) = stage.get(leading) {
                reads_only &= READERS.contains(&word.as_str())
                    && stage[leading..].iter().all(|word| writes_nothing(word));
                let declares = matches!(
                    word.as_str(),
                    "export" | "declare" | "typeset" | "local" | "readonly"
                );
                if declares || word.contains(['$', '`']) {
                    return false;
                }
            }
        }
    }
    !rooted || reads_only
}

/// Whether a word redirects nothing, or only to `/dev/null` or a stream.
fn writes_nothing(word: &str) -> bool {
    if !word.contains('>') || matches!(word, "2>/dev/null" | ">/dev/null" | "2>&1") {
        return true;
    }
    // Only an entire simple quoted token can make a redirect marker literal.
    // Mixed quoted/unquoted tokens and escapes keep the ordinary review path.
    ['"', '\''].into_iter().any(|quote| {
        word.strip_prefix(quote)
            .and_then(|body| body.strip_suffix(quote))
            .is_some_and(|body| !body.contains([quote, '\\']))
    })
}

/// `NAME=...` with a plain name.
fn setting(word: &str) -> bool {
    word.split_once('=')
        .is_some_and(|(name, _)| super::identifier(name))
}

/// Where the path a setting holds starts.
enum Start {
    /// The working directory, or no path at all.
    Workspace,
    /// The root or the home directory, so it may lie outside the workspace.
    Rooted,
}

/// Where a setting starts, when no shell or program reads its name and its
/// value expands at most a leading working or home directory.
fn setting_start(word: &str) -> Option<Start> {
    let (name, value) = word.split_once('=')?;
    if !super::ordinary_shell_variable(name) {
        return None;
    }
    let unquoted = value.trim_start_matches(['"', '\'']);
    let after = |roots: [&str; 2]| {
        roots
            .iter()
            .find_map(|root| unquoted.strip_prefix(root))
            .filter(|rest| !rest.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_'))
    };
    let (start, rest) = if let Some(rest) = after(["${PWD}", "$PWD"]) {
        (Start::Workspace, rest)
    } else if let Some(rest) = after(["${HOME}", "$HOME"]) {
        (Start::Rooted, rest)
    } else if unquoted.starts_with(['/', '~']) {
        (Start::Rooted, value)
    } else {
        (Start::Workspace, value)
    };
    (!rest.contains(['$', '`'])).then_some(start)
}

#[cfg(test)]
#[path = "chain_literals_loop_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "chain_literals_loop_status_tests.rs"]
mod status_tests;
