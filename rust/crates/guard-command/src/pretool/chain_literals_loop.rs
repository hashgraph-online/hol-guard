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
//! and in every branch. An item inside a loop or a conditional that assigns
//! anything, as a whole item or as a prefix setting, refuses the pass, and so
//! does a construct the text does not close, a closing keyword that is not an
//! item of its own (a `done` followed only by `2>/dev/null`, `>/dev/null`
//! or `2>&1` still closes), or a keyword left without a command after it.
//!
//! A plain `for NAME in WORD...` header opens a loop too: `P=$PWD/site; for f
//! in index about; do chromium --headless --dump-dom file://$P/$f.html;
//! done`. The header runs no command and sets only `NAME`, whose binding it
//! drops. Its words must be plain text, so no expansion, quote or glob, and
//! the name must be an ordinary lowercase variable, the rule the loop unroller
//! applies, so a header never rebinds `PATH`, `IFS`, `PWD` or another name a
//! shell or program reads. Any other `for` refuses the pass.

use std::collections::HashMap;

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

/// Tracks how many constructs are open while the list is read.
#[derive(Default)]
pub(super) struct Constructs {
    depth: usize,
}

impl Constructs {
    /// Reads one list item's leading keywords. `words` are the texts of the
    /// first stage's words and `assigns` says whether any word of the item
    /// assigns. `None` refuses the pass.
    pub(super) fn item(&mut self, words: &[String], piped: bool, assigns: bool) -> Option<Keyed> {
        if words.first().is_some_and(|word| word == "for") {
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
            } else if word != "!" {
                break;
            }
            skip += 1;
        }
        if skip == words.len() || (self.depth > 0 && assigns) {
            return None;
        }
        Some(Keyed::Command { skip })
    }

    /// Whether every construct the text opened was closed.
    pub(super) fn closed(&self) -> bool {
        self.depth == 0
    }
}

/// Whether a step after the seal, inside a loop body still open, leaves every
/// name alone. The body runs again, so a step that could rebind a name, or a
/// nested header that rebinds its own, would change what an earlier,
/// substituted word reads on the next pass.
pub(super) fn rebinding_free_after_seal(
    chars: &[char],
    keyed: &Keyed,
    stages: &[Vec<(usize, usize)>],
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
                super::rebinding_free(chars, word, &stage[leading + 1..], &HashMap::new())?;
            }
            // A stage of assignments alone sets a shell name the next pass reads.
            None if !stage.is_empty() => return None,
            None => {}
        }
    }
    Some(())
}

/// The loop name of a plain `for NAME in WORD...` header.
fn header(words: &[String]) -> Option<String> {
    let [_, name, keyword, list @ ..] = words else {
        return None;
    };
    // The same names the unroller admits: an ordinary lowercase variable that no shell or
    // program reads, so binding it changes nothing a command in the body runs with.
    let plain_name = crate::pretool::for_loop_unroll::valid_identifier(name)
        && crate::pretool::for_loop_unroll::ordinary_loop_name(name);
    let plain_words = !list.is_empty()
        && list.iter().all(|word| {
            word.chars().all(|c| {
                c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/' | ':' | '+' | ',')
            })
        });
    (plain_name && keyword == "in" && plain_words).then(|| name.clone())
}

/// Whether the settings around a plain `for` loop in the raw `command` keep
/// what the loop reads in the text. The substitution writes values in and
/// drops the settings, so it must not hide what the unrolled reading would
/// judge: a value that expands a parameter other than the working
/// directory, a setting that rides as a prefix into a program's environment,
/// a name a shell or a program reads, or a command word built from a
/// variable, which would name a program the text never spells. A list
/// without a `for` header holds.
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
    for (stages, _) in &list {
        let words: Vec<String> = stages[0].iter().map(text).collect();
        let assigns = stages.iter().flatten().any(|word| setting(&text(word)));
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
            if !stage[..leading].iter().all(|word| plain_setting(word)) {
                return false;
            }
            if let Some(word) = stage.get(leading) {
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
    true
}

/// `NAME=...` with a plain name.
fn setting(word: &str) -> bool {
    word.split_once('=')
        .is_some_and(|(name, _)| super::identifier(name))
}

/// A setting whose name no shell or program reads and whose value expands at
/// most a leading working directory, and that names no path from the root or the home directory.
fn plain_setting(word: &str) -> bool {
    let Some((name, value)) = word.split_once('=') else {
        return false;
    };
    let unquoted = value.trim_start_matches(['"', '\'']);
    let rest = ["${PWD}", "$PWD"]
        .iter()
        .find_map(|root| unquoted.strip_prefix(root))
        .filter(|rest| !rest.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(value);
    // A path that starts at the root or the home directory may name a place outside the
    // workspace; the loop keeps its review there.
    let rooted = rest == value && unquoted.starts_with(['/', '~']);
    super::ordinary_shell_variable(name) && !rooted && !rest.contains(['$', '`'])
}

#[cfg(test)]
#[path = "chain_literals_loop_tests.rs"]
mod tests;
