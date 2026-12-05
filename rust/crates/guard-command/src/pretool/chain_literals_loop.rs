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
//! item of its own, or a keyword left without a command after it.
//!
//! A plain `for NAME in WORD...` header opens a loop too: `P=$PWD/site; for f
//! in index about; do chromium --headless --dump-dom file://$P/$f.html;
//! done`. The header runs no command and sets only `NAME`, whose binding it
//! drops. Its words must be plain text, so no expansion, quote or glob, and
//! the name may not be `IFS` or `PWD`. Any other `for` refuses the pass.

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
    /// A lone `done` or `fi`.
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
            let name = header(words).filter(|_| !piped && !assigns)?;
            self.depth += 1;
            return Some(Keyed::Header { name });
        }
        if let [only] = words {
            if CLOSERS.contains(&only.as_str()) {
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

/// The loop name of a plain `for NAME in WORD...` header.
fn header(words: &[String]) -> Option<String> {
    let [_, name, keyword, list @ ..] = words else {
        return None;
    };
    let plain_name = super::identifier(name) && name != "IFS" && name != "PWD";
    let plain_words = !list.is_empty()
        && list.iter().all(|word| {
            word.chars().all(|c| {
                c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/' | ':' | '+' | ',')
            })
        });
    (plain_name && keyword == "in" && plain_words).then(|| name.clone())
}

#[cfg(test)]
#[path = "chain_literals_loop_tests.rs"]
mod tests;
