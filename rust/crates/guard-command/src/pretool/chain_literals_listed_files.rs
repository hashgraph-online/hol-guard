//! `f=$(grep -rln TODO src | head -1); sed -n 1,20p "$f"` reads a file that a
//! listing found.
//!
//! The name the listing prints is not in the text, so the reader's operand was
//! opaque and the chain fell to review, although the listing itself and a
//! recursive search of the same folder are both allowed. Here the operand is
//! written as a plain file name once three things hold:
//!
//! - **The folder is readable.** A content search of every root the listing
//!   names (`content`) is allowed as a command of its own, so no file the
//!   listing can print holds anything that search could not already show. The
//!   search matches every line, unless the listing itself searched for text.
//! - **The words are the names.** An unquoted expansion is split on blanks and
//!   matched as patterns, so a file called `x --files0-from=list` would hand
//!   the reader words of its own. Every entry below the roots is checked
//!   ([`Names::plain`]), so each word is one whole path below a root.
//! - **Nothing writes.** Every program in the chain, those inside a
//!   substitution included, only reads and prints, and no redirection names a
//!   file, so the folder that was checked is the folder that is read.
//!
//! The stand-in is the one the `find -exec` proof uses, and the chain is then
//! judged on it as on any file name: this pass admits no reader by itself.
//! `LISTING | xargs READER` is read as `READER` with the listed file last. A
//! listing that finds nothing leaves no word at all, so a search that would
//! then walk the working directory is judged that way as well.

use super::super::{lex, start, MAX_COMMAND_CHARS};
use super::{assigned, substitution_spans, MAX_ASSIGNMENTS};
use crate::pretool::PathContext;
use crate::read_only_fanout as fanout;
use std::cell::OnceCell;
use std::collections::HashMap;
use std::path::PathBuf;

#[path = "chain_literals_listed_names.rs"]
mod names;
#[path = "chain_literals_listed_words.rs"]
mod words;
#[path = "chain_literals_listed_xargs.rs"]
mod xargs;
use names::Names;
use words::{body_only_reads, only_reads, unquoted};

/// Programs that take the file a listing found as an operand they read.
const READERS: &str = "basename cat dirname echo grep head ls od rg sed stat tail wc";

/// [`super::project`], or the chain with every file a listing found written
/// as a plain name.
pub(in super::super) fn project_in(
    command: &str,
    context: PathContext<'_>,
    allowed: impl Fn(&str) -> bool,
) -> Option<String> {
    super::project(command, &allowed).or_else(|| project_listed(command, context, &allowed))
}

fn project_listed(
    command: &str,
    context: PathContext<'_>,
    allowed: &dyn Fn(&str) -> bool,
) -> Option<String> {
    if command.len() > MAX_COMMAND_CHARS
        || !command.is_ascii()
        || command.contains("<<")
        || command.contains("%%")
        || command
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\t' | '\n'))
        || lex::names_variable(command, |name| name == "IFS")
    {
        return None;
    }
    // A substitution runs where it stands, so one that writes could plant a
    // name after the folder was checked, however little its value matters. An
    // assignment nothing reads is gone from the chain below, so this looks at
    // the command as written.
    if !substitution_spans(command)?
        .0
        .iter()
        .all(|span| body_only_reads(&span.body))
    {
        return None;
    }
    let mut text = command.to_owned();
    for _ in 0..MAX_ASSIGNMENTS {
        let Some(inlined) = assigned::inline_one(&text) else {
            break;
        };
        if !allowed(&inlined.judged) {
            return None;
        }
        text = inlined.text;
    }
    let listed = write_listed(&text, context, allowed)?;
    match substitution_spans(&listed)?.0.is_empty() {
        true => Some(listed),
        false => super::project(&listed, allowed),
    }
}

/// `text` with each listed file in a reader's operand written as the stand-in.
fn write_listed(
    text: &str,
    context: PathContext<'_>,
    allowed: &dyn Fn(&str) -> bool,
) -> Option<String> {
    let (spans, _) = substitution_spans(text)?;
    let chars: Vec<char> = text.chars().collect();
    let mut masked = chars.clone();
    for span in &spans {
        masked.get_mut(span.start..span.end)?.fill('x');
    }
    // `{}` is an ordinary word to the shell and the usual marker of `xargs -I`,
    // while the lexer stops at a brace because it can open a group.
    for at in 1..masked.len() {
        if masked[at - 1] == '{' && masked[at] == '}' {
            masked[at - 1..=at].fill('%');
        }
    }
    let list = lex::items(&lex::tokenize_ordered(&masked)?)?;
    let first = list.first()?;
    // Roots are resolved where the listing runs: the working directory, or the
    // folder one leading `cd` enters.
    let (base, prefix, steps) = match first.0.as_slice() {
        [words] if start::enters(&masked, words, &HashMap::new(), Some(context)) => {
            let (from, to) = *words.get(1)?;
            let target: String = chars[from..to].iter().collect();
            let directory =
                crate::pretool::directory_targets::verified_cwd_target(&target, context).or_else(
                    || crate::pretool::directory_targets::verified_climb_target(&target, context),
                )?;
            (
                PathBuf::from(directory),
                format!("cd {target} && "),
                &list[1..],
            )
        }
        _ => (PathBuf::from(context.cwd?), String::new(), &list[..]),
    };
    let mut written: Vec<Edit> = Vec::new();
    let mut may_search_here = false;
    let index = OnceCell::new();
    let admitted = |listing: &Listing, body: &str, split: bool| {
        let names = Names {
            base: &base,
            split,
            escaped: listing.escaped,
            index: &index,
        };
        names.plain(listing)
            && allowed(&format!("{prefix}{body}"))
            && allowed(&format!("{prefix}{}", listing.content))
    };
    for (stages, _) in steps {
        let pipeline: Vec<Vec<String>> = stages
            .iter()
            .map(|stage| {
                stage
                    .iter()
                    .map(|&(from, to)| masked[from..to].iter().collect())
                    .collect()
            })
            .collect();
        let piped = xargs::piped(&pipeline);
        if let Some(piped) = &piped {
            let body: String = chars[stages[0].first()?.0..stages[piped.stage - 1].last()?.1]
                .iter()
                .collect();
            let (words, spots) = (&pipeline[piped.stage], &stages[piped.stage]);
            let (from, to) = (spots[piped.child].0, spots.last()?.1);
            let listing = words::listing(&body)?;
            let child = &words[piped.child..];
            // A newline-separated name can hold a space or begin with `-`,
            // and `xargs sed` then reads that piece as an option. The name
            // walk only sees the files present now, so this shape stays
            // unprojected unless the names are NUL-separated.
            if !piped.null_separated && unquoted(child.first()?) == "sed" {
                return None;
            }
            if listing.null_separated != piped.null_separated
                || spans.iter().any(|span| span.start < to && from < span.end)
                || !pipeline[..piped.stage]
                    .iter()
                    .all(|stage| only_reads(stage))
                || !only_reads(child)
                || !admitted(&listing, &body, !piped.null_separated)
            {
                return None;
            }
            written.push(Edit::new(stages[0].first()?.0, from, "", ""));
            let places = piped.marked.clone().unwrap_or(vec![words.len()]);
            if !places.iter().all(|&at| operand(&words[piped.child..at])) {
                return None;
            }
            if piped.marked.is_some() {
                written.extend(places.iter().map(|&at| {
                    let (from, to) = spots[at];
                    Edit::new(from, to, fanout::PLACEHOLDER, fanout::PLACEHOLDER)
                }));
            } else {
                may_search_here |= !piped.needs_names && searches_without_operands(child);
                written.push(Edit::new(to, to, APPENDED, ""));
            }
        }
        let read = piped.map_or(0, |piped| piped.stage + 1);
        for (stage, words) in stages.iter().zip(&pipeline).skip(read) {
            if !only_reads(words) {
                return None;
            }
            for (at, &(from, to)) in stage.iter().enumerate() {
                let Some(span) = spans
                    .iter()
                    .find(|span| from <= span.start && span.end <= to)
                else {
                    continue;
                };
                let bare = span.start == from && span.end == to;
                let quoted = span.start == from + 1
                    && span.end + 1 == to
                    && masked[from] == '"'
                    && masked[to - 1] == '"';
                if !(bare || quoted) || !operand(&words[..at]) {
                    continue;
                }
                let Some(listing) = words::listing(&span.body) else {
                    continue;
                };
                if listing.null_separated || !admitted(&listing, &span.body, bare) {
                    return None;
                }
                may_search_here |= bare && searches_without_operands(&words[..at]);
                let empty = if bare { "" } else { fanout::PLACEHOLDER };
                written.push(Edit::new(span.start, span.end, fanout::PLACEHOLDER, empty));
            }
        }
    }
    if written.is_empty() {
        return None;
    }
    let with = |value: &dyn Fn(&Edit) -> &'static str| {
        let mut out = String::with_capacity(text.len());
        let mut cursor = 0;
        for edit in &written {
            out.extend(&chars[cursor..edit.from]);
            out.push_str(value(edit));
            cursor = edit.to;
        }
        out.extend(&chars[cursor..]);
        out
    };
    if may_search_here && !allowed(&with(&|edit| edit.empty)) {
        return None;
    }
    Some(with(&|edit| edit.found))
}

/// [`fanout::PLACEHOLDER`] as a word of its own after the last one.
const APPENDED: &str = " guard-fanout-result";

/// A part of the command and what stands there instead.
struct Edit {
    from: usize,
    to: usize,
    /// With a file the listing found.
    found: &'static str,
    /// With nothing found.
    empty: &'static str,
}

impl Edit {
    fn new(from: usize, to: usize, found: &'static str, empty: &'static str) -> Self {
        Self {
            from,
            to,
            found,
            empty,
        }
    }
}

/// Whether a reader left without a file may search or list the working
/// directory.
fn searches_without_operands(words: &[String]) -> bool {
    let child: Vec<String> = words.iter().map(|word| unquoted(word)).collect();
    !matches!(
        child.first().map(String::as_str),
        Some("sed" | "echo" | "basename" | "dirname")
    ) && (child.first().is_some_and(|program| program == "ls")
        || !fanout::bounded_without_operands(&child))
}

/// Whether the next word after `before` is a file the program reads. The
/// first operand of `grep`, `rg` and `sed` is a pattern or a script, so one
/// has to be written already.
fn operand(before: &[String]) -> bool {
    let Some((program, rest)) = before.split_first() else {
        return false;
    };
    READERS.split(' ').any(|reader| reader == program)
        && (!matches!(program.as_str(), "grep" | "rg" | "sed")
            || rest.iter().any(|word| !word.starts_with('-')))
}

/// What a listing prints names from.
struct Listing {
    roots: Vec<String>,
    /// The content search that reads every file the listing can print.
    content: String,
    /// Whether a symbolic link can be among the names.
    links: bool,
    /// Whether the last part of a root may be a pattern the shell expands.
    patterns: bool,
    /// Whether only entries directly in a root's folder are printed, and a
    /// folder among them would print bare names instead.
    flat: bool,
    /// Whether every name printed is an entry on disk below a root, rather
    /// than one only the repository's index holds.
    on_disk: bool,
    /// Whether each name ends in a NUL byte rather than a line break.
    null_separated: bool,
    /// Whether Git prints a name holding a quote, a backslash or a letter
    /// outside ASCII in its own quoted spelling, which is another path.
    escaped: bool,
}

#[cfg(test)]
#[path = "chain_literals_listed_files_tests.rs"]
mod tests;
