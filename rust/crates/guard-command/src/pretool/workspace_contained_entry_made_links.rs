//! A link made in the command keeps Guard's own review when contained entry
//! is on.
//!
//! Guard resolves a name that already exists before it decides, so a write
//! through a link that is on disk is read for what it reaches. A link the
//! command makes itself does not exist yet when the command is checked, so
//! the check sees an ordinary name. With the sandbox off the command is an
//! unproven shape and gets a review. Contained entry must not turn that
//! review into a run in the box: the box would deny the write, but it is a
//! second wall, never a stand-in for the stop Guard gives with the sandbox off.
//! So a command keeps its review when it:
//!
//! * makes a link (`ln`, `cp -s`, `cp -l`) whose target is a protected place:
//!   Git's metadata, Guard's own state, a credential store or an environment
//!   file, the home folder, or a path outside the workspace;
//! * makes a link and writes through that link's name in the same command;
//! * or hides a link maker from the parser (a shell wrapper, a heredoc body or
//!   an interpreter calling `symlink`).
//!
//! A link to an ordinary workspace path that is only read, or never named
//! again (`ln -s src lib && npm test`), still runs contained.

use crate::{CanonicalCommandV1, CommandSegmentV1};
use std::path::{Component, Path};

/// Folders and files that are protected wherever they sit in a path.
const PROTECTED_COMPONENTS: &[&str] = &[
    ".git",
    ".hol-guard",
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".docker",
    ".npmrc",
    ".netrc",
    ".pypirc",
];
/// Programs that only read or print what they are given. A segment running one
/// of them writes only through a redirection.
const READERS: &[&str] = &[
    "cat", "head", "tail", "less", "more", "ls", "stat", "wc", "grep", "rg", "diff", "cmp", "od",
    "hexdump", "strings", "test", "[", "echo", "printf", "cd", "pwd", "true", "false", "realpath",
    "readlink", "basename", "dirname",
];
/// Programs that run text of their own, so a link maker may sit in it unseen.
const OPAQUE_RUNNERS: &[&str] = &[
    "sh", "bash", "zsh", "dash", "ksh", "eval", "xargs", "env", "python", "python3", "node",
    "perl", "ruby", "php", "deno", "bun",
];
/// Programs that run a shell text of their own; the word anywhere in the
/// command means a link maker may sit inside that text.
const SHELL_RUNNERS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh", "eval", "xargs"];
/// Characters that end a word when a segment's text is read for names.
const WORD_BREAKS: &str = "'\"`()[]{},;|&<>=";

/// Whether the command makes a link in a way the sandbox must not stand in
/// for Guard's review.
pub(super) fn keeps_review(
    model: &CanonicalCommandV1,
    command_text: Option<&str>,
    workspace: &Path,
) -> bool {
    let text = command_text.unwrap_or(&model.normalized_text);
    let makers: Vec<usize> = model
        .segments
        .iter()
        .enumerate()
        .filter(|(_, segment)| makes_links(segment))
        .map(|(index, _)| index)
        .collect();
    if hides_a_link_maker(model, text) {
        crate::pretool::screen_trace::step("wc_entry_made_links:73");
        return true;
    }
    makers.iter().any(|index| {
        let (targets, names) = operands(&model.segments[*index]);
        targets
            .iter()
            .any(|target| protected_target(target, workspace))
            || crate::pretool::screen_trace::step("wc_entry_made_links:80") || model
                .segments
                .iter()
                .enumerate()
                .filter(|(other, _)| other != index)
                .any(|(_, segment)| writes_through(segment, &names))
    })
}

fn program(segment: &CommandSegmentV1) -> &str {
    crate::pretool::executable_basename(segment.executable.as_deref().unwrap_or_default())
}

/// `ln`, `link`, or `cp` asked to link instead of copy.
fn makes_links(segment: &CommandSegmentV1) -> bool {
    match program(segment) {
        "ln" | "link" => true,
        "cp" => segment.arguments.iter().any(|argument| {
            matches!(argument.as_str(), "--symbolic-link" | "--link")
                || crate::pretool::screen_trace::step("wc_entry_made_links:99") || (argument.starts_with('-')
                    && !argument.starts_with("--")
                    && argument.chars().any(|flag| matches!(flag, 's' | 'l')))
        }),
        _ => false,
    }
}

/// The operands a link maker reads from and the names it creates. With a
/// target-directory option, or one operand, every operand counts as both.
fn operands(segment: &CommandSegmentV1) -> (Vec<String>, Vec<String>) {
    let mut words = Vec::new();
    let mut literal = false;
    let mut directory_option = false;
    for argument in &segment.arguments {
        if !literal && argument == "--" {
            literal = true;
        } else if !literal && argument.starts_with('-') && argument.len() > 1 {
            directory_option |= argument == "-t"
                || crate::pretool::screen_trace::step("wc_entry_made_links:118") || argument.starts_with("--target-directory")
                || crate::pretool::screen_trace::step("wc_entry_made_links:119") || (!argument.starts_with("--") && argument.contains('t'));
        } else {
            words.push(unquote(argument).to_owned());
        }
    }
    if directory_option || words.len() < 2 {
        let names = words
            .iter()
            .map(|word| name_form(word))
            .chain(words.iter().filter_map(|word| {
                Path::new(word)
                    .file_name()
                    .and_then(|name| name.to_str())
                    .map(str::to_owned)
            }))
            .collect();
        return (words, names);
    }
    let name = name_form(words.last().map_or("", String::as_str));
    words.pop();
    (words, vec![name])
}

fn unquote(word: &str) -> &str {
    word.trim_matches(|c| c == '\'' || c == '"')
}

/// A name as later words would spell it: no leading `./`, no trailing `/`.
fn name_form(word: &str) -> String {
    let mut name = unquote(word);
    while let Some(rest) = name.strip_prefix("./") {
        name = rest;
    }
    name.trim_end_matches('/').to_owned()
}

fn protected_target(target: &str, workspace: &Path) -> bool {
    if target.starts_with('~') || target.contains("$HOME") || target.contains("${HOME}") {
        crate::pretool::screen_trace::step("wc_entry_made_links:157");
        return true;
    }
    let path = Path::new(target);
    if path.is_absolute() && !path.starts_with(workspace) {
        crate::pretool::screen_trace::step("wc_entry_made_links:161");
        return true;
    }
    path.components().any(|component| match component {
        Component::Normal(name) => name.to_str().is_some_and(|name| {
            PROTECTED_COMPONENTS.contains(&name) || name == ".env" || name.starts_with(".env.")
        }),
        _ => false,
    })
}

/// Whether the segment writes (it is no plain reader, or it redirects) and
/// one of its words is a made link's name or a path under it.
fn writes_through(segment: &CommandSegmentV1, names: &[String]) -> bool {
    let reads_only = READERS.contains(&program(segment)) && segment.wrapper_chain.is_empty();
    if reads_only && !segment.text.contains('>') {
        return false;
    }
    segment
        .text
        .split(|c: char| c.is_whitespace() || WORD_BREAKS.contains(c))
        .map(name_form)
        .filter(|word| !word.is_empty())
        .any(|word| {
            names
                .iter()
                .filter(|name| !name.is_empty())
                .any(|name| word == *name || word.starts_with(&format!("{name}/")))
        })
}

/// A link maker the parsed segments do not show: no segments at all (a
/// heredoc), a runner of text of its own, a wrapper, or a shell the parser
/// looked into (`bash -c "ln -s a b"` shows the link maker as a plain segment
/// while the shell's own text is what runs).
fn hides_a_link_maker(model: &CanonicalCommandV1, text: &str) -> bool {
    let words: Vec<String> = text
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .map(str::to_ascii_lowercase)
        .collect();
    let opaque = model.segments.is_empty()
        || crate::pretool::screen_trace::step("wc_entry_made_links:201") || !model.wrapper_chain.is_empty()
        || crate::pretool::screen_trace::step("wc_entry_made_links:202") || model.segments.iter().any(|segment| {
            !segment.wrapper_chain.is_empty() || OPAQUE_RUNNERS.contains(&program(segment))
        })
        || crate::pretool::screen_trace::step("wc_entry_made_links:205") || words
            .iter()
            .any(|word| SHELL_RUNNERS.contains(&word.as_str()));
    opaque
        && words
            .iter()
            .any(|word| word == "ln" || word == "mklink" || word.starts_with("symlink"))
}

#[cfg(test)]
#[path = "workspace_contained_entry_made_links_tests.rs"]
mod tests;
