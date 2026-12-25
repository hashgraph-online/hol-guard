//! The shape the sink gives a command that entered the sandbox as issued.

use super::{issued_text_keeps_review, parse, text_keeps_review, unread};
use crate::shell_structure::extract_heredocs;
use crate::CanonicalCommandV1;
use std::path::Path;

/// The shape the sink runs a command that entered as issued: the exact
/// bytes, whole, with no script read outside the workspace. `None` when the
/// text no longer parses or one of the text screens keeps its review, so a
/// command edited after its decision cannot reach the sandbox this way.
pub(crate) fn raw_shape(
    text: &str,
    workspace: &Path,
    home: Option<&Path>,
) -> Option<super::super::Shape> {
    // The hook read the text without a `cd` into the folder it starts in too.
    let text = super::launch_folder::without_entering(text, workspace, home).unwrap_or(text);
    let model = parse(text)?;
    // The text of a note is data: only the file it lands in is judged.
    let judged = without_notes(text);
    let outputs = match judged.as_deref() {
        Some(bare) => without_its_outputs(&parse(bare)?, bare, workspace),
        None => without_its_outputs(&model, text, workspace),
    };
    let keeps = match outputs {
        Some((bare, read)) => {
            issued_text_keeps_review(&model, Some(text), workspace, home)
                || text_keeps_review(&read, Some(&bare), workspace, home)
        }
        None => text_keeps_review(&model, Some(text), workspace, home),
    };
    (!keeps).then(|| super::super::Shape {
        bootstrap: None,
        prefix: None,
        remainder: None,
        init_span: None,
        read_files: Vec::new(),
    })
}

/// `text` without the body of each note it writes, `cat > FILE <<'E'` or
/// `cat <<'E' > FILE`. The quoted delimiter keeps the body as it is and the
/// redirection takes all `cat` prints, so no other program reads it. `None`
/// when there is no heredoc or one of them is anything else, and when a
/// program that could run a note comes after it: that one keeps its review.
fn without_notes(text: &str) -> Option<String> {
    let chars: Vec<char> = text.chars().collect();
    let part = |from: usize, to: usize| chars.get(from..to).map(|part| part.iter().collect());
    let (mut out, mut at) = (String::with_capacity(text.len()), 0);
    let notes = extract_heredocs(text);
    let mut first = None;
    for note in &notes {
        let closed: String = part(note.body_end, note.end)?;
        // One heredoc a line, closed by its delimiter: a body that runs to
        // the end of the text says nothing about where the shell ends it.
        if !note.quoted || note.operator_start < at || closed.trim() != note.delimiter {
            return None;
        }
        let head: String = part(at, note.operator_start)?;
        let tail: String = part(note.declaration_end, note.body_start)?;
        let (earlier, line) = head.rsplit_once('\n').unwrap_or(("", &head));
        // `bash -s \\` on the line before makes `cat` its argument, and the
        // name after `>&` is a file: another program would read the body.
        if earlier.ends_with('\\') || line.contains(">&") || line.contains("<&") {
            return None;
        }
        // Quotes, substitutions, groups and comments could move the words
        // ahead of the operator into another command. None is read here.
        if line.contains(['\'', '"', '\\', '`', '$', '(', ')', '{', '}', '#', '|']) {
            return None;
        }
        let command = line.rsplit([';', '&']).next()?.trim();
        if !writes_a_note(command, tail.trim()) {
            return None;
        }
        let start = out.len() + head.trim_end().len() - command.len();
        first.get_or_insert(start);
        out.push_str(&head);
        out.push(' ');
        out.push_str(&tail);
        at = note.end;
    }
    let rest: String = part(at, chars.len())?;
    out.push_str(&rest);
    // A function, an alias or a remembered path can make `cat` a shell.
    let renamed = out.contains("()")
        || out.split(|c: char| !c.is_ascii_alphanumeric()).any(|word| {
            matches!(
                word,
                "alias" | "function" | "hash" | "enable" | "PATH" | "trap"
            )
        });
    let inert = !renamed && !out.contains("<<") && runs_no_note(&out, first?);
    inert.then_some(out)
}

/// Whether nothing in `text` can run a file written from `first` on: only
/// programs that print follow, and none before it is left in the background.
fn runs_no_note(text: &str, first: usize) -> bool {
    let joined = text.replace("2>&1", "").replace("&&", ";");
    let background = joined.replace(">&", "").replace("&>", "").contains('&');
    let after = text[first..].replace("2>&1", "");
    !background
        && !["`", "$(", "<(", ">("]
            .iter()
            .any(|form| after.contains(form))
        && after
            .split([';', '&', '|', '\n'])
            .filter_map(|step| step.split_whitespace().next())
            .all(|program| PRINTERS.contains(&program))
}

/// Programs that print what they are given and start no other.
const PRINTERS: [&str; 10] = [
    "cat", "echo", "printf", "ls", "wc", "head", "tail", "stat", "pwd", "true",
];

/// Whether the words around a heredoc are `cat` and one file that takes all
/// it prints.
fn writes_a_note(before: &str, after: &str) -> bool {
    let ends = |rest: &str| rest.is_empty() || rest.starts_with(';') || rest.starts_with("&&");
    match before.strip_prefix("cat") {
        Some("") => after_one_file(after).is_some_and(ends),
        Some(written) if written.starts_with([' ', '>']) => {
            after_one_file(written.trim_start()) == Some("") && ends(after)
        }
        _ => false,
    }
}

/// What follows `> FILE` or `>> FILE` at the start of `text`.
fn after_one_file(text: &str) -> Option<&str> {
    let target = text.strip_prefix(">>").or_else(|| text.strip_prefix('>'))?;
    let name = target.trim_start();
    let end = name
        .find(|c: char| !(c.is_ascii_alphanumeric() || "/._-+@,%=:".contains(c)))
        .unwrap_or(name.len());
    // zsh reads a leading `=` as the program of that name.
    (end > 0 && !name.starts_with('=')).then(|| name[end..].trim_start())
}

/// `text` without the files it writes, as the hook read it. A redirection
/// leaves the command not split, and every screen over the text as issued
/// still sees it. `None` when a target is not a plain name in the workspace
/// or runs something itself, and when the rest is not read in full either.
fn without_its_outputs(
    model: &CanonicalCommandV1,
    text: &str,
    workspace: &Path,
) -> Option<(String, CanonicalCommandV1)> {
    if unread::read_in_full(model)
        || ["`", "$(", ">(", "<<"]
            .iter()
            .any(|form| text.contains(form))
    {
        return None;
    }
    let plain = super::super::reach::redirect_targets(text)
        .all(|target| !target.contains(['$', '*', '?', '[', '{', '~', '\\']));
    if !plain || super::super::redirect_leaves(text, workspace, &[]) {
        return None;
    }
    let bare = crate::native_command_controls::without_output_redirections(text);
    if bare == text {
        return None;
    }
    if let Some(read) = parse(&bare).filter(unread::read_in_full) {
        return Some((bare, read));
    }
    // A file it reads, or `xargs` before a program that only reads, is read as
    // the hook does. Anything else hides something: judged as issued.
    let fed = super::harm::piped_inputs(&bare)?;
    let fed = super::reach_screens::reach::without_xargs(&fed).unwrap_or(fed);
    let read = parse(&fed).filter(unread::read_in_full)?;
    Some((fed, read))
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
#[path = "workspace_contained_entry_raw_shape_tests.rs"]
mod tests;
