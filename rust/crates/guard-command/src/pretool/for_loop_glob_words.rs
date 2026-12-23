//! `for f in *.md; do wc -l < "$f"; done` counts the lines of each Markdown
//! file. The unroller writes a pattern word out unexpanded, which is the
//! same work only where the body hands the variable to a command as a whole
//! word. A redirection opens one file, and refuses a pattern that matches
//! more than one, and a substitution reads the word in a shell of its own, so
//! a body that does either kept the loop in review.
//!
//! The shell expands every loop word before the first pass runs, so the loop
//! is the same loop written over the names each pattern matches. This pass
//! lists the working directory with the reader glob proof, which admits a
//! pattern only when every name it can match is a bounded, non-sensitive
//! regular file, and writes those names into the header. The written loop is
//! then judged by the ordinary unroller and proofs, name by name.
//!
//! The loop may open the command or stand after other steps. The header
//! expands when the loop is reached, so a step in front may add no entry and
//! change no shell state: each one is a program known to create nothing, such
//! as `ls` or `echo`. One leading `cd DIR &&` is followed instead, and the
//! names are then listed in that folder.
//!
//! Only patterns of plain characters, `*` and `?` are read, bare or below a
//! folder, with a comma brace written out first the way the shell does. Only
//! names made of plain characters are written out, so no name splits, expands
//! or reads as an option. The proof matches a superset of what the shell
//! matches, so the written loop may run its body for a name the shell would
//! skip; every such name is proven like the rest. Anything else, or more
//! names than the unroller writes out, keeps the review.

use super::control_flow_chain::{changes_shell_state, first_loop, loops::spliced_loops};
use super::for_loop_unroll::{brace, cd_prefix, unroll_at};

/// The most words written into one loop, the unroller's own word bound.
const MAX_WORDS: usize = 32;

/// `command` with each pattern in its first `for NAME in WORD...;` header
/// written out as the names it matches where the loop runs; `None` when the
/// command holds no such loop, a step in front of it could change what the
/// pattern matches, or any pattern cannot be written out.
pub(super) fn expand(command: &str, context: super::PathContext<'_>) -> Option<String> {
    let start = first_loop(command)?;
    let (before, looped) = command.split_at(start);
    let folder = folder_at_the_loop(before, context)?;
    let context = super::PathContext {
        cwd: folder.as_deref().or(context.cwd),
        ..context
    };
    let rest = looped.strip_prefix("for")?;
    if !rest.starts_with([' ', '\t']) {
        return None;
    }
    let rest = rest.trim_start_matches([' ', '\t']);
    let name_end = rest.find([' ', '\t'])?;
    let name = &rest[..name_end];
    if name.is_empty()
        || name.starts_with(|c: char| c.is_ascii_digit())
        || !name.chars().all(|c| c == '_' || c.is_ascii_alphanumeric())
    {
        return None;
    }
    let rest = rest[name_end..]
        .trim_start_matches([' ', '\t'])
        .strip_prefix("in")?;
    if !rest.starts_with([' ', '\t']) {
        return None;
    }
    let list_end = rest.find([';', '\n'])?;
    let (list, after) = rest.split_at(list_end);
    if !after
        .trim_start_matches([';', '\n', ' ', '\t'])
        .strip_prefix("do")
        .is_some_and(|body| body.starts_with([' ', '\t', '\n']))
    {
        return None;
    }
    let mut words = Vec::new();
    let mut patterned = false;
    for word in list.split([' ', '\t']).filter(|word| !word.is_empty()) {
        let alternatives = match word.contains('{') {
            true => brace::list_words("", word)?.0,
            false => vec![word.to_owned()],
        };
        for word in alternatives {
            // The bound is checked as the list grows, so a header that repeats
            // a pattern stops listing the directory once it is past the bound.
            if words.len() >= MAX_WORDS {
                return None;
            }
            patterned |= word.contains(['*', '?']);
            words.extend(written_out(word, context)?);
        }
    }
    if !patterned || words.is_empty() || words.len() > MAX_WORDS {
        return None;
    }
    let header_start = command.len() - rest.len();
    Some(format!(
        "{} {}{}",
        &command[..header_start],
        words.join(" "),
        after
    ))
}

/// The names one header word stands for: the word itself when it is plain,
/// otherwise every name its pattern matches.
fn written_out(word: String, context: super::PathContext<'_>) -> Option<Vec<String>> {
    if word.starts_with('-')
        || !word
            .chars()
            .all(|c| plain(c) || matches!(c, '*' | '?' | '/'))
    {
        return None;
    }
    if !word.contains(['*', '?']) {
        return Some(vec![word]);
    }
    let mut names = super::safe_reads::glob_file_matches(&word, context)
        .or_else(|| super::safe_reads::directory_glob_file_matches(&word, context))?;
    if !names
        .iter()
        .all(|name| !name.starts_with('-') && name.chars().all(|c| plain(c) || c == '/'))
    {
        return None;
    }
    names.sort();
    Some(names)
}

/// The folder the loop's patterns are expanded in, given the steps in front
/// of it: `Some(None)` for the session's own folder, `Some(Some(folder))`
/// after a leading `cd`, and `None` when a step may add an entry or change
/// the shell the header is read in.
fn folder_at_the_loop(before: &str, context: super::PathContext<'_>) -> Option<Option<String>> {
    if before.trim().is_empty() {
        return Some(None);
    }
    let (entered, rest) = cd_prefix(before.trim_start()).unwrap_or_default();
    if !entered.is_empty() && rest.trim().is_empty() {
        let folder = entered.strip_prefix("cd ")?.strip_suffix(" && ")?;
        return entered_folder(folder, context).map(Some);
    }
    let steps = before
        .trim_end()
        .trim_end_matches(';')
        .trim_end_matches("&&")
        .trim_end();
    let model = crate::parse_command(&crate::CommandModelRequestV1 {
        command: steps.to_owned(),
        dialect: "posix".to_owned(),
        transport: "shell_string".to_owned(),
        extraction_provenance: "loop-prefix".to_owned(),
    })
    .ok()?;
    (!model.segments.is_empty()
        && model.segments.iter().all(|step| {
            super::search::grep::creates_nothing(step)
                && step.executable.as_deref() != Some("cd")
                && !changes_shell_state(&step.text)
        }))
    .then_some(None)
}

/// The folder `cd FOLDER` enters, when the text alone says which one it is:
/// plain characters, no `..`, and nothing `CDPATH` could send elsewhere.
fn entered_folder(folder: &str, context: super::PathContext<'_>) -> Option<String> {
    let path = std::path::Path::new(folder);
    let searched = !path.is_absolute() && !folder.starts_with("./");
    if !folder.chars().all(|c| plain(c) || c == '/')
        || folder.split('/').any(|part| part == "..")
        || (searched && !context.cdpath_unset)
    {
        return None;
    }
    let entered = std::path::Path::new(context.cwd?).join(path);
    entered
        .is_dir()
        .then(|| entered.to_str().map(str::to_owned))?
}

/// The list a command's `for` loops unroll to: written over their own words
/// when those are plain, otherwise over the names the first loop's patterns
/// match ([`expand`]). A loop may stand alone or among other steps.
pub(super) fn unrolled(
    command: &str,
    context: super::PathContext<'_>,
    home_dir: Option<&str>,
) -> Option<String> {
    let written = |text: &str| unroll_at(text, home_dir).or_else(|| spliced_loops(text, home_dir));
    written(command).or_else(|| written(&expand(command, context)?))
}

/// A character that stays one literal word wherever the shell reads it.
fn plain(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | '+' | '@' | '%' | ',')
}

#[cfg(test)]
#[path = "for_loop_glob_words_tests.rs"]
mod tests;
