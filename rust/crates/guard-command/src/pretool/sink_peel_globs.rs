//! Glob words in a peeled command, written out the way the shell expands them
//! before the program starts, so the core the sink runs receives the same
//! words the program would have.
use std::path::Path;

use super::lexer::lex_marked;
use super::shlex_join;
use crate::pretool::workspace_contained::links::glob::shell_words;

/// The most entries the ASCII check reads, the glob scanner's own entry limit;
/// a larger directory is refused, as the scanner refuses it.
const MAX_GLOB_ENTRIES: usize = 20_000;

/// The text with each glob word written out as the words the shell hands
/// the program, read from `base`, the directory the shell expands them in. A
/// pattern that matches nothing stays one word, quoted, as the shell passes
/// it. `None` when there is nothing to expand or the expansion is not fully
/// known: any other expansion, a glob word with a quoted part, a pattern in
/// an assignment, in command or in redirect position, a directory change,
/// after which the shell expands the words somewhere else, more than one
/// matching name, a glob in a directory component, or a non-ASCII pattern or
/// name in the directory it reads, since the shell's locale decides their
/// order and what a pattern character matches (glibc's
/// UTF-8 collation ignores case and punctuation, and some locales read `aa`
/// or `ch` as one letter), or a glob in an output filter after the core's
/// first `|`, which the filter check reads as written. Windows shells hand
/// `*` to the program, so nothing is expanded there.
pub(super) fn expanded_globs(text: &str, base: &Path, entered: bool) -> Option<String> {
    if cfg!(windows) {
        return None;
    }
    let lexed = lex_marked(text).ok()?;
    if entered
        || lexed.exact
        || lexed.inexact_beyond_globs
        || lexed
            .tokens
            .iter()
            .any(|(value, operator)| !operator && matches!(value.as_str(), "cd" | "pushd" | "popd"))
    {
        return None;
    }
    let characters: Vec<char> = text.chars().collect();
    let mut expanded = String::new();
    let mut at = 0;
    // Whether the next word still precedes the command name: at the start, and
    // after any operator, including a redirect whose target comes next.
    let mut leading = true;
    let mut piped = false;
    for ((value, operator), span) in lexed.tokens.iter().zip(&lexed.globs) {
        if *operator {
            // `2>&1` takes no target word, so the next word keeps its place.
            leading |= value != "2>&1";
            piped |= value.starts_with('|');
            continue;
        }
        // Bash expands no glob in a leading `NAME=value` assignment, nor does
        // this peel expand the command name or a redirect target.
        let assignment = crate::parser_executables::assignment_name(value).is_some();
        let before_arguments = leading;
        leading &= assignment;
        let Some((from, to)) = *span else {
            continue;
        };
        if before_arguments || piped {
            return None;
        }
        // Outside ASCII the shell's locale decides what `?` or a bracket
        // matches (one byte in the C locale, one character in UTF-8), so the
        // pattern, and every name in the one directory it is read from, must
        // be ASCII for the scan to agree with the shell.
        if !value.is_ascii() || !ascii_directory(value, base) {
            return None;
        }
        let words = shell_words(value, base)?;
        if words.len() != 1 {
            return None;
        }
        expanded.extend(&characters[at..from]);
        expanded.push_str(&shlex_join(words.iter().map(String::as_str)));
        at = to;
    }
    expanded.extend(&characters[at..]);
    Some(expanded)
}

/// Whether `pattern` keeps its glob characters in its last component and the
/// directory that component is read from lists only ASCII names.
fn ascii_directory(pattern: &str, base: &Path) -> bool {
    let (directory, _) = pattern.rsplit_once('/').unwrap_or(("", pattern));
    if directory.contains(['*', '?', '[']) {
        return false;
    }
    // A missing directory lists no names, so the pattern stays one word.
    let entries = match std::fs::read_dir(base.join(directory)) {
        Ok(entries) => entries,
        Err(error) => return error.kind() == std::io::ErrorKind::NotFound,
    };
    for (inspected, entry) in entries.enumerate() {
        if inspected >= MAX_GLOB_ENTRIES {
            return false;
        }
        let Ok(entry) = entry else {
            return false;
        };
        if !entry.file_name().to_str().is_some_and(str::is_ascii) {
            return false;
        }
    }
    true
}
