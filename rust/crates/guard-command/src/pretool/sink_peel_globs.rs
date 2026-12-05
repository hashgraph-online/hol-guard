//! Glob words in a peeled command, written out the way the shell expands them
//! before the program starts, so the core the sink runs receives the same
//! words the program would have.
use std::path::Path;

use super::lexer::lex_marked;
use super::shlex_join;
use crate::pretool::workspace_contained::links::glob::shell_words;

/// The text with each glob word written out as the words the shell hands
/// the program, read from `base`, the directory the shell expands them in. A
/// pattern that matches nothing stays one word, quoted, as the shell passes
/// it. `None` when there is nothing to expand or the expansion is not fully
/// known: any other expansion, a glob word with a quoted part, a pattern in
/// an assignment, in command or in redirect position, a directory change,
/// after which the shell expands the words somewhere else, names whose
/// order depends on the shell's locale, or a glob in an output filter after
/// the core's first `|`, which the filter check reads as written. Windows
/// shells hand `*` to the program, so nothing is expanded there.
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
            leading = true;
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
        let words = shell_words(value, base)?;
        if !collation_free(&words) {
            return None;
        }
        expanded.extend(&characters[at..from]);
        expanded.push_str(&shlex_join(words.iter().map(String::as_str)));
        at = to;
    }
    expanded.extend(&characters[at..]);
    Some(expanded)
}

/// Whether the shell hands these names over in this order under any locale.
///
/// Bash sorts glob matches by the locale's collation. The C locale and
/// macOS sort by byte; glibc's UTF-8 locales compare letters and digits
/// first, ignoring case and punctuation, so `test_a.py` follows
/// `test_ab.py` there. The order is only known when both readings agree.
fn collation_free(names: &[String]) -> bool {
    let folded = |name: &String| -> String {
        name.chars()
            .filter(char::is_ascii_alphanumeric)
            .map(|character| character.to_ascii_lowercase())
            .collect()
    };
    names.iter().all(|name| name.is_ascii())
        && names
            .windows(2)
            .all(|pair| pair[0] < pair[1] && folded(&pair[0]) < folded(&pair[1]))
}
