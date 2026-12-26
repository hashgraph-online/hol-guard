//! Text a pipeline filter matches: the pattern a later `grep` or `rg` stage
//! applies to the standard input it is handed. A stage proven to read only
//! its standard input opens no file, so a word such as `.git`, `.ssh/` or
//! `config` there names no path: it selects lines of output the earlier
//! stages already produced. Every other token of the command still meets the
//! sensitive-text and path screens. A credential keyword in the pattern is
//! not one of them: a stdin-only stage can only narrow what the stages
//! before it already wrote, so `git diff | rg -n password` discloses less
//! than the `git diff` the screens already allowed on its own.

use crate::CommandSegmentV1;

/// Shell text that makes a word do more than match the lines it is handed: a
/// redirect opens a file, a glob or a brace expansion splits into further
/// operands, and a substitution brings in text no screen has seen. The model
/// keeps each of them inside the word it was written against.
pub(super) const EXPANDABLE: [char; 12] =
    ['<', '>', '*', '?', '[', '{', '}', '$', '`', '&', ';', '('];

/// Whether a segment is a later pipeline stage whose words a caller may set
/// aside as patterns. Being handed standard input is not enough on its own:
/// `grep .env<.env` opens the very file the mask would hide, `grep -v .env*`
/// expands into one once `.env.local` exists beside it, and
/// `grep -v .env{,.local}` writes that second operand out itself, so a word
/// carrying shell syntax stays in view.
pub(super) fn maskable_filter_segment(segment: &CommandSegmentV1) -> bool {
    segment.pipeline_index > 0
        && !segment.arguments.is_empty()
        && segment.environment_names.is_empty()
        && segment.wrapper_chain.is_empty()
        && !segment.path_overridden
        && segment.tokens.len() == segment.arguments.len() + 1
        && (!segment
            .tokens
            .iter()
            .any(|token| token.contains(EXPANDABLE))
            || shell_syntax_quoted(&segment.text))
}

/// Whether every character of `text` the shell would act on sits inside
/// quotes. The words reach the program with their quotes removed, so
/// `grep -E "^\+.*api\.base"` hands over a `*` that never globbed; reading the
/// written text tells that apart from `grep -v .env*`. A redirect, a brace,
/// an unquoted glob or backslash, and any `$` or backtick inside double
/// quotes still refuse.
fn shell_syntax_quoted(text: &str) -> bool {
    let mut quote: Option<char> = None;
    let mut characters = text.chars();
    while let Some(character) = characters.next() {
        match quote {
            Some(open) if character == open => quote = None,
            Some('"') if matches!(character, '$' | '`') => return false,
            Some('"') if character == '\\' => {
                characters.next();
            }
            Some(_) => {}
            None if matches!(character, '\'' | '"') => quote = Some(character),
            None if character == '\\' || EXPANDABLE.contains(&character) => return false,
            None => {}
        }
    }
    quote.is_none()
}

/// One segment's program name alone, when the segment is a later pipeline
/// stage whose arguments are proven to read only standard input. Those
/// arguments are switches, counts and patterns; the proof refuses a file
/// operand, a pattern file and a recursive walk, so none of them is a path
/// the stage opens.
pub(super) fn segment_without_patterns(segment: &CommandSegmentV1) -> Option<String> {
    let executable = segment.executable.as_deref()?;
    if !maskable_filter_segment(segment) {
        return None;
    }
    let words = super::listing_reads::literal_words(&segment.text);
    let stdin_only = match super::executable_basename(executable) {
        "grep" | "egrep" | "fgrep" => {
            super::search::safe_grep_stdin_arguments(&segment.arguments, &words)
        }
        "rg" => super::search::safe_rg_stdin_arguments(&segment.arguments, &words),
        _ => false,
    };
    stdin_only.then(|| segment.tokens[0].clone())
}

#[cfg(test)]
#[path = "filter_pattern_text_tests.rs"]
mod tests;
