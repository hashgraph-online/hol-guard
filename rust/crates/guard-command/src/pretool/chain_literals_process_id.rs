//! `ps -o pid,etime -p $(pgrep -f build | head -1)` reports on the process
//! another command looks up. The lookup prints process ids and nothing else
//! (see [`crate::read_only_fanout::process`]), so it is a value producer like
//! `date`: its value is written as a fixed id and the `ps` is judged on its
//! words.
//!
//! The value is read only as a word of its own right after the `-p` of `ps`.
//! There every value the lookup can print selects processes: one id does what
//! the stand-in does, several select several, and none leaves `-p` without an
//! id, which `ps` refuses. Anywhere else, the operand of `kill` among them,
//! the substitution stays opaque. The lookup is judged as a command of its
//! own by the caller before the projection is used.

use super::line_number::stages;
use crate::read_only_fanout::process;
use crate::shell_structure::ShellCommandSubstitution;

/// Stand-in for the id a lookup prints.
pub(super) const ID_VALUE: &str = process::PROCESS_ID;

const MAX_BODY_CHARS: usize = 512;

/// The stand-in for `body` when it is a process lookup.
pub(super) fn stand_in(body: &str) -> Option<&'static str> {
    if body.len() > MAX_BODY_CHARS {
        return None;
    }
    // Dropping the errors leaves the printed value as it is.
    let stages = stages(&body.replace(" 2>/dev/null", ""))?;
    let mut stages = stages
        .iter()
        .map(|words| words.iter().map(String::as_str).collect::<Vec<_>>());
    (process::lists_ids(&stages.next()?) && stages.all(|words| process::keeps_ids(&words)))
        .then_some(ID_VALUE)
}

/// Whether `substitution` is a word of its own after the `-p` of `ps`.
pub(super) fn id_slot(
    chars: &[char],
    spans: &[ShellCommandSubstitution],
    substitution: &ShellCommandSubstitution,
) -> bool {
    let Some(before) = super::git_value::command_before(chars, spans, substitution.start) else {
        return false;
    };
    let quoted = before.ends_with('"');
    if quoted && chars.get(substitution.end) != Some(&'"') {
        return false;
    }
    let head = before.strip_suffix('"').unwrap_or(&before);
    let after = chars.get(substitution.end + usize::from(quoted));
    let words: Vec<&str> = head.split_ascii_whitespace().collect();
    head.ends_with([' ', '\t'])
        && after.is_none_or(|c| c.is_ascii_whitespace() || matches!(c, ';' | '|' | '&' | ')'))
        && matches!(words.as_slice(), ["ps", .., option] if process::selects_by_id(option))
}

#[cfg(test)]
#[path = "chain_literals_process_id_tests.rs"]
mod tests;
