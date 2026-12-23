//! A script the command writes and runs, beside another script it only names.
//!
//! `cat > /tmp/w/g.py <<'PY' ... PY`, `python3 /tmp/w/g.py` and then
//! `python3 tools/check.py` each reach review on their own. Together they
//! blocked with no approval left to give: one reader asks that the text wrote
//! every script it launches, the other that it wrote none. A program spelled
//! on standard input, `python3 - <<'PY'`, beside the written one met the same
//! two readers.
use crate::native_command_controls::unmodeled::compound::inline_sources::commands;
use crate::pretool::PathContext;

use super::{launch, runs_what_it_wrote, steps, unquoted_path};

/// `bare` and `shell`, the command without and with its redirects, where every
/// launch of a script the command wrote itself is replaced by `test`, so only
/// the other launches are left to judge. `None` when the command launches no
/// such script, or one of them may not hold the text the command spells: the
/// mix is never judged more loosely than that launch alone.
///
/// The arguments and redirects of a replaced launch stay in the text, so a
/// redirect over the other script still counts against it.
pub(in super::super) fn without_written_launches(
    text: &str,
    bare: &str,
    shell: &str,
    context: PathContext<'_>,
) -> Option<(String, String)> {
    let steps = steps(&launch::with_leading_settings(text))?;
    let mut own = Vec::new();
    for (index, step) in steps.iter().enumerate() {
        let Some(run) = launch(&step.words).filter(|_| !step.fed) else {
            continue;
        };
        if !steps
            .iter()
            .any(|step| step.writes.as_deref() == Some(run.path.as_str()))
        {
            continue;
        }
        if !runs_what_it_wrote(&steps, index, &run, text, context) {
            return None;
        }
        own.push(run.path);
    }
    if own.is_empty() {
        return None;
    }
    Some((without(bare, &own)?, without(shell, &own)?))
}

/// `shell` with each launch of a script in `own` replaced up to its path.
/// `None` unless exactly the launches proven one by one are found again: a
/// launch only one of the two readings recognizes was never proven.
///
/// `test` reads the words after it and writes nothing, as the readers of the
/// remaining launches know, so a script given another one's path as plain data
/// does not count as writing it.
fn without(shell: &str, own: &[String]) -> Option<String> {
    let filled = launch::with_leading_settings(shell);
    let (mut out, mut last, mut found) = (String::new(), 0, 0);
    for piece in commands(&filled)? {
        let words: Vec<String> = piece.split_whitespace().map(str::to_owned).collect();
        let Some(run) = launch(&words).filter(|run| own.contains(&run.path)) else {
            continue;
        };
        let start = piece.as_ptr() as usize - filled.as_ptr() as usize;
        let script = piece
            .split_whitespace()
            .find(|word| unquoted_path(word).as_deref() == Some(run.path.as_str()))?;
        out.push_str(&filled[last..start]);
        out.push_str("test");
        found += 1;
        last = script.as_ptr() as usize - filled.as_ptr() as usize + script.len();
    }
    out.push_str(&filled[last..]);
    (found == own.len()).then_some(out)
}

#[cfg(test)]
#[path = "native_command_unmodeled_written_mixed_tests.rs"]
mod tests;
