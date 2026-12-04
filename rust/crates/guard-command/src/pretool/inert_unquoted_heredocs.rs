//! Heredocs with an unquoted delimiter whose body the shell cannot change.
//!
//! The shell expands only `$`, a backtick and a backslash in the body of a
//! heredoc whose delimiter is unquoted. A body with none of the three reaches
//! the program byte for byte, exactly as it would under `<<'EOF'`. Agents
//! write `python3 - <<PY` or `cat <<EOF > notes.txt` with such bodies, and the
//! unquoted spelling was held for review while the quoted one, which runs the
//! same bytes, was judged on its merits. Here the text is judged with those
//! delimiters quoted. The sandbox launcher repeats the same projection when it
//! rebuilds the shape from the raw text, so a contained verdict launches the
//! command it was judged as.
//!
//! The projection applies only when every unquoted heredoc on the line has an
//! inert body and a plain-word delimiter, and the text outside the bodies has
//! no command substitution: a heredoc inside `$(...)` or backticks is read by
//! the rules that judge that substitution.

use guard_contracts::PreToolResultV1;
use serde_json::Value;

use crate::shell_structure::{extract_heredocs, mask_heredoc_bodies};

const MAX_COMMAND_CHARS: usize = 32_768;

/// `text` with the delimiter of each unquoted heredoc quoted, or `None` when
/// it has none, or any of them could still expand.
pub(in crate::pretool) fn quoted(text: &str) -> Option<String> {
    if text.len() > MAX_COMMAND_CHARS || !text.contains("<<") || text.contains('\0') {
        return None;
    }
    let heredocs = extract_heredocs(text);
    if !heredocs.iter().any(|heredoc| !heredoc.quoted) {
        return None;
    }
    let outline = mask_heredoc_bodies(text, &heredocs);
    // Inside `$[ ]`, `${ }`, `(( ))` or an array subscript `<<` is a shift,
    // not a heredoc, so the lines read here as a body would run as commands.
    if outline.contains("$(")
        || outline.contains('`')
        || outline.contains("$[")
        || outline.contains("${")
        || outline.contains("((")
    {
        return None;
    }
    let chars: Vec<char> = text.chars().collect();
    if heredocs
        .iter()
        .any(|heredoc| inside_brackets(&chars, heredoc.operator_start))
    {
        return None;
    }
    let mut projected = String::with_capacity(text.len() + 2 * heredocs.len());
    let mut cursor = 0usize;
    for heredoc in heredocs.iter().filter(|heredoc| !heredoc.quoted) {
        if heredoc.body.contains(['$', '`', '\\']) {
            return None;
        }
        let delimiter = &heredoc.delimiter;
        if delimiter.is_empty()
            || !delimiter
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || character == '_')
        {
            return None;
        }
        let declaration: String = chars
            .get(heredoc.operator_start..heredoc.declaration_end)?
            .iter()
            .collect();
        let operand = declaration.strip_prefix("<<")?;
        let operand = operand.strip_prefix('-').unwrap_or(operand);
        if operand.trim_start() != delimiter.as_str() || heredoc.operator_start < cursor {
            return None;
        }
        // The shell's delimiter is the whole word. `<<EOF.foo` ends its body
        // at `EOF.foo`, not at the `EOF` read here, so the body judged would
        // not be the body the shell expands. Only a blank, a newline or a
        // metacharacter ends the word: a carriage return, form feed or
        // non-breaking space stays inside it.
        if chars.get(heredoc.declaration_end).is_some_and(|next| {
            !matches!(
                next,
                ' ' | '\t' | '\n' | ';' | '&' | '|' | '<' | '>' | '(' | ')'
            )
        }) {
            return None;
        }
        let word_start = heredoc.declaration_end - delimiter.chars().count();
        projected.extend(&chars[cursor..word_start]);
        projected.push('\'');
        projected.push_str(delimiter);
        projected.push('\'');
        cursor = heredoc.declaration_end;
    }
    projected.extend(&chars[cursor..]);
    Some(projected)
}

/// Whether an unclosed `[` precedes `operator` on its line, as in
/// `a[1 << X]=3`, where the shell reads `<<` as part of the subscript.
fn inside_brackets(chars: &[char], operator: usize) -> bool {
    let Some(before) = chars.get(..operator) else {
        return true;
    };
    let line = before
        .iter()
        .rposition(|character| *character == '\n')
        .map_or(before, |newline| &before[newline + 1..]);
    let opened = line.iter().filter(|character| **character == '[').count();
    let closed = line.iter().filter(|character| **character == ']').count();
    opened > closed
}

/// Replace a review of the raw text with the verdict for the same text with
/// its inert heredocs quoted. A sandbox verdict stands only when the launcher,
/// which rebuilds its shape from the raw text, would run it.
pub(super) fn rejudge(
    raw: PreToolResultV1,
    payload: &Value,
    context: super::super::PathContext<'_>,
    judge: impl Fn(&Value) -> PreToolResultV1,
) -> PreToolResultV1 {
    if raw.minimum_action != "review" {
        return raw;
    }
    let Some(command) = super::extract_generic_signals(payload)
        .ok()
        .and_then(|signals| signals.command)
    else {
        return raw;
    };
    let Some(projected) = quoted(&command) else {
        return raw;
    };
    let judged = judge(&super::payload_with_command(payload, &command, &projected));
    match judged.minimum_action.as_str() {
        "allow" | "warn" | "block" => judged,
        "sandbox-required"
            if super::chain_literals::launch::launches_as_judged(&judged, &command, context) =>
        {
            judged
        }
        _ => raw,
    }
}

#[cfg(test)]
#[path = "inert_unquoted_heredocs_tests.rs"]
mod tests;
