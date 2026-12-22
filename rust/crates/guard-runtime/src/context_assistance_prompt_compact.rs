//! CIGAR's compaction of a finished Claude Code Bash call.
//!
//! Every byte a tool returns stays in the session and is read again on each
//! later model request. When CIGAR is on, an allowed Bash result whose output
//! has text that carries no information (pytest progress dots for passing
//! tests, session banners, rule padding, `git diff` index lines) is handed back
//! to Claude Code as `hookSpecificOutput.updatedToolOutput`, so the model reads
//! the shorter copy. Every failing, erroring or skipped outcome stays exactly
//! as the tool printed it. The one rule that drops file text is in a pytest
//! failure traceback: source lines far above each `>` line are replaced by a
//! marker, because the model has the file and pytest names the file and line
//! right below. The rules live in the `hol-cigar` library (`tool_output`),
//! shared with CIGAR's own Claude Code hook.
use guard_cigar_native::tool_output::compacted_bash_result;
use serde_json::Value;

/// Puts the compacted copy of a Bash result into `response` for Claude Code.
/// Leaves `response` alone for any other app, a call Guard did not allow, a
/// result with an unknown shape, or output with too little to save.
pub(super) fn compact_bash_output(response: &mut Value, payload: &Value, harness: &str) {
    if harness != "claude-code"
        || !passes_output(response)
        || prints_banner_text_later(payload)
        || carries_binary_patch(payload)
        || prints_progress_text_later(payload)
    {
        return;
    }
    let Some(updated) = payload.as_object().and_then(compacted_bash_result) else {
        return;
    };
    if let Some(output) = response
        .get_mut("hookSpecificOutput")
        .and_then(Value::as_object_mut)
    {
        output.insert("updatedToolOutput".into(), Value::Object(updated));
    }
}

/// Lines the library drops as pytest session banner wherever they appear.
const BANNER_PREFIXES: [&str; 3] = ["platform ", "cachedir: ", "plugins: "];

/// Whether a stream prints banner-shaped text outside the session header, such
/// as a test's own `plugins: ...` message under `Captured stdout`. The library
/// would drop that line too, so the output is left exactly as printed. The
/// header runs from the first `=== test session starts ===` rule to the first
/// blank or `collect` line; banner text after any later marker counts as printed.
fn prints_banner_text_later(payload: &Value) -> bool {
    let Some(result) = payload.get("tool_response") else {
        return false;
    };
    ["stdout", "stderr"]
        .iter()
        .filter_map(|stream| result.get(stream).and_then(Value::as_str))
        .any(|text| {
            let (mut in_header, mut header_seen) = (false, false);
            text.lines().any(|line| {
                if line.starts_with("===") && line.contains(" test session starts ") {
                    // Only the first marker opens the real header; a later one
                    // was printed by a test, and so are the lines after it.
                    in_header = !header_seen;
                    header_seen = true;
                    return false;
                }
                if line.trim().is_empty() || line.starts_with("collect") {
                    in_header = false;
                }
                !in_header && BANNER_PREFIXES.iter().any(|p| line.starts_with(p))
            })
        })
}

/// Whether a stream prints a pytest-progress-shaped line (`.....`, optionally
/// after a `file.py` and before a `[ 40%]`) once pytest's progress section has
/// ended at its first section rule, such as a test's own output under
/// `Captured stdout call`. The library would fold that line into a pass count,
/// so the output is left exactly as printed.
fn prints_progress_text_later(payload: &Value) -> bool {
    let Some(result) = payload.get("tool_response") else {
        return false;
    };
    ["stdout", "stderr"]
        .iter()
        .filter_map(|stream| result.get(stream).and_then(Value::as_str))
        .any(|text| {
            let mut after_progress = false;
            text.lines().any(|line| {
                let line = line.trim_end();
                if ["===", "___", "---"]
                    .iter()
                    .any(|rule| line.starts_with(rule))
                    && !line.contains(" test session starts ")
                {
                    after_progress = true;
                    return false;
                }
                after_progress && is_progress_shaped(line)
            })
        })
}

/// The library's pass-progress line shape: dots, optionally after a single
/// `*.py` word and before a `[NN%]` marker.
fn is_progress_shaped(line: &str) -> bool {
    let body = match line.rfind('[') {
        Some(open) if line.ends_with("%]") => line[..open].trim_end(),
        _ => line,
    };
    let dots = match body.rsplit_once(' ') {
        Some((file, dots))
            if file.trim_end().ends_with(".py") && !file.trim_end().contains(' ') =>
        {
            dots
        }
        Some(_) => return false,
        None => body,
    };
    !dots.is_empty() && dots.bytes().all(|byte| byte == b'.')
}

/// Whether a stream holds a `git diff --binary` patch. Such a patch only
/// applies with its `index` line, which the library drops, so the output is
/// left exactly as printed.
fn carries_binary_patch(payload: &Value) -> bool {
    let Some(result) = payload.get("tool_response") else {
        return false;
    };
    ["stdout", "stderr"]
        .iter()
        .filter_map(|stream| result.get(stream).and_then(Value::as_str))
        .any(|text| text.lines().any(|line| line == "GIT binary patch"))
}

/// Whether Guard's answer lets the original output through: an allow or a
/// warning with a `PostToolUse` slot, never a block.
fn passes_output(response: &Value) -> bool {
    let action = response.get("policy_action").and_then(Value::as_str);
    matches!(action, Some("allow" | "warn"))
        && response.get("decision").is_none()
        && response.get("continue").is_none()
        && response.pointer("/hookSpecificOutput/hookEventName")
            == Some(&Value::from("PostToolUse"))
}

#[cfg(test)]
#[path = "context_assistance_prompt_compact_tests.rs"]
mod tests;
