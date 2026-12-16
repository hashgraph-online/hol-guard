//! Gemini CLI's `BeforeAgent` hook on the bounded bridge.
//!
//! Guard has never reviewed Gemini prompts: Gemini's shell and MCP calls go
//! through its launcher shim. This hook exists only to hand CIGAR's note to
//! the model, so it asks the daemon as a prompt that wants context and keeps
//! nothing from the answer but that note. It never blocks a prompt, and when
//! Guard cannot answer the prompt goes on as it would without the hook.

use super::{Prepared, Route};
use crate::bounded_hook_bridge_render::{member, rendered, Rendered};
use crate::hook_env_stamp::{dumps, set_member, MAX_STAMPED_HOOK_INPUT_BYTES};
use crate::pyjson::{self, PyVal};

pub(crate) const HARNESS: &str = "gemini";
pub(crate) const FEATURE: &str = "bounded-hook-bridge-gemini-v1";
const NATIVE_EVENT: &str = "BeforeAgent";
const PROMPT_EVENT: &str = "UserPromptSubmit";
/// What Gemini reads as "nothing to add".
pub(crate) const NO_CONTEXT: &str = "{}";

/// Ask about a Gemini `BeforeAgent` hook as a prompt that takes CIGAR's
/// note. Any other hook is left as it came.
pub(super) fn apply(harness: &str, prepared: &mut Prepared) {
    if harness != HARNESS || prepared.event_name != NATIVE_EVENT {
        return;
    }
    let Ok(parsed) = pyjson::parse_mapping_lone_surrogates(&prepared.data) else {
        return;
    };
    if parsed.mapped && parsed.collision {
        return;
    }
    let PyVal::Dict(mut entries) = parsed.value else {
        return;
    };
    set_member(
        &mut entries,
        "hook_event_name",
        PyVal::Str(PROMPT_EVENT.to_owned()),
    );
    set_member(&mut entries, "guard_prompt_context", PyVal::Bool(true));
    let mut asked = String::new();
    dumps(&PyVal::Dict(entries), true, prepared.mapped, &mut asked);
    if asked.len() <= MAX_STAMPED_HOOK_INPUT_BYTES {
        prepared.data = asked;
        prepared.event_name = PROMPT_EVENT.to_owned();
    }
}

/// CIGAR's note from the daemon's answer, as Gemini reads it; `{}` when
/// there is none. The answer's verdict is never passed on.
pub(super) fn render(answer: &[(String, PyVal)], unmap: bool) -> Rendered {
    let note = match member(answer, "hookSpecificOutput") {
        Some(PyVal::Dict(output)) => match member(output, "additionalContext") {
            Some(PyVal::Str(note)) if !note.trim().is_empty() => Some(note.clone()),
            _ => None,
        },
        _ => None,
    };
    let Some(note) = note else {
        return no_context();
    };
    let output = vec![
        (
            "hookEventName".to_owned(),
            PyVal::Str(NATIVE_EVENT.to_owned()),
        ),
        ("additionalContext".to_owned(), PyVal::Str(note)),
    ];
    rendered(
        &[("hookSpecificOutput".to_owned(), PyVal::Dict(output))],
        String::new(),
        0,
        unmap,
    )
}

/// The note alone from whatever `route` answers: a failure, a paused or
/// successor answer, or a rendered one all reduce to it.
pub(super) fn only_note(route: &Route) -> Rendered {
    let Route::Respond { stdout, .. } = route else {
        return no_context();
    };
    match pyjson::parse_mapping_lone_surrogates(stdout.trim()) {
        Ok(parsed) if !(parsed.mapped && parsed.collision) => match parsed.value {
            PyVal::Dict(answer) => render(&answer, parsed.mapped),
            _ => no_context(),
        },
        _ => no_context(),
    }
}

pub(super) fn no_context() -> Rendered {
    Rendered {
        stdout: NO_CONTEXT.to_owned(),
        stderr: String::new(),
        exit_code: 0,
    }
}

#[cfg(test)]
#[path = "bounded_hook_bridge_gemini_tests.rs"]
mod tests;
