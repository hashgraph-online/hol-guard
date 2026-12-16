//! Grok's own session tools: the to-do list, the question card, plan mode,
//! the schedule list, stopping a background task and starting a subagent.
//!
//! Each one only reads or changes what Grok keeps for the session. None of
//! its fields names a command, path, URL or package, so a call that carries
//! exactly those fields has nothing to run, read or send. Without this proof
//! `kill_command_or_subagent` was refused for the word `kill` in its name and
//! the others stopped for review as unrecognized tools.
//!
//! Creating or deleting a schedule and starting a monitor keep their review:
//! they run something later, or drop what the user set up.

use super::super::agent_metadata::host_envelope_only;
use super::super::extract::{brief_carries_attack, GenericSignals};
use serde_json::{Map, Value};

const MAX_TEXT_BYTES: usize = 4_096;
const MAX_BRIEF_BYTES: usize = 65_536;

/// Whether this is one of Grok's session tools called with only the fields it
/// documents. The caller has already checked the harness, the event and that
/// no mirrored copy, command or package disagrees.
pub(super) fn session_tool(
    payload: &Value,
    input: &Map<String, Value>,
    signals: &GenericSignals,
) -> bool {
    if !payload.as_object().is_some_and(host_envelope_only) {
        return false;
    }
    match signals.tool_name.as_deref() {
        Some("scheduler_list" | "enter_plan_mode" | "exit_plan_mode") => input.is_empty(),
        Some("kill_command_or_subagent") => {
            input.len() == 1 && input.get("task_id").is_some_and(task_id)
        }
        Some("todo_write") => todo_list(input) && inert_text(input),
        Some("ask_user_question") => {
            input.len() == 1 && list(input.get("questions"), 8, question) && inert_text(input)
        }
        Some("spawn_subagent") => subagent_brief(input, signals),
        _ => false,
    }
}

/// Grok's `todo_write`: steps with an id, a text and a status. With `merge`
/// set, an item may leave out whatever it does not change.
fn todo_list(input: &Map<String, Value>) -> bool {
    let merge = match input.get("merge") {
        None => false,
        Some(Value::Bool(merge)) => *merge,
        Some(_) => return false,
    };
    input
        .keys()
        .all(|key| matches!(key.as_str(), "merge" | "todos"))
        && list(input.get("todos"), 64, |item| {
            (merge && item.contains_key("id")
                || item.contains_key("content") && item.contains_key("status"))
                && item.iter().all(|(key, value)| match key.as_str() {
                    "id" => text(value, 128),
                    "content" => text(value, MAX_TEXT_BYTES),
                    "status" => matches!(
                        value.as_str(),
                        Some("pending" | "in_progress" | "completed" | "cancelled")
                    ),
                    "priority" => matches!(value.as_str(), Some("low" | "medium" | "high")),
                    _ => false,
                })
        })
}

fn question(question: &Map<String, Value>) -> bool {
    question
        .get("question")
        .is_some_and(|value| text(value, MAX_TEXT_BYTES))
        && question.contains_key("options")
        && question.iter().all(|(key, value)| match key.as_str() {
            "question" => true,
            "id" | "header" => text(value, 128),
            "multiSelect" | "multi_select" => value.is_boolean(),
            "options" => list(Some(value), 16, |option| {
                option.contains_key("label")
                    && option.iter().all(|(key, value)| match key.as_str() {
                        "id" | "label" => text(value, MAX_TEXT_BYTES),
                        "description" | "preview" => value
                            .as_str()
                            .is_some_and(|text| text.len() <= 4 * MAX_TEXT_BYTES),
                        _ => false,
                    })
            }),
            _ => false,
        })
}

/// A subagent's written brief. It is prompt text, so a brief any prompt
/// detector flags keeps its review; each tool the subagent then calls reaches
/// Guard as its own call. One that names a working folder is reviewed.
fn subagent_brief(input: &Map<String, Value>, signals: &GenericSignals) -> bool {
    input
        .get("prompt")
        .is_some_and(|value| text(value, MAX_BRIEF_BYTES))
        && input.iter().all(|(key, value)| match key.as_str() {
            "prompt" => true,
            "description" | "subagent_type" | "model" => text(value, 512),
            "isolation" => matches!(value.as_str(), Some("none" | "worktree")),
            "resume_from" => task_id(value),
            "run_in_background" => value.is_boolean(),
            _ => false,
        })
        && !signals.prompt_injection_intent
        && !signals.exfil_intent
        && !signals.destructive_intent
        && !signals.guard_bypass_intent
        && !signals.sensitive_target
}

/// A non-empty list of at most `max` objects that each pass `item`.
fn list(value: Option<&Value>, max: usize, item: impl Fn(&Map<String, Value>) -> bool) -> bool {
    value.and_then(Value::as_array).is_some_and(|items| {
        (1..=max).contains(&items.len())
            && items
                .iter()
                .all(|value| value.as_object().is_some_and(&item))
    })
}

fn text(value: &Value, max: usize) -> bool {
    value
        .as_str()
        .is_some_and(|text| !text.is_empty() && text.len() <= max)
}

fn task_id(value: &Value) -> bool {
    value.as_str().is_some_and(|id| {
        (1..=128).contains(&id.len())
            && id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    })
}

/// Grok stores this text and the model reads it back later, so the wording a
/// prompt is reviewed for keeps its review here.
fn inert_text(input: &Map<String, Value>) -> bool {
    fn collect(value: &Value, texts: &mut Vec<String>) {
        match value {
            Value::String(text) => texts.push(text.clone()),
            Value::Array(items) => items.iter().for_each(|item| collect(item, texts)),
            Value::Object(fields) => fields.values().for_each(|field| collect(field, texts)),
            _ => {}
        }
    }
    let mut texts = Vec::new();
    input.values().for_each(|value| collect(value, &mut texts));
    !brief_carries_attack(&texts)
}

#[cfg(test)]
#[path = "generic_grok_host_tools_tests.rs"]
mod tests;
