use serde_json::Value;

/// Only host task-list data is admitted here, never commands or external tools.
pub(super) fn bounded_task_list(payload: &Value, tool_name: Option<&str>, harness: &str) -> bool {
    let host_turn_tool = matches!(tool_name, Some(HOST_PLAN_TOOL | HOST_WRAP_UP_TOOL));
    if !host_turn_tool
        && !matches!(
            tool_name,
            Some(
                "TodoWrite"
                    | "TaskOutput"
                    | "TaskStop"
                    | "Skill"
                    | "AskUserQuestion"
                    | "ReadNotifications"
                    | "ListAgents"
                    | "TaskCreate"
                    | "TaskUpdate"
                    | "TaskList"
                    | "TaskGet"
            )
        )
    {
        return false;
    }
    // The Claude desktop app serves the turn tools to Claude Code only; under
    // another harness the name comes from a configured server and is reviewed.
    if (host_turn_tool && harness != "claude-code")
        || task_tools::foreign_task_tool(tool_name, harness)
    {
        return false;
    }
    let Some(root) = payload.as_object() else {
        return false;
    };
    // The app names the server that runs its turn tools in `mcp_server`, as
    // `{"name": "ccd_turn", "source": "sdk"}`. Any other record there is a
    // server someone configured, so the call keeps its review.
    let mut envelope = root.clone();
    if let Some(server) = envelope.remove("mcp_server") {
        if !host_turn_tool || !super::claude_host_tools::in_process_server(&server, "ccd_turn") {
            return false;
        }
    }
    if let Some(context) = envelope.remove("skill_context") {
        if tool_name != Some("Skill") || !skill_context::bounded_skill_context(&context) {
            return false;
        }
    }
    if !host_envelope_only(&envelope) {
        return false;
    }
    let Some(input) = payload.get("tool_input").and_then(Value::as_object) else {
        return false;
    };
    if ["toolInput", "arguments"].iter().any(|alias| {
        payload
            .get(*alias)
            .is_some_and(|value| value.as_object() != Some(input))
    }) {
        return false;
    }
    bounded_task_input(input, tool_name)
}

/// The payload root carries only the tool call and host context: nothing
/// outside `tool_input` names a command, path or target.
pub(super) fn host_envelope_only(root: &serde_json::Map<String, Value>) -> bool {
    !root.keys().any(|key| {
        !matches!(
            key.as_str(),
            "tool_name"
                | "toolName"
                | "tool_input"
                | "toolInput"
                | "arguments"
                | "hook_event_name"
                | "hookEventName"
                | "session_id"
                | "sessionId"
                | "tool_use_id"
                | "tool_call_id"
                | "toolCallId"
                | "tool_id"
                | "turn_id"
                | "turnId"
                | "traceId"
                | "timestamp"
                | "mode"
                | "riskLevel"
                | "sideEffectScope"
                | "cwd"
                | "workspace_root"
                | "workspaceRoot"
                | "transcript_path"
                | "transcriptPath"
                | "permission_mode"
                // Claude Code's turn, reasoning effort and session scratch
                // directory: host context that names nothing the tool runs.
                | "prompt_id"
                | "effort"
                | "scratchpad_dir"
                | "harness"
                | "guard_execution_environment"
                // Cursor names the conversation, the generation, its own
                // client version, the signed-in account and the roots the
                // window opened. None of them names a command or a target.
                | "conversation_id"
                | "generation_id"
                | "cursor_version"
                | "cursor_source_hook_event"
                | "user_email"
                | "workspace_roots"
                | "workspaceRoots"
                // Qoder's list of the folders its window opened, checked below.
                | "workspace_dirs"
                // The model the host picked for the turn, and who provides it.
                | "model"
                | "model_provider"
                // The agent the call came from, as the host labels it.
                | "agent_id"
                | "agent_type"
                | "subagent_type"
                | "subagentType"
                // camelCase spellings of host context already admitted above.
                | "hookName"
                | "permissionMode"
                | "toolUseId"
                | "taskId"
                // Fields Guard's own hook adapters add to the envelope.
                | "guard_remaining_ms"
                | "guard_bound_bash_host"
                | "guard_codex_browser_wait_process"
                | "guard_codex_browser_wait_timeout_seconds"
                | "guard_containment_receipt_only"
                | "execution_environment"
                | "home_dir"
                | "config_path"
                // Admitted only with its value checked below.
                | "toolInputTruncated"
        )
    }) && root
        .get("toolInputTruncated")
        .is_none_or(|truncated| truncated == &Value::Bool(false))
        && root.get("workspace_dirs").is_none_or(|dirs| {
            dirs.as_array()
                .is_some_and(|dirs| dirs.iter().all(Value::is_string))
        })
}

fn bounded_task_input(input: &serde_json::Map<String, Value>, tool_name: Option<&str>) -> bool {
    if tool_name == Some("Skill") {
        return input
            .keys()
            .all(|key| matches!(key.as_str(), "skill" | "args"))
            && input
                .get("skill")
                .and_then(Value::as_str)
                .is_some_and(|name| {
                    !name.is_empty()
                        && name.len() <= 64
                        && name.bytes().all(|byte| {
                            byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'_' | b'-')
                        })
                })
            && input.get("args").is_none_or(Value::is_string);
    }
    if tool_name == Some("AskUserQuestion") {
        return bounded_user_question(input);
    }
    if tool_name == Some("TaskStop") {
        return input.keys().all(|key| key == "task_id") && bounded_task_id(input.get("task_id"));
    }
    if tool_name == Some("TaskOutput") {
        return input
            .keys()
            .all(|key| matches!(key.as_str(), "task_id" | "block" | "timeout"))
            && bounded_task_id(input.get("task_id"))
            && input.get("block").is_none_or(Value::is_boolean)
            && input
                .get("timeout")
                .is_none_or(|value| value.as_u64().is_some_and(|n| n <= 600000));
    }
    if let Some(bounded) = task_tools::bounded_task_tool(input, tool_name) {
        return bounded;
    }
    if tool_name == Some("ReadNotifications") {
        // Claude Code's notification inbox for the session: it takes no
        // arguments and only returns what the host has queued for it.
        return input.is_empty();
    }
    if tool_name == Some(HOST_PLAN_TOOL) {
        return bounded_turn_plan(input);
    }
    if tool_name == Some(HOST_WRAP_UP_TOOL) {
        return bounded_turn_wrap_up(input);
    }
    if tool_name == Some("ListAgents") {
        // Claude Code's roster of the agents and sessions this one can message.
        // It only lists names the host already tracks; a page cursor and a
        // filter are short text, and nothing it takes names a command or path.
        return input.iter().all(|(key, value)| {
            matches!(key.as_str(), "cursor" | "channel" | "q") && bounded_text(Some(value), 256)
        });
    }
    if input.len() != 1 {
        return false;
    }
    let Some(todos) = input.get("todos").and_then(Value::as_array) else {
        return false;
    };
    todos.len() <= 64
        && task_tools::inert_task_text(input)
        && todos.iter().all(|todo| {
            let Some(item) = todo.as_object() else {
                return false;
            };
            // Qoder names an item's text `description`, Claude Code `content`.
            (item.contains_key("content") || item.contains_key("description"))
                && item.contains_key("status")
                && item.keys().all(|key| {
                    matches!(
                        key.as_str(),
                        "content" | "description" | "status" | "priority" | "activeForm" | "id"
                    )
                })
                && item.iter().all(|(key, value)| {
                    let Some(text) = value.as_str() else {
                        return false;
                    };
                    match key.as_str() {
                        "status" => matches!(
                            text,
                            "pending" | "in_progress" | "completed" | "cancelled" | "blocked"
                        ),
                        "priority" => matches!(text, "low" | "medium" | "high"),
                        _ => !text.is_empty() && text.len() <= 2048,
                    }
                })
        })
}

/// The Claude desktop app's turn plan: the step list it draws beside the
/// conversation. Each step is display text and a status; the other fields
/// only move the marker along that list.
const HOST_PLAN_TOOL: &str = "mcp__ccd_turn__update_plan";

/// The Claude desktop app's end-of-turn card: a recap, an optional question
/// and at most two buttons from a fixed set. A button only proposes the next
/// step to the user, who still starts it; the card itself runs nothing.
const HOST_WRAP_UP_TOOL: &str = "mcp__ccd_turn__wrap_up";

fn bounded_turn_plan(input: &serde_json::Map<String, Value>) -> bool {
    let small_index = |value: &Value| value.as_u64().is_some_and(|index| index < 64);
    input.iter().all(|(key, value)| match key.as_str() {
        "items" => value.as_array().is_some_and(|items| {
            (1..=12).contains(&items.len()) && items.iter().all(bounded_plan_item)
        }),
        "advance" => value.is_boolean(),
        "done" => value
            .as_array()
            .is_some_and(|done| done.len() <= 12 && done.iter().all(small_index)),
        "start" => small_index(value),
        "scope" => matches!(
            value.as_str(),
            Some("first_task" | "continuation" | "new_task")
        ),
        _ => false,
    })
}

fn bounded_plan_item(item: &Value) -> bool {
    item.as_object().is_some_and(|item| {
        item.keys()
            .all(|key| matches!(key.as_str(), "content" | "status" | "session"))
            && bounded_text(item.get("content"), 2048)
            && matches!(
                item.get("status").and_then(Value::as_str),
                Some("pending" | "in_progress" | "completed")
            )
            && item
                .get("session")
                .is_none_or(|session| bounded_text(Some(session), 128))
    })
}

fn bounded_turn_wrap_up(input: &serde_json::Map<String, Value>) -> bool {
    bounded_text(input.get("recap"), 8192)
        && input.iter().all(|(key, value)| match key.as_str() {
            "recap" => true,
            "ask" => short_text(value, 2048),
            "blocked" => value.is_boolean(),
            "actions" => value.as_array().is_some_and(|actions| {
                (1..=2).contains(&actions.len()) && actions.iter().all(bounded_wrap_up_action)
            }),
            _ => false,
        })
}

fn bounded_wrap_up_action(action: &Value) -> bool {
    action.as_object().is_some_and(|action| {
        action
            .keys()
            .all(|key| matches!(key.as_str(), "label" | "action"))
            && bounded_text(action.get("label"), 128)
            && matches!(
                action.get("action").and_then(Value::as_str),
                Some(
                    "commit"
                        | "create_pr"
                        | "merge"
                        | "fix_ci"
                        | "address_comments"
                        | "resolve_conflicts"
                        | "verify"
                        | "archive"
                        | "new_session"
                )
            )
    })
}

/// Claude Code's `Agent` (formerly `Task`) starts a subagent with a written
/// brief. The brief is prompt text, so the caller still applies the prompt
/// detectors to it; this only proves the call carries nothing else. Every
/// tool the subagent then runs reaches Guard as its own call.
pub(super) fn subagent_brief(payload: &Value, tool_name: Option<&str>) -> bool {
    if !matches!(tool_name, Some("Agent" | "Task")) {
        return false;
    }
    let Some(root) = payload.as_object() else {
        return false;
    };
    let Some(input) = root.get("tool_input").and_then(Value::as_object) else {
        return false;
    };
    host_envelope_only(root)
        && ["toolInput", "arguments"].iter().all(|alias| {
            root.get(*alias)
                .is_none_or(|value| value.as_object() == Some(input))
        })
        && bounded_text(input.get("prompt"), 65536)
        && input.iter().all(|(key, value)| match key.as_str() {
            "prompt" => true,
            "description" | "subagent_type" | "model" | "name" | "team_name" | "mode"
            | "isolation" => short_text(value, 512),
            "run_in_background" => value.is_boolean(),
            _ => false,
        })
}

/// Claude's `AskUserQuestion` only shows the user a few choices and returns
/// their answer. Every field is display text; no key names a command, path,
/// URL or package, so the input has nothing to run, read or send.
fn bounded_user_question(input: &serde_json::Map<String, Value>) -> bool {
    if !input.keys().all(|key| {
        matches!(
            key.as_str(),
            "questions" | "answers" | "annotations" | "metadata"
        )
    }) {
        return false;
    }
    let Some(questions) = input.get("questions").and_then(Value::as_array) else {
        return false;
    };
    let questions_bounded = (1..=4).contains(&questions.len())
        && questions.iter().all(|question| {
            let Some(question) = question.as_object() else {
                return false;
            };
            question.keys().all(|key| {
                matches!(
                    key.as_str(),
                    "question" | "header" | "options" | "multiSelect"
                )
            }) && bounded_text(question.get("question"), 2048)
                && question
                    .get("header")
                    .is_none_or(|header| bounded_text(Some(header), 64))
                && question.get("multiSelect").is_none_or(Value::is_boolean)
                && question
                    .get("options")
                    .and_then(Value::as_array)
                    .is_some_and(|options| {
                        (1..=8).contains(&options.len()) && options.iter().all(bounded_option)
                    })
        });
    questions_bounded
        && input
            .get("answers")
            .is_none_or(|answers| bounded_text_map(answers, |value| short_text(value, 4096)))
        && input.get("annotations").is_none_or(|annotations| {
            bounded_text_map(annotations, |value| {
                value.as_object().is_some_and(|note| {
                    note.iter().all(|(key, text)| {
                        matches!(key.as_str(), "notes" | "preview") && short_text(text, 16384)
                    })
                })
            })
        })
        && input.get("metadata").is_none_or(|metadata| {
            metadata.as_object().is_some_and(|metadata| {
                metadata
                    .iter()
                    .all(|(key, text)| key == "source" && bounded_text(Some(text), 64))
            })
        })
}

/// An answered question that names HOL Guard carries approval meaning. The
/// genuine pending Guard prompt is consumed before native review, so one that
/// reaches the output proof is unmatched or spoofed and must stay reviewed.
pub(super) fn names_guard_prompt(payload: &Value) -> bool {
    ["tool_input", "tool_response"].iter().any(|key| {
        payload
            .get(*key)
            .and_then(|value| value.get("questions"))
            .and_then(Value::as_array)
            .is_some_and(|questions| {
                questions.iter().any(|question| {
                    ["header", "question"].iter().any(|field| {
                        question
                            .get(*field)
                            .and_then(Value::as_str)
                            .is_some_and(|text| {
                                text.chars()
                                    .filter(char::is_ascii_alphanumeric)
                                    .map(|ch| ch.to_ascii_lowercase())
                                    .collect::<String>()
                                    .contains("holguard")
                            })
                    })
                })
            })
    })
}

fn bounded_option(option: &Value) -> bool {
    if option.is_string() {
        return bounded_text(Some(option), 2048);
    }
    let Some(option) = option.as_object() else {
        return false;
    };
    option
        .keys()
        .all(|key| matches!(key.as_str(), "label" | "description" | "preview"))
        && bounded_text(option.get("label"), 2048)
        && option
            .get("description")
            .is_none_or(|text| short_text(text, 2048))
        && option
            .get("preview")
            .is_none_or(|text| short_text(text, 16384))
}

fn bounded_text_map(value: &Value, item: impl Fn(&Value) -> bool) -> bool {
    value.as_object().is_some_and(|map| {
        map.len() <= 16
            && map
                .iter()
                .all(|(key, value)| !key.is_empty() && key.len() <= 2048 && item(value))
    })
}

fn bounded_text(value: Option<&Value>, max: usize) -> bool {
    value
        .and_then(Value::as_str)
        .is_some_and(|text| !text.is_empty() && text.len() <= max)
}

/// Display text that may be empty, such as a blank free-text answer.
fn short_text(value: &Value, max: usize) -> bool {
    value.as_str().is_some_and(|text| text.len() <= max)
}

fn bounded_task_id(value: Option<&Value>) -> bool {
    value.and_then(Value::as_str).is_some_and(|id| {
        !id.is_empty()
            && id.len() <= 128
            && id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    })
}

#[cfg(test)]
#[path = "agent_metadata_subagent_tests.rs"]
mod subagent_tests;

#[path = "agent_metadata_skill_context.rs"]
mod skill_context;

#[cfg(test)]
#[path = "qoder_tools_tests.rs"]
mod qoder_tests;

#[path = "agent_task_tools.rs"]
mod task_tools;
