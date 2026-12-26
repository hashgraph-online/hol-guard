//! Static discovery and failure isolation for portable hooks (§7.3.1–2).

use std::collections::BTreeMap;
use std::path::Path;

use serde::Serialize;
use serde_json::Value;

use super::paths::{package_path_inside, read_inside, Read};
use super::{declared_version, Effect, Report};

const PATH: &str = "hooks.json";
const SCHEMA: &str = "https://agent-plugins.org/schemas/1.1.0/hooks.schema.json";
const EVENTS: [&str; 5] = [
    "SessionStart",
    "UserPromptSubmit",
    "PreToolUse",
    "PostToolUse",
    "Stop",
];

#[derive(Default, Serialize)]
pub(super) struct HookExecution {
    pub bundled: usize,
    pub host: usize,
}

pub(super) fn hook_execution(root: &Path, report: &mut Report) -> BTreeMap<String, HookExecution> {
    let disable = |report: &mut Report, code, section, message: &str| {
        report.error(code, PATH, section, Effect::DisableHooks, message);
        BTreeMap::new()
    };
    let text = match read_inside(root, Path::new(PATH)) {
        Read::Missing => return BTreeMap::new(),
        Read::Outside | Read::NotFile => {
            report.error(
                "hooks_location_invalid",
                PATH,
                "6.2",
                Effect::InvalidComponent,
                "hooks.json must be a file within the plugin folder.",
            );
            return BTreeMap::new();
        }
        Read::Unreadable => {
            return disable(
                report,
                "hooks_unreadable",
                "7.3.2",
                "hooks.json must be readable UTF-8 of at most 1 MiB.",
            );
        }
        Read::Text(text) => text,
    };
    let Ok(Value::Object(document)) = serde_json::from_str::<Value>(&text) else {
        return disable(
            report,
            "hooks_invalid_json",
            "7.3.2",
            "hooks.json must hold one JSON object.",
        );
    };
    let schema = document.get("$schema").and_then(Value::as_str);
    if schema != Some(SCHEMA) {
        return if schema
            .is_some_and(|schema| declared_version(schema, "hooks.schema.json").is_some())
        {
            disable(
                report,
                "hooks_version_mismatch",
                "10.1",
                "hooks.json must target the same Agent Plugins version as plugin.json.",
            )
        } else {
            disable(
                report,
                "hooks_schema_invalid",
                "7.3.1",
                &format!("hooks.json needs `\"$schema\": \"{SCHEMA}\"`."),
            )
        };
    }
    let Some(entries) = document.get("hooks").and_then(Value::as_object) else {
        return disable(
            report,
            "hooks_events_invalid",
            "7.3.1",
            "hooks.json needs a `hooks` object.",
        );
    };
    if document.len() != 2 {
        return disable(
            report,
            "hooks_unknown_field",
            "7.3.1",
            "hooks.json allows only `$schema` and `hooks`.",
        );
    }

    let mut loaded = BTreeMap::new();
    for (event, handlers) in entries {
        if !EVENTS.contains(&event.as_str()) {
            report.error(
                "hook_event_unknown",
                PATH,
                "7.3.2",
                Effect::SkipHookEvent,
                "Unrecognized portable hook event.",
            );
            continue;
        }
        let path = format!("{PATH}#/hooks/{event}");
        let Some(handlers) = handlers.as_array().filter(|handlers| !handlers.is_empty()) else {
            report.error(
                "hook_event_empty_or_invalid",
                &path,
                "7.3.2",
                Effect::SkipHookEvent,
                "A hook event needs a nonempty array of handlers.",
            );
            continue;
        };
        let mut execution = HookExecution::default();
        for (index, handler) in handlers.iter().enumerate() {
            if let Some((code, message)) = handler_problem(root, handler) {
                report.error(
                    code,
                    &format!("{path}/{index}"),
                    "7.3.2",
                    Effect::SkipHookHandler,
                    message,
                );
            } else if handler["command"]
                .as_str()
                .is_some_and(|command| command.starts_with("./"))
            {
                execution.bundled += 1;
            } else {
                execution.host += 1;
            }
        }
        if execution.bundled + execution.host > 0 {
            loaded.insert(event.clone(), execution);
        }
    }
    loaded
}

fn handler_problem(root: &Path, handler: &Value) -> Option<(&'static str, &'static str)> {
    let Some(handler) = handler.as_object() else {
        return Some(("hook_handler_invalid", "A hook handler must be an object."));
    };
    if handler
        .keys()
        .any(|key| !matches!(key.as_str(), "command" | "args" | "extensions"))
    {
        return Some((
            "hook_handler_unknown_field",
            "A hook handler allows only `command`, `args` and `extensions`.",
        ));
    }
    let Some(command) = handler
        .get("command")
        .and_then(Value::as_str)
        .filter(|command| !command.is_empty())
    else {
        return Some((
            "hook_command_missing",
            "A hook handler needs a `command` string.",
        ));
    };
    if command
        .chars()
        .any(|character| character.is_whitespace() || character.is_control())
    {
        return Some((
            "hook_command_not_single_token",
            "`command` must be one executable token. Put arguments in `args`.",
        ));
    }
    if let Some(relative) = command.strip_prefix("./") {
        if !package_path_inside(root, relative) {
            return Some((
                "hook_command_outside_root",
                "`command` must resolve within the plugin folder.",
            ));
        }
        if !root.join(relative).is_file() {
            return Some((
                "hook_command_not_found",
                "`command` names a file the plugin folder does not contain.",
            ));
        }
    } else if command.contains(['/', '\\', ':']) {
        return Some((
            "hook_command_path_invalid",
            "`command` must be a bare executable name or a path starting with `./`.",
        ));
    }
    if handler.get("args").is_some_and(|args| {
        !args
            .as_array()
            .is_some_and(|args| args.iter().all(Value::is_string))
    }) {
        return Some(("hook_args_invalid", "`args` must be a list of strings."));
    }
    if handler.get("extensions").is_some_and(|extensions| {
        !extensions
            .as_object()
            .is_some_and(|entries| entries.values().all(Value::is_object))
    }) {
        return Some((
            "hook_extensions_invalid",
            "`extensions` must be an object with an object value for each namespace.",
        ));
    }
    None
}
