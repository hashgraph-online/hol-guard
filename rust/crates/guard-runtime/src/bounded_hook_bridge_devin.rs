//! Devin hook working-directory stamping for the native bounded hook bridge.
//!
//! Devin CLI omits `cwd` from hook stdin payloads and instead passes the
//! project root in `DEVIN_PROJECT_DIR` and the hook process's working
//! directory. Stamping `cwd` inside the hook subprocess lets both the
//! resident direct lane and CIGAR resolve the workspace without relying on
//! the long-lived daemon process's environment.

use super::Prepared;
use crate::claude_hook_bridge_render::py_strip;
use crate::hook_env_stamp::{dumps, set_member, MAX_STAMPED_HOOK_INPUT_BYTES};
use crate::pyjson::{self, in_surrogate_plane, PyVal};

const DEVIN_HARNESS: &str = "devin";
const DEVIN_PROJECT_DIR_ENV: &str = "DEVIN_PROJECT_DIR";

fn has_nonempty_string(entries: &[(String, PyVal)], key: &str) -> bool {
    entries.iter().any(|(name, value)| {
        name == key && matches!(value, PyVal::Str(text) if !py_strip(text).is_empty())
    })
}

fn usable_env_dir(value: Option<&str>, mapped: bool) -> Option<&str> {
    let trimmed = py_strip(value?);
    usable_process_dir(Some(trimmed), mapped)
}

fn usable_process_dir(value: Option<&str>, mapped: bool) -> Option<&str> {
    let dir = value?;
    if dir.is_empty() || dir.contains('\0') {
        return None;
    }
    if mapped && dir.chars().any(in_surrogate_plane) {
        return None;
    }
    Some(dir)
}

pub(super) fn stamp_cwd(
    prepared: &mut Prepared,
    project_dir: Option<&str>,
    current_dir: Option<&str>,
) {
    let Some(dir) = usable_env_dir(project_dir, prepared.mapped)
        .or_else(|| usable_process_dir(current_dir, prepared.mapped))
    else {
        return;
    };
    let Ok(parsed) = pyjson::parse_mapping_lone_surrogates(&prepared.data) else {
        return;
    };
    if parsed.mapped && parsed.collision {
        return;
    }
    let PyVal::Dict(mut entries) = parsed.value else {
        return;
    };
    if has_nonempty_string(&entries, "cwd") || has_nonempty_string(&entries, "workspace") {
        return;
    }
    set_member(&mut entries, "cwd", PyVal::Str(dir.to_owned()));
    let mut stamped = String::new();
    dumps(&PyVal::Dict(entries), true, prepared.mapped, &mut stamped);
    if stamped.len() <= MAX_STAMPED_HOOK_INPUT_BYTES {
        prepared.data = stamped;
    }
}

pub(super) fn apply(harness: &str, prepared: &mut Prepared) {
    if harness != DEVIN_HARNESS {
        return;
    }
    let project_dir = std::env::var(DEVIN_PROJECT_DIR_ENV).ok();
    let current_dir = std::env::current_dir()
        .ok()
        .and_then(|path| path.into_os_string().into_string().ok());
    stamp_cwd(prepared, project_dir.as_deref(), current_dir.as_deref());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bounded_hook_bridge::prepare;
    use serde_json::{json, Value};

    fn prepared(payload: Value) -> Prepared {
        prepare(payload.to_string().as_bytes()).expect("valid hook payload")
    }

    #[test]
    fn stamps_devin_project_dir_when_cwd_is_absent() {
        let mut hook = prepared(json!({
            "hook_event_name": "UserPromptSubmit",
            "prompt": "fix the cart calculation",
            "session_id": "synthetic-session"
        }));
        stamp_cwd(
            &mut hook,
            Some(" /work/sample-app "),
            Some("/work/fallback"),
        );
        let parsed: Value = serde_json::from_str(&hook.data).unwrap();
        assert_eq!(parsed["cwd"], "/work/sample-app");
        assert_eq!(parsed["prompt"], "fix the cart calculation");
    }

    #[test]
    fn falls_back_to_process_cwd_when_devin_project_dir_is_blank() {
        let mut hook = prepared(json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "read",
            "tool_input": {"file_path": "README.md"}
        }));
        stamp_cwd(&mut hook, Some("   "), Some("/work/sample-app "));
        let parsed: Value = serde_json::from_str(&hook.data).unwrap();
        assert_eq!(parsed["cwd"], "/work/sample-app ");
    }

    #[test]
    fn replaces_null_or_blank_cwd_but_preserves_explicit_cwd_or_workspace() {
        let mut blank = prepared(json!({
            "hook_event_name": "UserPromptSubmit",
            "prompt": "explain auth",
            "cwd": "  "
        }));
        stamp_cwd(&mut blank, Some("/work/sample-app"), None);
        let parsed: Value = serde_json::from_str(&blank.data).unwrap();
        assert_eq!(parsed["cwd"], "/work/sample-app");

        let mut explicit = prepared(json!({
            "hook_event_name": "UserPromptSubmit",
            "prompt": "explain auth",
            "cwd": "/work/explicit"
        }));
        stamp_cwd(&mut explicit, Some("/work/sample-app"), None);
        let parsed: Value = serde_json::from_str(&explicit.data).unwrap();
        assert_eq!(parsed["cwd"], "/work/explicit");

        let mut workspace = prepared(json!({
            "hook_event_name": "UserPromptSubmit",
            "prompt": "explain auth",
            "workspace": "/work/explicit-ws"
        }));
        stamp_cwd(&mut workspace, Some("/work/sample-app"), None);
        let parsed: Value = serde_json::from_str(&workspace.data).unwrap();
        assert!(parsed.get("cwd").is_none());
        assert_eq!(parsed["workspace"], "/work/explicit-ws");
    }

    #[test]
    fn non_devin_harnesses_are_unchanged() {
        let mut hook = prepared(json!({
            "hook_event_name": "UserPromptSubmit",
            "prompt": "explain auth"
        }));
        let before = hook.data.clone();
        apply("kimi", &mut hook);
        assert_eq!(hook.data, before);
    }

    #[test]
    fn post_compaction_is_passive_when_unavailable() {
        use crate::bounded_hook_bridge_render::{event_pauses_when_unavailable, failure_output};
        assert!(!event_pauses_when_unavailable("PostCompaction"));
        let (stdout, exit_code) = failure_output("devin", "PostCompaction", false);
        assert_eq!(exit_code, 0, "{stdout}");
        let parsed: Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(parsed["continue"], true);
        assert_eq!(
            parsed["hookSpecificOutput"]["hookEventName"],
            "PostCompaction"
        );
        assert!(parsed.get("decision").is_none(), "{parsed}");
    }
}
