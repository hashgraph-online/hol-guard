//! A read-only route reaches the runtime's own sink from the Codex bridge,
//! matched on every fact of the receipt as the sink's shape check reads it.

use super::*;
use crate::pyjson::parse_mapping_lone_surrogates;

const NODE_TOOL_DENY: &str = r#"{"policy_action":"sandbox-required","decision":"deny","reason_code":"native_node_tool_readonly_containment_required","required_execution_profile":"node-tool-readonly-v1","hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Run this inside the contained runner."}}"#;
const RUNTIME: &str = "/opt/hol guard/runtime";

fn parsed(text: &str) -> PyVal {
    parse_mapping_lone_surrogates(text).unwrap().value
}

/// A runtime that runs the sink for any read-only route its receipt names.
fn readonly_sink(
    answer: &serde_json::Value,
    _original: &serde_json::Map<String, serde_json::Value>,
    _workspace: &str,
    _home: &str,
) -> Option<String> {
    crate::contained_workspace_sink::readonly_route(answer.as_object()?).map(|_| RUNTIME.to_owned())
}

fn sink_command(response: &str, workspace: &Path) -> Option<String> {
    let installed = [
        "/usr/bin/python3",
        "-I",
        "-c",
        "import sys;sys.path.insert(0, '/opt/guard/site-packages');from codex_plugin_scanner.cli import main;raise SystemExit(main(sys.argv[1:]))",
        "guard",
        "hook",
        "--harness",
        "codex",
    ]
    .map(str::to_owned);
    let target = Target {
        prefix: &installed,
        guard_home: "/g",
        home: "/h",
        native: readonly_sink,
    };
    let cwd = serde_json::to_string(&workspace.display().to_string()).unwrap();
    let payload = parsed(&format!(
        r#"{{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{{"command":"node ./node_modules/typescript/bin/tsc -p tsconfig.json > /tmp/types.log 2>&1 && echo CLEAN || echo FAILED"}},"cwd":{},"session_id":"s1","tool_use_id":"t1"}}"#,
        cwd
    ));
    let routed = routed(&parsed(response), &payload, false, &target)?;
    let command = text(
        routed.get("hookSpecificOutput")?.get("updatedInput")?,
        "command",
    )?;
    let (_, rest) = command.split_once(" --request-file ")?;
    discard(Path::new(rest.split_once(' ')?.0));
    Some(command.to_owned())
}

#[test]
fn a_read_only_route_runs_the_runtime_sink() {
    let workspace = tempfile::tempdir().unwrap();
    let command = sink_command(NODE_TOOL_DENY, workspace.path()).unwrap();
    assert!(
        command.starts_with(&format!(
            "'{RUNTIME}' contained-workspace-sink --harness codex --guard-home /g "
        )),
        "{command}"
    );
}

#[test]
fn a_read_only_route_in_watch_mode_is_not_rewritten() {
    let workspace = tempfile::tempdir().unwrap();
    let watched = NODE_TOOL_DENY.replacen('{', r#"{"observe_mode":true,"#, 1);
    assert_eq!(sink_command(&watched, workspace.path()), None);
}
