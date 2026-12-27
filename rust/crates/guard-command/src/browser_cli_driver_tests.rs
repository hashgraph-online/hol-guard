use super::{
    as_mcp_payload, cli_browser_call, read_command, read_command_on, CliDriver, CliLaunch,
};
use serde_json::{json, Value};

/// The tool a command reads as, without its `browser_` prefix, and its arguments.
fn read(command: &str) -> Option<(&'static str, Value)> {
    read_command_on(command, false).map(|call| {
        (
            &call.tool["browser_".len()..],
            Value::Object(call.arguments),
        )
    })
}

#[test]
fn every_playwright_cli_verb_reads_as_the_matching_browser_tool() {
    for (command, tool, arguments) in [
        (
            "open https://example.com",
            "navigate",
            json!({"url": "https://example.com"}),
        ),
        ("open", "navigate", json!({"url": "about:blank"})),
        ("click e3", "click", json!({"element": "e3"})),
        (
            "dblclick e3",
            "click",
            json!({"element": "e3", "doubleClick": true}),
        ),
        (
            "fill e3 'two words' --submit",
            "type",
            json!({"element": "e3", "text": "two words", "submit": true}),
        ),
        (
            "eval 'document.title'",
            "evaluate",
            json!({"function": "document.title"}),
        ),
        ("cookie-list", "cookie_list", json!({})),
        (
            "state-save auth.json",
            "storage_state",
            json!({"filename": "auth.json"}),
        ),
        (
            "state-load auth.json",
            "set_storage_state",
            json!({"filename": "auth.json"}),
        ),
        (
            "upload one.pdf two.pdf",
            "file_upload",
            json!({"paths": ["one.pdf", "two.pdf"]}),
        ),
        (
            "drop e4 --path=one.pdf",
            "drop",
            json!({"element": "e4", "paths": ["one.pdf"]}),
        ),
        (
            "screenshot --filename=page.png",
            "take_screenshot",
            json!({"filename": "page.png"}),
        ),
        ("attach --cdp=chrome", "raw_cdp", json!({"cdp": "chrome"})),
        (
            "tab-new https://example.com",
            "tabs",
            json!({"action": "new", "url": "https://example.com"}),
        ),
        (
            "mousewheel 0 -100",
            "scroll",
            json!({"x": "0", "y": "-100"}),
        ),
    ] {
        assert_eq!(
            read(&format!("playwright-cli {command}")),
            Some((tool, arguments)),
            "{command}"
        );
    }
}

#[test]
fn every_agent_browser_verb_reads_as_the_matching_browser_tool() {
    for (command, tool, arguments) in [
        (
            "open https://example.com",
            "navigate",
            json!({"url": "https://example.com"}),
        ),
        (
            "click @e1 --new-tab",
            "click",
            json!({"element": "@e1", "newTab": true}),
        ),
        (
            "find role button click --name Pay",
            "click",
            json!({"element": "button Pay"}),
        ),
        ("find nth 2 a hover", "hover", json!({"element": "2 a"})),
        (
            "find label Email fill me",
            "type",
            json!({"element": "Email", "text": "me"}),
        ),
        (
            "fill @e2 hello",
            "type",
            json!({"element": "@e2", "text": "hello"}),
        ),
        (
            "eval -b ZG9jdW1lbnQudGl0bGU=",
            "evaluate",
            json!({"function": "document.title"}),
        ),
        (
            "wait --fn window.ready",
            "evaluate",
            json!({"function": "window.ready"}),
        ),
        ("wait 2000", "wait_for", json!({"target": "2000"})),
        ("cookies", "cookies_get", json!({})),
        (
            "cookies set theme dark",
            "cookies_set",
            json!({"name": "theme", "value": "dark"}),
        ),
        ("storage local", "localstorage_list", json!({})),
        (
            "storage session set k v",
            "sessionstorage_set",
            json!({"key": "k", "value": "v"}),
        ),
        (
            "state save auth.json",
            "storage_state",
            json!({"filename": "auth.json"}),
        ),
        (
            "upload @e1 one.pdf",
            "file_upload",
            json!({"element": "@e1", "paths": ["one.pdf"]}),
        ),
        (
            "screenshot page.png --full",
            "take_screenshot",
            json!({"filename": "page.png", "full": true}),
        ),
        ("connect 9222", "raw_cdp", json!({"target": "9222"})),
        (
            "tab close t2",
            "tabs",
            json!({"action": "close", "index": "t2"}),
        ),
        (
            "network route '**/api' --body '{}'",
            "route",
            json!({"pattern": "**/api", "body": "{}"}),
        ),
    ] {
        assert_eq!(
            read(&format!("agent-browser {command}")),
            Some((tool, arguments)),
            "{command}"
        );
    }
}

#[test]
fn a_percent_encoded_address_is_still_read() {
    for command in [
        "agent-browser open http://127.0.0.1:3000/caf%C3%A9%20menu",
        "playwright-cli open http://127.0.0.1:3000/a%20b%20c",
    ] {
        assert!(read(command).is_some(), "{command}");
    }
}

#[test]
fn cmd_ambiguous_commands_keep_their_shell_review() {
    for command in [
        "playwright-cli open 'https://example.test/a&b'",
        "playwright-cli open \"https://example.test/a&b\"",
        "playwright-cli open https://example.test/a%20b",
        "playwright-cli open 'https://example.test/a'",
        "npx playwright@^1.50 cli click e3",
    ] {
        assert!(read_command_on(command, false).is_some(), "{command}");
        assert!(read_command_on(command, true).is_none(), "{command}");
        if cfg!(windows) {
            assert!(read_command(command).is_none(), "{command}");
        }
    }
    for command in [
        "playwright-cli click e3",
        "agent-browser open https://example.test",
    ] {
        assert!(read_command_on(command, true).is_some(), "{command}");
    }
}

#[test]
fn a_package_runner_starts_the_same_driver() {
    for start in [
        "playwright-cli",
        "npx playwright cli",
        "npx -y @playwright/cli@latest",
        "bunx @playwright/cli",
        "npx @playwright/cli@0.1.2-beta.1",
        "npx playwright@^1.50 cli",
    ] {
        let call = read_command_on(&format!("{start} -s=shop click e3"), false).expect(start);
        assert_eq!(call.driver, CliDriver::PlaywrightCli, "{start}");
        assert_eq!(call.session.as_deref(), Some("shop"), "{start}");
    }
    let call = read_command("npx agent-browser --session shop click @e3").unwrap();
    assert_eq!(call.driver, CliDriver::AgentBrowser);
    assert_eq!(call.session.as_deref(), Some("shop"));
}

#[test]
fn repeated_session_selectors_keep_their_shell_review() {
    for command in [
        "playwright-cli -s alpha click e3 --session beta",
        "playwright-cli --session beta -s alpha click e3",
        "playwright-cli -s alpha -s alpha click e3",
        "playwright-cli --session=alpha click e3 --session=beta",
        "agent-browser --session alpha click @e1 --session beta",
        "agent-browser --namespace alpha --namespace beta click @e1",
    ] {
        assert!(read_command_on(command, false).is_none(), "{command}");
    }
    for (command, session) in [
        ("playwright-cli -s alpha click e3", "alpha"),
        ("playwright-cli --session=beta click e3", "beta"),
        ("agent-browser --session alpha click @e1", "alpha"),
        (
            "agent-browser --namespace tenant --session alpha click @e1",
            "tenant/alpha",
        ),
    ] {
        assert_eq!(
            read_command_on(command, false)
                .expect(command)
                .session
                .as_deref(),
            Some(session),
            "{command}"
        );
    }
}

#[test]
fn sign_in_saves_need_one_plain_filename_but_loads_keep_their_paths() {
    for command in [
        "playwright-cli state-save auth/state.json",
        "playwright-cli state-save ./auth.json",
        "playwright-cli state-save",
        "agent-browser state save auth/state.json",
        "agent-browser state save ./auth.json",
        "agent-browser state save",
    ] {
        assert!(read_command_on(command, false).is_none(), "{command}");
    }
    for command in [
        "playwright-cli state-save auth.json",
        "agent-browser state save auth.json",
        "playwright-cli state-load auth/state.json",
        "agent-browser state load auth/state.json",
        "agent-browser screenshot captures/page.png",
        "agent-browser pdf captures/report.pdf",
    ] {
        assert!(read_command_on(command, false).is_some(), "{command}");
    }
}

#[test]
fn a_command_guard_cannot_read_whole_keeps_its_shell_review() {
    for command in [
        // More than one command, or words the shell would change.
        "playwright-cli click e3 && playwright-cli click e4",
        "playwright-cli eval \"$(cat page.js)\"",
        "playwright-cli upload $FILE",
        "playwright-cli upload docs/{a,b}.pdf",
        "playwright-cli upload docs/*.pdf",
        "playwright-cli upload docs/page?.pdf",
        "PLAYWRIGHT_CLI_SESSION=x playwright-cli click e3",
        "playwright-cli snapshot > page.yml",
        // Another program, or a file of that name.
        "./playwright-cli click e3",
        "npx playwright test",
        // A package of the same name from somewhere else.
        "npx agent-browser@file:./tool click @e1",
        "npx agent-browser@npm:other click @e1",
        "npx agent-browser@ click @e1",
        "npx @playwright/cli@https://example.com/x.tgz click e3",
        "echo playwright-cli click e3",
        // Subcommands and flags Guard does not know.
        "playwright-cli kill-all",
        "playwright-cli click e3 --unknown thing",
        "playwright-cli click e3 left extra",
        "agent-browser batch 'open https://example.com' 'click @e1'",
        "agent-browser eval --stdin",
        "agent-browser eval -b not-base64!",
        "agent-browser auth login shop",
        "agent-browser plugin run x command.run",
        "agent-browser mcp call agent_browser_open x",
        // An output file that could replace something outside the working folder.
        "playwright-cli screenshot --filename=../page.png",
        "playwright-cli snapshot --filename=/etc/page.yml",
        "agent-browser pdf .git/hooks/pre-commit",
        "agent-browser pdf '~/page.pdf'",
        "playwright-cli state-save ../../.bashrc",
        "agent-browser state save /etc/auth.json",
        "agent-browser state save .ssh/authorized_keys",
        // A variable the Windows command prompt fills in, quoted or not.
        "agent-browser screenshot %USERPROFILE%/shot.png",
        "agent-browser screenshot \"%USERPROFILE%/shot.png\"",
        "agent-browser open http://127.0.0.1:3000/%API_KEY:~0,8%",
    ] {
        assert_eq!(read(command), None, "{command}");
    }
}

#[test]
fn a_command_says_whose_browser_it_starts() {
    for (command, launch) in [
        (
            "playwright-cli open https://example.com --headed",
            CliLaunch::Throwaway,
        ),
        ("playwright-cli open --persistent", CliLaunch::Kept),
        ("playwright-cli open --profile=work", CliLaunch::Own),
        ("playwright-cli open --config=x.json", CliLaunch::Unread),
        ("playwright-cli open --new-option=1", CliLaunch::Unread),
        ("playwright-cli attach --extension=chrome", CliLaunch::Own),
        ("playwright-cli click e3", CliLaunch::Continues),
        (
            "agent-browser open https://example.com",
            CliLaunch::Throwaway,
        ),
        (
            "agent-browser --auto-connect open https://example.com",
            CliLaunch::Own,
        ),
        ("agent-browser --cdp 9222 click @e1", CliLaunch::Own),
        (
            "agent-browser --state auth.json open https://example.com",
            CliLaunch::Own,
        ),
        (
            "agent-browser --args --no-sandbox open https://example.com",
            CliLaunch::Unread,
        ),
        (
            "agent-browser --new-option=1 open https://example.com",
            CliLaunch::Unread,
        ),
        (
            "agent-browser --state false open https://example.com",
            CliLaunch::Own,
        ),
        (
            "agent-browser --profile=false open https://example.com",
            CliLaunch::Own,
        ),
        (
            "agent-browser --auto-connect=false open https://example.com",
            CliLaunch::Throwaway,
        ),
        ("agent-browser connect 9222", CliLaunch::Own),
        ("agent-browser click @e1", CliLaunch::Continues),
    ] {
        assert_eq!(
            read_command(command).expect(command).launch,
            launch,
            "{command}"
        );
    }
}

#[test]
fn a_shell_payload_becomes_the_browser_call_and_keeps_its_other_fields() {
    let payload = json!({
        "hook_event_name": "PreToolUse",
        "session_id": "one",
        "cwd": "/work",
        "tool_name": "Bash",
        "tool_input": {"command": "playwright-cli click e3", "description": "Press it"},
    });
    assert_eq!(
        as_mcp_payload(&payload),
        Some(json!({
            "hook_event_name": "PreToolUse",
            "session_id": "one",
            "cwd": "/work",
            "tool_name": "mcp__playwright__browser_click",
            "tool_input": {"element": "e3"},
        }))
    );
    for other in [
        json!({"tool_name": "Write", "tool_input": {"command": "playwright-cli click e3"}}),
        json!({"tool_name": "mcp__x__bash", "tool_input": {"command": "playwright-cli click e3"}}),
        json!({"tool_name": "Bash", "tool_input": {"command": "ls"}}),
        json!({"tool_name": "Bash", "tool_input": {
            "command": "playwright-cli click e3", "cmd": "playwright-cli click e4"}}),
    ] {
        assert_eq!(cli_browser_call(&other), None, "{other}");
    }
}
