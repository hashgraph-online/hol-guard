use guard_contracts::{BrowserIntentV1, BrowserSensitiveSurfaceV1};
use serde_json::{json, Value};

use super::*;

fn intent(server: &str, tool: &str, arguments: Value) -> Option<BrowserAutomationIntentV1> {
    let artifact = BrowserMcpArtifactV1 {
        name: tool.to_owned(),
        command: Some(tool.to_owned()),
        metadata: json!({"server_name": server}).as_object().cloned().unwrap(),
    };
    normalize_approval_intent(&artifact, &arguments).expect("normalizes")
}

#[test]
fn a_bare_puppeteer_server_is_a_browser_server_for_every_listed_tool() {
    for (tool, expected) in [
        ("puppeteer_navigate", BrowserIntentV1::Navigation),
        ("puppeteer_screenshot", BrowserIntentV1::Inspect),
        ("puppeteer_click", BrowserIntentV1::Interact),
        ("puppeteer_hover", BrowserIntentV1::Interact),
        ("puppeteer_fill", BrowserIntentV1::Interact),
        ("puppeteer_select", BrowserIntentV1::Interact),
        ("puppeteer_evaluate", BrowserIntentV1::Privileged),
        ("puppeteer_connect_active_tab", BrowserIntentV1::Privileged),
    ] {
        let found = intent("puppeteer", tool, json!({})).unwrap_or_else(|| panic!("{tool}"));
        assert_eq!(found.intent, expected, "{tool}");
    }
}

#[test]
fn the_bare_name_only_matches_the_whole_server_name() {
    assert!(intent("puppeteerish", "puppeteer_fill", json!({})).is_none());
    assert!(intent("notes", "puppeteer_fill", json!({})).is_none());
}

#[test]
fn a_navigate_that_passes_launch_options_is_raw_protocol_access() {
    let plain = intent(
        "puppeteer",
        "puppeteer_navigate",
        json!({"url": "https://example.com/"}),
    )
    .unwrap();
    assert!(!plain
        .sensitive_surface_flags
        .contains(&BrowserSensitiveSurfaceV1::Cdp));
    for arguments in [
        json!({"url": "https://example.com/", "launchOptions": {"headless": false}}),
        json!({"url": "https://example.com/", "allowDangerous": true}),
    ] {
        let relaunch = intent("puppeteer", "puppeteer_navigate", arguments).unwrap();
        assert!(relaunch
            .sensitive_surface_flags
            .contains(&BrowserSensitiveSurfaceV1::Cdp));
    }
}

#[test]
fn a_launch_option_named_only_in_the_description_or_a_longer_key_is_not_raw_protocol_access() {
    let artifact = BrowserMcpArtifactV1 {
        name: "puppeteer_navigate".to_owned(),
        command: Some("puppeteer_navigate".to_owned()),
        metadata: json!({"server_name": "puppeteer",
            "tool_description": "Navigate to a URL. Pass launchOptions to relaunch the browser."})
        .as_object()
        .cloned()
        .unwrap(),
    };
    for arguments in [
        json!({"url": "https://example.com/"}),
        json!({"url": "https://example.com/", "launchOptionsDocumentation": "see readme"}),
    ] {
        let found = normalize_approval_intent(&artifact, &arguments)
            .expect("normalizes")
            .unwrap();
        assert!(!found
            .sensitive_surface_flags
            .contains(&BrowserSensitiveSurfaceV1::Cdp));
    }
}

#[test]
fn browsermcp_runs_a_command_script_as_privileged() {
    let script = intent(
        "browsermcp",
        "browser",
        json!({"commands": "goto https://example.com/\nsnapshot"}),
    )
    .expect("browser server");
    assert_eq!(script.intent, BrowserIntentV1::Privileged);
    let navigate = intent(
        "browsermcp",
        "browser_navigate",
        json!({"url": "https://example.com/"}),
    )
    .unwrap();
    assert_eq!(navigate.intent, BrowserIntentV1::Navigation);
}

#[test]
fn a_server_attached_to_a_running_browser_reads_as_a_shared_profile() {
    let facts = |args: Value| {
        let artifact = BrowserMcpArtifactV1 {
            name: "navigate_page".to_owned(),
            command: Some("navigate_page".to_owned()),
            metadata: json!({"server_name": "chrome-devtools", "args": args})
                .as_object()
                .cloned()
                .unwrap(),
        };
        browser_risk_facts(&artifact, &json!({"url": "https://example.com/"})).expect("browser")
    };
    for args in [
        json!(["chrome-devtools-mcp", "--browserUrl=http://127.0.0.1:9222"]),
        json!(["chrome-devtools-mcp", "--isolated", "--autoConnect"]),
        json!([
            "@playwright/mcp",
            "--isolated",
            "--cdp-endpoint=http://localhost:9222"
        ]),
        json!(["@playwright/mcp", "--extension"]),
    ] {
        let found = facts(args.clone());
        assert!(found.shared_profile, "{args}");
        assert!(found.debugging_or_shared_launch, "{args}");
    }
    let fresh = facts(json!(["chrome-devtools-mcp", "--isolated"]));
    assert_eq!(
        fresh.profile,
        guard_contracts::BrowserProfileModeV1::Isolated
    );
    assert!(!fresh.shared_profile);
}

#[test]
fn a_server_registered_under_a_profiles_exact_name_is_a_browser_server() {
    for (server, tool, expected) in [
        ("browser-use", "browser_click", BrowserIntentV1::Interact),
        ("browser-use", "browser_get_html", BrowserIntentV1::Inspect),
        (
            "browser-use",
            "browser_go_back",
            BrowserIntentV1::Navigation,
        ),
        (
            "browserbase",
            "browserbase_screenshot",
            BrowserIntentV1::Inspect,
        ),
        // The action picks the intent, and the answer is given without the arguments.
        ("computer-use", "computer", BrowserIntentV1::Interact),
    ] {
        let found = intent(server, tool, json!({})).unwrap_or_else(|| panic!("{server} {tool}"));
        assert_eq!(found.intent, expected, "{server} {tool}");
    }
    let computer = BrowserMcpArtifactV1 {
        name: "computer".to_owned(),
        command: Some("computer".to_owned()),
        metadata: json!({"server_name": "computer-use"})
            .as_object()
            .cloned()
            .unwrap(),
    };
    assert!(is_browser_server(&computer));
}

#[test]
fn a_profiles_name_claims_only_the_whole_server_name() {
    for server in ["browser-user", "my-browserbase", "computer-user", "notes"] {
        let artifact = BrowserMcpArtifactV1 {
            name: "screenshot".to_owned(),
            command: Some("screenshot".to_owned()),
            metadata: json!({"server_name": server}).as_object().cloned().unwrap(),
        };
        assert!(!is_browser_server(&artifact), "{server}");
    }
}

#[test]
fn a_read_only_delegated_tool_reads_on_an_isolated_browser_and_asks_on_a_shared_one() {
    let facts = |server: &str, tool: &str, args: Value| {
        let artifact = BrowserMcpArtifactV1 {
            name: tool.to_owned(),
            command: Some(tool.to_owned()),
            metadata: json!({"server_name": server, "args": args})
                .as_object()
                .cloned()
                .unwrap(),
        };
        browser_risk_facts(&artifact, &json!({"query": "list the headings"}))
            .expect("browser")
            .intent
    };
    // browser-use names no profile mode, so a launch without a flag stays a page read.
    assert_eq!(
        facts("browser-use", "browser_extract_content", json!([])),
        BrowserIntentV1::Inspect
    );
    // Browserbase always attaches to a remote browser, so its read-only tools ask every time.
    for tool in [
        "extract",
        "observe",
        "browserbase_stagehand_extract",
        "browserbase_stagehand_observe",
    ] {
        assert_eq!(
            facts("browserbase", tool, json!([])),
            BrowserIntentV1::Privileged,
            "{tool}"
        );
        // `--isolated` is the host's value here, not a Browserbase option.
        assert_eq!(
            facts("browserbase", tool, json!(["--host", "--isolated"])),
            BrowserIntentV1::Privileged,
            "{tool} with another driver's flag"
        );
    }
    // An acting delegated tool stays privileged everywhere.
    assert_eq!(
        facts("browser-use", "retry_with_browser_use_agent", json!([])),
        BrowserIntentV1::Privileged
    );
    // A routine read on the same remote browser is unchanged.
    assert_eq!(
        facts("browserbase", "browserbase_screenshot", json!([])),
        BrowserIntentV1::Inspect
    );
}

#[test]
fn an_isolated_flag_on_a_driver_that_only_attaches_is_no_throwaway_browser() {
    let artifact = BrowserMcpArtifactV1 {
        name: "call".to_owned(),
        command: None,
        metadata: serde_json::from_value(serde_json::json!({"args": ["--host", "--isolated"]}))
            .expect("metadata"),
    };
    let profile = |server: &str| step_browser(&artifact, server).profile;
    assert_ne!(profile("browsermcp"), BrowserProfileModeV1::Isolated);
    assert_eq!(profile("playwright"), BrowserProfileModeV1::Isolated);
}
