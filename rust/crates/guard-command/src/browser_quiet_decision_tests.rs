//! What the risk screen answers for the calls BPN-T083 to BPN-T086 change.

use guard_contracts::BrowserMcpArtifactV1;
use serde_json::{json, Value};

use crate::mcp_tool_policy::loopback_dev_quiet_artifact;
use crate::mcp_tool_risk::evaluate_tool_risk;

use crate::browser_relay_action::{RELAY_SERVER_NAME as RELAY_SERVER, RELAY_TOOL};

const REMOTE: &str = "https://docs.example.test/";
const LOCAL: &str = "http://127.0.0.1:5173/";

fn call(server: &str, tool: &str, page: &str, args: &[&str]) -> BrowserMcpArtifactV1 {
    BrowserMcpArtifactV1 {
        name: format!("{server}:{tool}"),
        command: Some(tool.to_owned()),
        metadata: serde_json::from_value(json!({
            "server_name": server,
            "mcp_tool_identity": {"tool_name": tool},
            "browser_current_page_url": page,
            "args": args,
        }))
        .expect("metadata"),
    }
}

fn risks(artifact: &BrowserMcpArtifactV1, arguments: &Value) -> Vec<String> {
    evaluate_tool_risk(artifact, arguments).expect("risk")
}

fn quiet(artifact: &BrowserMcpArtifactV1, arguments: &Value) -> bool {
    quiet_on(artifact, arguments, None)
}

/// [`quiet`] with the page the relay sends beside the call.
fn quiet_on(artifact: &BrowserMcpArtifactV1, arguments: &Value, page: Option<&str>) -> bool {
    let home = crate::browser_guard_origin::tests::guard_home("quiet-decision", Some(51234));
    crate::browser_guard_origin::tests::with_guard_home(&home.0, || {
        loopback_dev_quiet_artifact(artifact, arguments, &risks(artifact, arguments), page)
    })
}

#[test]
fn an_address_script_is_a_read_only_in_a_throwaway_browser() {
    let has = |found: &[String], name: &str| found.iter().any(|risk| risk == name);
    for (args, script, privileged) in [
        (&["--isolated"][..], "() => location.href", false),
        (&["--isolated"][..], "() => document.title", true),
        (&["--isolated"][..], "() => location.href = '/x'", true),
        (&["--isolated"][..], "() => fetch(location.href)", true),
        (&[][..], "() => location.href", true),
        (
            &["--isolated", "--cdp-endpoint=x"][..],
            "() => location.href",
            true,
        ),
    ] {
        let page = call("playwright", "browser_evaluate", REMOTE, args);
        let found = risks(&page, &json!({"function": script}));
        assert_eq!(
            has(&found, "browser_privileged"),
            privileged,
            "{args:?} {script}: {found:?}"
        );
        assert_eq!(
            has(&found, "browser_sensitive_surface"),
            privileged,
            "{script}: {found:?}"
        );
        if !privileged {
            assert!(has(&found, "browser_inspection"), "{found:?}");
        }
    }
}

#[test]
fn a_mocked_dev_server_is_quiet_and_its_twins_ask() {
    let rule = json!({"pattern": "http://127.0.0.1:5173/api/items", "body": "[]"});
    let on = |page: &str, args: &[&str]| call("playwright", "browser_route", page, args);
    let mocked = on(LOCAL, &["--isolated"]);
    assert!(quiet(&mocked, &rule), "{:?}", risks(&mocked, &rule));
    assert!(!quiet(&on(REMOTE, &["--isolated"]), &rule));
    assert!(!quiet(&on(LOCAL, &["--shared"]), &rule));
    assert!(!quiet(&on(LOCAL, &[]), &rule));
    let isolated = on(LOCAL, &["--isolated"]);
    assert!(!quiet(
        &isolated,
        &json!({"pattern": "**/api/items", "body": "[]"})
    ));
    // The network risk is accepted only for the development server's own address.
    for body in [
        "<script src=//cdn.example.test/a.js>",
        "https://docs.example.test/",
    ] {
        let reply = json!({"pattern": "http://127.0.0.1:5173/api/items", "body": body});
        assert!(!quiet(&isolated, &reply), "{body}");
    }
    // The relay sends the page beside the call, not in the artifact.
    let mut unplaced = on(LOCAL, &["--isolated"]);
    unplaced.metadata.remove("browser_current_page_url");
    for (page, expected) in [
        (None, false),
        (Some(LOCAL), true),
        (Some(REMOTE), false),
        (Some("http://127.0.0.1:51234/"), false),
    ] {
        assert_eq!(quiet_on(&unplaced, &rule, page), expected, "{page:?}");
    }
    // Guard's own local page is never a development server.
    assert!(!quiet(
        &isolated,
        &json!({"pattern": "http://127.0.0.1:51234/api"})
    ));
}

#[test]
fn a_step_that_names_no_address_is_quiet_on_the_dev_page_the_relay_knows() {
    let click = json!({"element": "Save", "ref": "e4"});
    let placed = |tool: &str, args: &[&str], arguments: &Value, page: Option<&str>| {
        let mut artifact = call("playwright", tool, LOCAL, args);
        artifact.metadata.remove("browser_current_page_url");
        quiet_on(&artifact, arguments, page)
    };
    // An address long enough to carry a secret.
    let carried = format!("{LOCAL}?key={}", "ab12".repeat(12));
    for (page, expected) in [
        (None, false),
        (Some(LOCAL), true),
        (Some(REMOTE), false),
        // Guard's own local page.
        (Some("http://127.0.0.1:51234/"), false),
        (Some(carried.as_str()), false),
    ] {
        let quiet = placed("browser_click", &["--isolated"], &click, page);
        assert_eq!(quiet, expected, "{page:?}");
    }
    // The page is the top one, so a call aimed at a frame in it may land on another site.
    for framed in [
        json!({"element": "Save", "ref": "f1e4"}),
        json!({"element": "Save", "ref": "e4", "frame": "checkout"}),
        json!({"fields": [{"name": "Note", "ref": "f2e1", "value": "x"}]}),
    ] {
        let tool = "browser_click";
        assert!(
            !placed(tool, &["--isolated"], &framed, Some(LOCAL)),
            "{framed}"
        );
        let on_page = call("playwright", tool, LOCAL, &["--isolated"]);
        assert!(!quiet(&on_page, &framed), "{framed}");
    }
    // A script or the network log there still asks. Reading the console is inspection.
    for (tool, arguments, expected) in [
        (
            "browser_evaluate",
            json!({"function": "() => document.title"}),
            false,
        ),
        ("browser_console_messages", json!({}), true),
        ("browser_network_requests", json!({}), false),
    ] {
        let quiet = placed(tool, &["--isolated"], &arguments, Some(LOCAL));
        assert_eq!(quiet, expected, "{tool}");
        // The same reads ask when the page is not a development page.
        assert!(!placed(tool, &["--isolated"], &arguments, Some(REMOTE)));
        assert!(!placed(tool, &[], &arguments, Some(LOCAL)), "{tool}");
    }
    // The person's own browser asks there as well.
    assert!(!placed("browser_click", &[], &click, Some(LOCAL)));
    // A call that names an address is judged by it, and going back leaves the page.
    let away = json!({"url": REMOTE});
    let isolated = &["--isolated"][..];
    assert!(!placed("browser_navigate", isolated, &away, Some(LOCAL)));
    let back = json!({});
    assert!(!placed(
        "browser_navigate_back",
        isolated,
        &back,
        Some(LOCAL)
    ));
}

#[test]
fn a_sign_in_file_and_a_strict_permission_carry_their_own_category() {
    let sign_in = crate::browser_sign_in_state::SIGN_IN_STATE_CATEGORY;
    for tool in ["browser_storage_state", "browser_set_storage_state"] {
        let found = risks(
            &call("playwright", tool, LOCAL, &["--isolated"]),
            &json!({"filename": "state.json"}),
        );
        assert!(
            found.iter().any(|risk| risk == sign_in),
            "{tool}: {found:?}"
        );
    }
    let device = crate::browser_permission::DEVICE_PERMISSION_CATEGORY;
    for (permission, expected) in [("videoCapture", true), ("geolocation", false)] {
        let found = risks(
            &call(RELAY_SERVER, RELAY_TOOL, REMOTE, &[]),
            &json!({"method": "Browser.grantPermissions", "params": {"permissions": [permission]}}),
        );
        assert_eq!(
            found.iter().any(|risk| risk == device),
            expected,
            "{permission}: {found:?}"
        );
    }
}
