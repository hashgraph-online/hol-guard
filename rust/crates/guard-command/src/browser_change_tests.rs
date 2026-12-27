use serde_json::{json, Value};

use super::*;
use crate::mcp_tool_risk::evaluate_tool_risk;
use guard_contracts::BrowserMcpArtifactV1;

fn call(server: &str, tool: &str) -> BrowserMcpArtifactV1 {
    BrowserMcpArtifactV1 {
        name: format!("{server}:{tool}"),
        command: Some(tool.to_owned()),
        metadata: serde_json::from_value(json!({
            "server_name": server,
            "mcp_tool_identity": {"tool_name": tool},
            "browser_current_page_url": "https://shop.example/",
        }))
        .unwrap(),
    }
}

fn changes(server: &str, tool: &str, arguments: Value) -> bool {
    evaluate_tool_risk(&call(server, tool), &arguments)
        .unwrap()
        .iter()
        .any(|category| category == BROWSER_CHANGE_CATEGORY)
}

/// BPN-T065: a profile tool that installs an extension or switches the profile carries the
/// browser-change category; a click or an extension listing does not.
#[test]
fn a_tool_that_changes_the_browser_carries_the_strict_category() {
    let path = json!({"path": "/tmp/ext"});
    assert!(changes("chrome-devtools", "install_extension", path));
    assert!(changes("chrome-devtools", "manage_extension", json!({})));
    assert!(changes("playwright", "browser_profile_manage", json!({})));
    assert!(!changes("chrome-devtools", "list_extensions", json!({})));
    assert!(!changes(
        "playwright",
        "browser_click",
        json!({"ref": "e1"})
    ));
    // Emulation that adds request headers changes every request; a viewport alone does not.
    let headers = json!({"extraHTTPHeaders": {"X-Synthetic": "1"}});
    assert!(changes("chrome-devtools", "emulate", headers));
    let viewport = json!({"viewport": {"width": 800, "height": 600}});
    assert!(!changes("chrome-devtools", "emulate", viewport));
    // An unprofiled server's tool of the same name is not read as a profile tool.
    assert!(!changes("someone-else", "install_extension", json!({})));
}

/// BPN-T065: on the protocol route the method decides, the same way.
#[test]
fn a_relayed_command_that_changes_the_browser_carries_the_strict_category() {
    let relayed = |method: &str| {
        changes(
            crate::browser_relay_action::RELAY_SERVER_NAME,
            crate::browser_relay_action::RELAY_TOOL,
            json!({"method": method, "params": {}}),
        )
    };
    for method in BROWSER_CHANGE_METHODS {
        assert!(relayed(method), "{method}");
    }
    for method in [
        "Extensions.getExtensions",
        "WebAuthn.getCredentials",
        "Security.enable",
        "Network.getCookies",
        "Input.dispatchMouseEvent",
    ] {
        assert!(!relayed(method), "{method}");
    }
}

#[test]
fn the_class_names_only_methods_that_change_the_browser() {
    for verb in [
        BrowserVerbV1::ExtensionManage,
        BrowserVerbV1::ProfileManage,
        BrowserVerbV1::AuthenticatorManage,
    ] {
        assert!(verb_changes_browser(verb));
    }
    for verb in [
        BrowserVerbV1::Permission,
        BrowserVerbV1::Download,
        BrowserVerbV1::Click,
    ] {
        assert!(!verb_changes_browser(verb));
    }
    let mut sorted = BROWSER_CHANGE_METHODS.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(
        sorted.len(),
        BROWSER_CHANGE_METHODS.len(),
        "a method is listed twice"
    );
}
