use serde_json::json;

use super::unexplained_other_tools;

#[test]
fn a_risky_name_typed_other_needs_a_reason() {
    let profile = json!({"tools": [
        {"name": "install_addon", "verb": "Other"},
        {"name": "session_reset", "verb": "Other", "otherReason": "   "},
        {"name": "frobnicate", "verb": "Other"},
        {"name": "page_upload", "verb": "Upload"},
        {"name": "run_script", "verb": "Other", "otherReason": "Replays a stored macro by id."},
    ]});
    assert_eq!(
        unexplained_other_tools(&profile),
        ["install_addon", "session_reset"]
    );
}

#[test]
fn a_case_is_read_by_its_own_name_and_its_tool_name() {
    let profile = json!({"tools": [
        {"name": "browser", "discriminator": "action", "cases": {
            "cookie_list": {"verb": "Other"},
            "wait": {"verb": "Other"},
        }},
        {"name": "extension_tools", "discriminator": "action", "cases": {
            "status": {"verb": "Other"},
            "list": {"verb": "Other", "otherReason": "Lists installed add-on names only."},
        }},
    ]});
    assert_eq!(
        unexplained_other_tools(&profile),
        ["browser#cookie_list", "extension_tools#status"]
    );
}

#[test]
fn a_word_only_counts_whole() {
    let profile = json!({"tools": [
        {"name": "react_tree", "verb": "Other"},
        {"name": "fetch_headerscount", "verb": "Other"},
        {"name": "exact_match", "verb": "Other"},
        {"name": "fetch_headers_count", "verb": "Other"},
    ]});
    assert_eq!(unexplained_other_tools(&profile), ["fetch_headers_count"]);
}

#[test]
fn sign_in_and_file_moving_names_need_a_reason() {
    let profile = json!({"tools": [
        {"name": "sign_in", "verb": "Other"},
        {"name": "signin_page", "verb": "Other"},
        {"name": "logon", "verb": "Other"},
        {"name": "move_file", "verb": "Other"},
        {"name": "file_rename", "verb": "Other"},
        {"name": "mv", "verb": "Other"},
        {"name": "design_view", "verb": "Other"},
        {"name": "removed_items", "verb": "Other"},
    ]});
    assert_eq!(
        unexplained_other_tools(&profile),
        [
            "sign_in",
            "signin_page",
            "logon",
            "move_file",
            "file_rename",
            "mv"
        ]
    );
}

#[test]
fn every_shipped_profile_passes() {
    let sources = [
        include_str!("../../../../contributions/browser-drivers/browser.browser-use.json"),
        include_str!("../../../../contributions/browser-drivers/browser.browserbase.json"),
        include_str!("../../../../contributions/browser-drivers/browser.browsermcp.json"),
        include_str!("../../../../contributions/browser-drivers/browser.cdp-relay.json"),
        include_str!("../../../../contributions/browser-drivers/browser.chrome-devtools-mcp.json"),
        include_str!("../../../../contributions/browser-drivers/browser.computer-use.json"),
        include_str!("../../../../contributions/browser-drivers/browser.harness-builtins.json"),
        include_str!("../../../../contributions/browser-drivers/browser.playwright-mcp.json"),
        include_str!("../../../../contributions/browser-drivers/browser.puppeteer-mcp.json"),
    ];
    for source in sources {
        let profile: serde_json::Value = serde_json::from_str(source).unwrap();
        assert_eq!(
            unexplained_other_tools(&profile),
            Vec::<String>::new(),
            "{}",
            profile["id"]
        );
    }
}
