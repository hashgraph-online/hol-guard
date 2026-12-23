//! BP-T062: a site grant allow on a page the relay has not confirmed.

use super::*;
use crate::mcp_tool_policy_decision::{Current, Decision};
use guard_contracts::{McpToolCallArtifactV1, McpToolCallIdentityPayloadV1};
use serde_json::json;

fn request(server: &str, tool: &str, page: Option<Value>) -> McpRelayDecideRequestV1 {
    let mut request = json!({
        "guard_home": "/guard",
        "hash_workspace": "/work",
        "build": {
            "harness": "codex",
            "server_name": server,
            "tool_name": tool,
            "source_scope": "project",
            "config_path": "/work/.codex/config.toml",
            "transport": "stdio",
            "server_id": null,
            "server_fingerprint": null,
            "server_identity": null,
            "provider_catalog_hash": null,
            "tool": {"kind": "catalog", "entry": null},
        },
        "arguments": {"format": "mapping", "entries": [["ref", "e3"]]},
        "path": "/usr/bin:/bin",
        "launcher_home": "/home/user",
        "cwd": "/work",
        "catalog_state": "present",
        "params": {"name": tool, "arguments": {"ref": "e3"}},
    });
    if let Some(page) = page {
        request["browser_page"] = page;
    }
    serde_json::from_value(request).unwrap()
}

fn unconfirmed() -> Option<Value> {
    Some(json!({"url": "https://shop.example.test/cart"}))
}

fn resolved(action: GuardAction, source: &str) -> Resolved {
    Resolved {
        identity: McpToolCallIdentityPayloadV1 {
            artifact: McpToolCallArtifactV1 {
                artifact_id: "codex:project:browser_click".to_owned(),
                name: "browser_click".to_owned(),
                harness: "codex".to_owned(),
                source_scope: "project".to_owned(),
                config_path: "/work/.codex/config.toml".to_owned(),
                command: None,
                transport: Some("stdio".to_owned()),
                publisher: None,
                metadata: Map::new(),
            },
            runtime_private_metadata: Map::new(),
            artifact_hash: None,
            risk_categories: Vec::new(),
        },
        decision: Decision::plain(Current {
            action,
            source: source.to_owned(),
            signals: Vec::new(),
            summary: "clicks on the page".to_owned(),
            risk_categories: Vec::new(),
        }),
        connector_setup: None,
        mode: "enforce".to_owned(),
        redaction_level: None,
        opened: None,
        noise: None,
    }
}

#[test]
fn only_a_grant_allow_on_an_unconfirmed_page_needs_confirming() {
    let grant = resolved(GuardAction::Allow, GRANT_SOURCE).decision;
    let paged = request("playwright", "browser_click", unconfirmed());
    assert!(needs_confirming(&paged, &grant));
    // A probed page is decided as sent.
    let confirmed = request(
        "playwright",
        "browser_click",
        Some(json!({"url": "https://shop.example.test/cart", "confirmed": true})),
    );
    assert!(!needs_confirming(&confirmed, &grant));
    // No page: the grant did not come from one.
    assert!(!needs_confirming(
        &request("playwright", "browser_click", None),
        &grant
    ));
    // An allow from anything but a grant, or a grant that does not allow.
    let policy = resolved(GuardAction::Allow, "policy").decision;
    assert!(!needs_confirming(&paged, &policy));
    let review = resolved(GuardAction::Review, GRANT_SOURCE).decision;
    assert!(!needs_confirming(&paged, &review));
}

#[test]
fn the_unpaged_request_drops_only_the_page() {
    let paged = request("playwright", "browser_click", unconfirmed());
    let unpaged = unpaged(&paged);
    assert!(unpaged.browser_page.is_none());
    assert_eq!(unpaged.params, paged.params);
    assert_eq!(unpaged.build.tool_name, paged.build.tool_name);
}

#[test]
fn a_call_allowed_without_the_page_keeps_its_answer() {
    let paged = request("playwright", "browser_click", unconfirmed());
    assert!(matches!(
        check(&paged, resolved(GuardAction::Allow, "policy")),
        Checked::Keep
    ));
}

#[test]
fn a_driver_with_a_page_probe_is_asked_to_send_it() {
    for (server, tool, probe, arguments) in [
        (
            "playwright",
            "browser_click",
            "browser_tabs",
            json!({"action": "list"}),
        ),
        ("chrome-devtools", "click", "list_pages", json!({})),
    ] {
        let paged = request(server, tool, unconfirmed());
        let Checked::Probe(Answer::ConfirmPage {
            tool: asked,
            arguments: sent,
        }) = check(&paged, resolved(GuardAction::Review, "policy"))
        else {
            panic!("{server} declares a page probe");
        };
        assert_eq!(asked, probe, "{server}");
        assert_eq!(Value::Object(sent), arguments, "{server}");
    }
}

#[test]
fn a_driver_without_a_page_probe_is_decided_with_no_page() {
    let paged = request("example-unknown", "example_action", unconfirmed());
    let Checked::Unpaged(unpaged) = check(&paged, resolved(GuardAction::Review, "policy")) else {
        panic!("no first-party profile claims the call");
    };
    assert_eq!(unpaged.decision.action, GuardAction::Review);
}

#[test]
fn both_resolutions_read_the_page_and_only_confirmed_scripts() {
    // The package leg's second resolution reads these same facts, so a site or script answer
    // that restricts the call also restricts its forward.
    use crate::mcp_relay_decide::resolve::page_facts;
    let hash = "a".repeat(64);
    let confirmed = request(
        "playwright",
        "browser_click",
        Some(json!({
            "url": "https://shop.example.test/cart",
            "confirmed": true,
            "script_hashes": [hash],
        })),
    );
    assert_eq!(
        page_facts(&confirmed),
        (
            Some("https://shop.example.test/cart"),
            std::slice::from_ref(&hash)
        )
    );
    let unconfirmed = request("playwright", "browser_click", unconfirmed());
    assert_eq!(
        page_facts(&unconfirmed),
        (Some("https://shop.example.test/cart"), &[][..])
    );
    let unpaged = request("playwright", "browser_click", None);
    assert_eq!(page_facts(&unpaged), (None, &[][..]));
}

#[test]
fn a_grant_allow_on_a_confirmed_page_records_the_confirmation() {
    let probed = request(
        "playwright",
        "browser_click",
        Some(json!({"url": "https://shop.example.test/cart", "confirmed": true})),
    );
    let mut grant = resolved(GuardAction::Allow, GRANT_SOURCE).decision;
    mark_confirmed(&probed, &mut grant);
    assert_eq!(grant.signals, vec![CONFIRMED_SIGNAL.to_owned()]);
    // Marked once, however often it is asked.
    mark_confirmed(&probed, &mut grant);
    assert_eq!(grant.signals, vec![CONFIRMED_SIGNAL.to_owned()]);
    assert_eq!(grant.action, GuardAction::Allow);
    // Only a grant allow on a page Guard confirmed carries it.
    let reported = request("playwright", "browser_click", unconfirmed());
    let unpaged = request("playwright", "browser_click", None);
    for (paged, action, source) in [
        (&reported, GuardAction::Allow, GRANT_SOURCE),
        (&unpaged, GuardAction::Allow, GRANT_SOURCE),
        (&probed, GuardAction::Allow, "policy"),
        (&probed, GuardAction::Review, GRANT_SOURCE),
    ] {
        let mut decision = resolved(action, source).decision;
        mark_confirmed(paged, &mut decision);
        assert!(decision.signals.is_empty(), "{source} {action:?}");
        assert_eq!(decision.action, action);
    }
}

#[test]
fn a_reviewed_call_on_an_unknown_page_asks_for_the_probe() {
    for (server, tool, probe) in [
        ("browsermcp", "browser_click", "browser_snapshot"),
        ("browser-use", "browser_click", "browser_get_state"),
        (
            "browserbase",
            "browserbase_stagehand_act",
            "browserbase_stagehand_get_url",
        ),
        ("playwright", "browser_click", "browser_tabs"),
    ] {
        let mut asked = request(server, tool, None);
        asked.browser_page_probe = true;
        let review = resolved(GuardAction::Review, "policy").decision;
        let Some(Answer::ConfirmPage { tool: sent, .. }) = probe_unknown(&asked, &review) else {
            panic!("{server} declares a page probe");
        };
        assert_eq!(sent, probe, "{server}");
    }
}

#[test]
fn the_unknown_page_probe_is_asked_only_when_the_relay_offers_it() {
    let review = resolved(GuardAction::Review, "policy").decision;
    let unasked = request("browsermcp", "browser_click", None);
    assert!(probe_unknown(&unasked, &review).is_none());
    let mut paged = request("browsermcp", "browser_click", unconfirmed());
    paged.browser_page_probe = true;
    assert!(probe_unknown(&paged, &review).is_none());
    let mut offered = request("browsermcp", "browser_click", None);
    offered.browser_page_probe = true;
    for action in [GuardAction::Allow, GuardAction::Block, GuardAction::Warn] {
        let decision = resolved(action, "policy").decision;
        assert!(probe_unknown(&offered, &decision).is_none(), "{action:?}");
    }
    let mut unclaimed = request("example-unknown", "example_action", None);
    unclaimed.browser_page_probe = true;
    assert!(probe_unknown(&unclaimed, &review).is_none());
}

#[test]
fn local_navigation_requires_a_real_source_page_before_it_can_forward() {
    let mut asked = request("playwright", "browser_navigate", None);
    asked.arguments = serde_json::from_value(json!({
        "format": "mapping", "entries": [["url", "http://127.0.0.1:4173/"]]
    }))
    .unwrap();
    let mut artifact = resolved(GuardAction::Allow, "policy").identity.artifact;
    artifact.name = "playwright:browser_navigate".to_owned();
    artifact.command = Some("browser_navigate".to_owned());
    artifact
        .metadata
        .insert("server_name".to_owned(), json!("playwright"));
    artifact
        .metadata
        .insert("tool_name".to_owned(), json!("browser_navigate"));

    assert_eq!(
        local_source_gate(&asked, &artifact).err(),
        Some("browser_local_source_unconfirmed")
    );
    asked.browser_page_probe = true;
    let Some(Answer::ConfirmPage { tool, .. }) = local_source_gate(&asked, &artifact).unwrap()
    else {
        panic!("a local destination on an unknown source must ask the real driver's probe")
    };
    assert_eq!(tool, "browser_tabs");
    // The probe that returned no usable page is not silently treated as a
    // local page, and the relay cannot retry it a second time.
    asked.browser_page_probe = false;
    assert_eq!(
        local_source_gate(&asked, &artifact).err(),
        Some("browser_local_source_unconfirmed")
    );
    for url in ["https://docs.example.test/guide", "http://127.0.0.1:4173/"] {
        asked.browser_page =
            Some(serde_json::from_value(json!({"url":url,"confirmed":true})).unwrap());
        assert!(local_source_gate(&asked, &artifact).unwrap().is_none());
    }
    // A top-level source report does not attest the source of a frame
    // navigation. The risk classifier intentionally omits that page.
    asked.arguments = serde_json::from_value(json!({
        "format": "mapping", "entries": [
            ["url", "http://127.0.0.1:4173/"], ["frameId", "fixture-frame"]
        ]
    }))
    .unwrap();
    assert_eq!(
        local_source_gate(&asked, &artifact).err(),
        Some("browser_local_source_unconfirmed")
    );
    // A driver that verified the blank page a browser Guard starts on names a source: the session
    // has not navigated yet, so no page drove the call. It is not a page, so it cannot attest a
    // frame's source either.
    asked.browser_page = None;
    asked.browser_blank_source = true;
    assert_eq!(
        local_source_gate(&asked, &artifact).err(),
        Some("browser_local_source_unconfirmed")
    );
    asked.arguments = serde_json::from_value(json!({
        "format": "mapping", "entries": [["url", "http://127.0.0.1:4173/"]]
    }))
    .unwrap();
    assert!(local_source_gate(&asked, &artifact).unwrap().is_none());
    asked.browser_blank_source = false;
    assert_eq!(
        local_source_gate(&asked, &artifact).err(),
        Some("browser_local_source_unconfirmed")
    );
    asked.arguments = serde_json::from_value(json!({
        "format": "mapping", "entries": [["url", "http://127.0.0.1:4173/"]]
    }))
    .unwrap();
    asked.browser_page = None;
    asked.browser_page_probe = true;
    asked.build.server_name = "unprofiled-example".to_owned();
    assert_eq!(
        local_source_gate(&asked, &artifact).err(),
        Some("browser_local_source_unconfirmed")
    );
}

#[test]
fn an_explicit_local_destination_does_not_make_a_source_probe_a_grant() {
    for arguments in [
        json!({"url":"http://127.0.0.1:4173/"}),
        json!({"locator":{"url":"http://127.0.0.1:4173/"}}),
        json!({"method":"Page.navigate","params":{"url":"http://127.0.0.1:4173/"}}),
        json!(r#"{"url":"http://127.0.0.1:4173/"}"#),
    ] {
        assert!(guard_command::browser_mcp_intent::has_explicit_local_destination(&arguments));
    }
    assert!(
        !guard_command::browser_mcp_intent::has_explicit_local_destination(
            &json!({"url":"https://docs.example.test/"})
        )
    );
    assert!(
        !guard_command::browser_mcp_intent::has_explicit_local_destination(&json!({"ref":"e3"}))
    );
}
