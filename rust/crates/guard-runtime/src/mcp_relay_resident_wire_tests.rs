//! The child frame and the decide request come from one Python rewrite.

use serde_json::{json, Value};

use super::tests::{facts, no_prompt};
use super::*;

#[test]
fn the_child_frame_and_the_request_share_one_python_rewrite() {
    let facts = facts();
    let catalog = RelayCatalog::default();
    let host = r#"{"jsonrpc":"2.0","id":4,"method":"tools/call",
        "params":{"name":"read","arguments":{"b":1.00,"a":[-0,1e5,"2.50"]}}}"#;
    let message: Value = serde_json::from_str(host).unwrap();
    let order = ["b".to_owned(), "a".to_owned()];
    let (frame, request, expected) = prepare(
        &facts,
        &message,
        Some(&order),
        &catalog,
        &no_prompt(),
        None,
        false,
    )
    .unwrap();
    assert_eq!(expected, catalog.snapshot());
    assert_eq!(
        serde_json::to_string(&frame).unwrap(),
        r#"{"id":4,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{"a":[0,100000.0,"2.50"],"b":1.0},"name":"read"}}"#
    );
    assert_eq!(request["params"], frame["params"]);
    assert_eq!(
        serde_json::to_string(&request["arguments"]).unwrap(),
        r#"{"entries":[["b",1.0],["a",[0,100000.0,"2.50"]]],"format":"mapping"}"#
    );
}

#[test]
fn only_a_known_page_travels_with_the_decide_request() {
    let facts = facts();
    let catalog = RelayCatalog::default();
    let message = json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
        "params": {"name": "browser_click", "arguments": {"ref": "e3"}}});
    let (_, unknown, _) =
        prepare(&facts, &message, None, &catalog, &no_prompt(), None, false).unwrap();
    assert!(unknown.get("browser_page").is_none());
    let sent = |confirmed, left_granted_site| {
        Some(crate::mcp_relay_browser_page::SentPage {
            url: "https://shop.example.test/cart",
            confirmed,
            left_granted_site,
            reached_mid_task: false,
            script_hashes: &[],
            granted_origin: None,
        })
    };
    let (_, known, _) = prepare(
        &facts,
        &message,
        None,
        &catalog,
        &no_prompt(),
        sent(false, false),
        false,
    )
    .unwrap();
    assert_eq!(
        known["browser_page"],
        json!({"url": "https://shop.example.test/cart"})
    );
    let (_, confirmed, _) = prepare(
        &facts,
        &message,
        None,
        &catalog,
        &no_prompt(),
        sent(true, false),
        false,
    )
    .unwrap();
    assert_eq!(
        confirmed["browser_page"],
        json!({"url": "https://shop.example.test/cart", "confirmed": true})
    );
    let (_, left, _) = prepare(
        &facts,
        &message,
        None,
        &catalog,
        &no_prompt(),
        sent(false, true),
        false,
    )
    .unwrap();
    assert_eq!(
        left["browser_page"],
        json!({"url": "https://shop.example.test/cart", "left_granted_site": true})
    );
    let mid_task = Some(crate::mcp_relay_browser_page::SentPage {
        url: "https://sign-in.example.invalid/login",
        confirmed: false,
        left_granted_site: false,
        reached_mid_task: true,
        script_hashes: &[],
        granted_origin: None,
    });
    let (_, reached, _) = prepare(
        &facts,
        &message,
        None,
        &catalog,
        &no_prompt(),
        mid_task,
        false,
    )
    .unwrap();
    assert_eq!(
        reached["browser_page"],
        json!({"url": "https://sign-in.example.invalid/login", "reached_mid_task": true})
    );
    let hashes = ["a".repeat(64)];
    let inventoried = Some(crate::mcp_relay_browser_page::SentPage {
        url: "https://shop.example.test/cart",
        confirmed: true,
        left_granted_site: false,
        reached_mid_task: false,
        script_hashes: &hashes,
        granted_origin: None,
    });
    let (_, scripts, _) = prepare(
        &facts,
        &message,
        None,
        &catalog,
        &no_prompt(),
        inventoried,
        false,
    )
    .unwrap();
    assert_eq!(
        scripts["browser_page"],
        json!({"url": "https://shop.example.test/cart", "confirmed": true,
            "script_hashes": ["a".repeat(64)]})
    );
    let page: crate::mcp_relay_decide::BrowserPageV1 =
        serde_json::from_value(scripts["browser_page"].clone()).unwrap();
    assert_eq!(page.script_hashes, hashes);
    let granted = Some(crate::mcp_relay_browser_page::SentPage {
        url: "https://shop.example.test/cart",
        confirmed: false,
        left_granted_site: false,
        reached_mid_task: false,
        script_hashes: &[],
        granted_origin: Some("https://shop.example.test"),
    });
    let (_, sent, _) = prepare(
        &facts,
        &message,
        None,
        &catalog,
        &no_prompt(),
        granted,
        false,
    )
    .unwrap();
    assert_eq!(
        sent["browser_page"],
        json!({"url": "https://shop.example.test/cart", "granted_origin": "https://shop.example.test"})
    );
    let page: crate::mcp_relay_decide::BrowserPageV1 =
        serde_json::from_value(sent["browser_page"].clone()).unwrap();
    assert_eq!(
        page.granted_origin.as_deref(),
        Some("https://shop.example.test")
    );
}

#[test]
fn a_confirm_page_reply_names_a_tool_and_its_arguments() {
    let wire = |params: Value| {
        serde_json::to_vec(&json!({
            "schema": RESULT_SCHEMA,
            "outcome": "confirm_page",
            "params": params,
        }))
        .unwrap()
    };
    let params = json!({"name": "list_pages", "arguments": {}});
    assert_eq!(
        reply(&wire(params.clone())),
        Some(Reply::ConfirmPage { params })
    );
    for malformed in [
        json!({"name": "list_pages"}),
        json!({"arguments": {}}),
        json!({"name": 3, "arguments": {}}),
        json!({"name": "list_pages", "arguments": []}),
        Value::Null,
    ] {
        assert_eq!(reply(&wire(malformed.clone())), None, "{malformed}");
    }
}

#[test]
fn a_frame_the_proxy_would_not_relay_unchanged_is_not_sent() {
    let facts = facts();
    let catalog = RelayCatalog::default();
    for host in [
        // The host correlates by the id it sent; the proxy would send 1.5.
        r#"{"jsonrpc":"2.0","id":1.50,"method":"tools/call","params":{"name":"read"}}"#,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"read","arguments":{"a":1e400}}}"#,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"read","_meta":{"t":-1e999}}}"#,
    ] {
        let message: Value = serde_json::from_str(host).unwrap();
        assert!(
            prepare(&facts, &message, None, &catalog, &no_prompt(), None, false).is_none(),
            "{host}"
        );
    }
}

#[test]
fn a_relay_without_an_evaluation_sends_the_same_call_back_saying_so() {
    let request = json!({
        "guard_home": "/guard",
        "build": {"server_name": "files"},
        "params": {"name": "bash"},
    });
    let payload = request::unsettled_payload(&request).unwrap();
    let sent: Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(sent["operation"], "mcp_relay_decide");
    // The call is the one the resident already asked about, and the only thing
    // added says there is no evaluation coming for it.
    assert_eq!(sent["request"]["build"]["server_name"], "files");
    assert_eq!(sent["request"]["package_evaluation_unsettled"], true);
    assert!(sent["request"].get("package_evaluation").is_none());
}

#[test]
fn the_unknown_page_probe_offer_travels_only_without_a_page() {
    let facts = facts();
    let catalog = RelayCatalog::default();
    let message = json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
        "params": {"name": "browser_click", "arguments": {"ref": "e3"}}});
    let (_, offered, _) =
        prepare(&facts, &message, None, &catalog, &no_prompt(), None, true).unwrap();
    assert_eq!(offered["browser_page_probe"], json!(true));
    let request: crate::mcp_relay_decide::McpRelayDecideRequestV1 =
        serde_json::from_value(offered).unwrap();
    assert!(request.browser_page_probe);
    let (_, unoffered, _) =
        prepare(&facts, &message, None, &catalog, &no_prompt(), None, false).unwrap();
    assert!(unoffered.get("browser_page_probe").is_none());
    let page = Some(crate::mcp_relay_browser_page::SentPage {
        url: "https://shop.example.test/cart",
        confirmed: false,
        left_granted_site: false,
        reached_mid_task: false,
        script_hashes: &[],
        granted_origin: None,
    });
    let (_, paged, _) =
        prepare(&facts, &message, None, &catalog, &no_prompt(), page, true).unwrap();
    assert!(paged.get("browser_page_probe").is_none());
}

#[test]
fn a_verified_blank_source_travels_only_when_there_is_one() {
    use super::authority::with_blank_source;
    let facts = facts();
    let catalog = RelayCatalog::default();
    let message = json!({"jsonrpc": "2.0", "id": 6, "method": "tools/call",
        "params": {"name": "browser_navigate", "arguments": {"url": "http://127.0.0.1:4173/"}}});
    let (_, request, _) =
        prepare(&facts, &message, None, &catalog, &no_prompt(), None, true).unwrap();
    // The resident reads it as a field of its own, and a request without one is unchanged.
    let sent: crate::mcp_relay_decide::McpRelayDecideRequestV1 =
        serde_json::from_value(with_blank_source(request.clone(), true)).unwrap();
    assert!(sent.browser_blank_source);
    let unknown: crate::mcp_relay_decide::McpRelayDecideRequestV1 =
        serde_json::from_value(with_blank_source(request.clone(), false)).unwrap();
    assert!(!unknown.browser_blank_source);
    assert!(request.get("browser_blank_source").is_none());
}
