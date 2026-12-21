use serde_json::{json, Value};

use super::*;
use crate::mcp_tool_risk::evaluate_tool_risk;
use guard_contracts::BrowserMcpArtifactV1;

#[test]
fn addresses_sort_into_public_local_and_metadata() {
    for url in [
        "https://docs.example.test/start",
        "http://203.0.113.7/",
        "wss://feed.example.test/socket",
    ] {
        assert_eq!(reach(url), Some(Reach::Public), "{url}");
    }
    for url in [
        "http://localhost:3000/",
        "http://app.localhost/",
        "http://127.0.0.1:8080/",
        "http://0.0.0.0:5173/",
        "http://[::1]:4000/",
        "http://192.168.1.1/admin",
        "http://10.0.0.8/",
        "http://printer.local/",
        "http://intranet/",
        "http://[fd00::5]/",
    ] {
        assert_eq!(reach(url), Some(Reach::Local), "{url}");
    }
    for url in [
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://[fd00:ec2::254]/",
        "http://100.100.100.200/",
        // Other spellings of the same address.
        "http://0xa9fea9fe/",
        "http://2852039166/",
        "http://[::ffff:169.254.169.254]/",
        "http://METADATA.google.internal./",
    ] {
        assert_eq!(reach(url), Some(Reach::Metadata), "{url}");
    }
    for url in ["file:///etc/hosts", "about:blank", "not a url"] {
        assert_eq!(reach(url), None, "{url}");
    }
}

#[test]
fn a_local_address_asks_only_after_the_open_web() {
    let local = Some("http://192.168.1.1/admin");
    let public = Some("https://news.example.test/story");
    let dev = Some("http://localhost:3000/");
    // From a public page, or once the session has opened one.
    assert_eq!(
        reach_category(true, public, local, false),
        Some(LOCAL_AFTER_PUBLIC_CATEGORY)
    );
    assert_eq!(
        reach_category(true, None, dev, true),
        Some(LOCAL_AFTER_PUBLIC_CATEGORY)
    );
    // A session that stays local, and a step on the page already open, stay quiet.
    assert_eq!(reach_category(true, dev, local, false), None);
    assert_eq!(reach_category(true, None, dev, false), None);
    assert_eq!(reach_category(false, public, dev, true), None);
    // A public destination adds nothing.
    assert_eq!(reach_category(true, dev, public, true), None);
}

#[test]
fn a_cloud_metadata_address_is_always_strict() {
    let metadata = Some("http://169.254.169.254/latest/meta-data/");
    for (navigation, from, seen) in [
        (true, None, false),
        (false, None, false),
        (true, Some("http://localhost:3000/"), false),
    ] {
        assert_eq!(
            reach_category(navigation, from, metadata, seen),
            Some(CLOUD_METADATA_CATEGORY)
        );
    }
}

#[test]
fn a_step_on_an_open_metadata_page_is_strict() {
    let page = Some("http://169.254.169.254/latest/meta-data/");
    assert_eq!(
        reach_category(false, page, None, false),
        Some(CLOUD_METADATA_CATEGORY)
    );
    assert_eq!(
        reach_category(false, page, page, false),
        Some(CLOUD_METADATA_CATEGORY)
    );
    assert_eq!(
        reach_category(true, page, Some("https://docs.example.test/"), false),
        None
    );
}

fn navigate(page: Option<&str>, public_seen: bool) -> BrowserMcpArtifactV1 {
    let mut metadata = json!({
        "server_name": "playwright",
        "mcp_tool_identity": {"tool_name": "browser_navigate"},
    });
    if let Some(page) = page {
        metadata["browser_current_page_url"] = Value::String(page.to_owned());
    }
    if public_seen {
        metadata[PUBLIC_PAGE_SEEN_KEY] = Value::Bool(true);
    }
    BrowserMcpArtifactV1 {
        name: "playwright:browser_navigate".to_owned(),
        command: Some("browser_navigate".to_owned()),
        metadata: serde_json::from_value(metadata).unwrap(),
    }
}

fn categories(artifact: &BrowserMcpArtifactV1, url: &str) -> Vec<String> {
    evaluate_tool_risk(artifact, &json!({"url": url})).unwrap()
}

/// BPN-T066 on the tool route: the driver's reported page decides, and the relay's session mark
/// stands in when the page is not known.
#[test]
fn a_navigation_carries_the_reach_category() {
    let public = Some("https://news.example.test/story");
    let has = |artifact: &BrowserMcpArtifactV1, url: &str, category: &str| {
        categories(artifact, url).iter().any(|c| c == category)
    };
    assert!(has(
        &navigate(public, false),
        "http://localhost:8000/",
        LOCAL_AFTER_PUBLIC_CATEGORY
    ));
    assert!(has(
        &navigate(None, true),
        "http://10.1.2.3/",
        LOCAL_AFTER_PUBLIC_CATEGORY
    ));
    assert!(!has(
        &navigate(Some("http://localhost:3000/"), false),
        "http://localhost:3000/login",
        LOCAL_AFTER_PUBLIC_CATEGORY
    ));
    assert!(!has(
        &navigate(None, false),
        "http://localhost:3000/",
        LOCAL_AFTER_PUBLIC_CATEGORY
    ));
    assert!(has(
        &navigate(None, false),
        "http://169.254.169.254/latest/meta-data/",
        CLOUD_METADATA_CATEGORY
    ));
}

#[test]
fn a_relayed_page_load_opens_its_destination_whatever_its_intent() {
    assert!(opens_destination(true, None));
    assert!(opens_destination(false, Some("Page.navigate")));
    assert!(opens_destination(false, Some("Target.createTarget")));
    assert!(!opens_destination(false, Some("Runtime.evaluate")));
    assert!(!opens_destination(false, None));
}
