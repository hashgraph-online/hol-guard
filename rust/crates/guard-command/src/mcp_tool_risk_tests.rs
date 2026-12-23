use super::*;

#[test]
fn ip_risk_respects_unicode_case_insensitive_boundary() {
    for (name, expected) in [
        ("\u{0131}192.168.1.1/safe", Vec::<String>::new()),
        ("192.168.1.1/safe", vec!["outbound_network".to_owned()]),
    ] {
        let artifact = BrowserMcpArtifactV1 {
            name: name.to_owned(),
            command: None,
            metadata: Default::default(),
        };
        assert_eq!(
            evaluate_tool_risk(&artifact, &Value::Null).unwrap(),
            expected
        );
    }
}

#[test]
fn script_url_navigation_is_privileged() {
    let artifact = BrowserMcpArtifactV1 {
        name: "playwright:browser_navigate".to_owned(),
        command: Some("browser_navigate".to_owned()),
        metadata: serde_json::from_value(serde_json::json!({
            "server_name": "playwright",
            "mcp_tool_identity": {"tool_name": "browser_navigate"},
        }))
        .unwrap(),
    };
    let script = serde_json::json!({"url": " java\tscript:void(document.title)"});
    let categories = evaluate_tool_risk(&artifact, &script).unwrap();
    assert!(categories.iter().any(|name| name == "browser_privileged"));
    let page = serde_json::json!({"url": "https://docs.example.test/guide"});
    let categories = evaluate_tool_risk(&artifact, &page).unwrap();
    assert!(!categories.iter().any(|name| name == "browser_privileged"));
    // The same arguments sent as a JSON string score the same way.
    for (arguments, privileged) in [
        (serde_json::Value::String(script.to_string()), true),
        (serde_json::Value::String(page.to_string()), false),
        (serde_json::json!("javascript:void(document.title)"), true),
    ] {
        let categories = evaluate_tool_risk(&artifact, &arguments).unwrap();
        assert_eq!(
            categories.iter().any(|name| name == "browser_privileged"),
            privileged,
            "{arguments}"
        );
    }
}

fn navigate_artifact() -> BrowserMcpArtifactV1 {
    BrowserMcpArtifactV1 {
        name: "playwright:browser_navigate".to_owned(),
        command: Some("browser_navigate".to_owned()),
        metadata: serde_json::from_value(serde_json::json!({
            "server_name": "playwright",
            "mcp_tool_identity": {"tool_name": "browser_navigate"},
        }))
        .unwrap(),
    }
}

fn names_a_secret(arguments: Value) -> bool {
    evaluate_tool_risk(&navigate_artifact(), &arguments)
        .unwrap()
        .iter()
        .any(|name| name == "secret_access")
}

#[test]
fn a_percent_encoded_file_url_names_the_secret_file_it_opens() {
    for url in [
        "file:///home/sample/project/.%65nv",
        "file:///home/sample/project/%2Eenv",
        "file:///home/sample/.aws/cred%65ntials",
        "file:///home/sample/.ssh/id%5Frsa",
        "FILE:///home/sample/project/.%45NV",
        "view-source:file:///home/sample/project/.%65nv",
        "file%3A///home/sample/project/.%65nv",
        "fIlE:///home/sample/project/.%65nv",
        "fi\tle:///home/sample/project/.%65nv",
        " \nfile:///home/sample/project/.%65nv",
        "view-source:fi\nle:///home/sample/project/.%65nv",
        "file:///home/sample/project/.%6\t5nv",
        "file:///home/sample/project/.%\n65nv",
    ] {
        assert!(names_a_secret(serde_json::json!({"url": url})), "{url}");
        let text = serde_json::json!({"url": url}).to_string();
        assert!(names_a_secret(Value::String(text)), "{url} as text");
    }
}

#[test]
fn percent_escapes_outside_a_file_url_are_left_alone() {
    for url in [
        "https://docs.example.test/search?q=%2Eenv",
        "https://docs.example.test/guide%20one",
        "file:///home/sample/project/notes%20today.md",
        "https://docs.example.test/search?kind=file:&q=%2Eenv",
        "https://docs.example.test/search?next=file:%2F%2F%2Fnotes&q=%2Eenv",
    ] {
        assert!(!names_a_secret(serde_json::json!({"url": url})), "{url}");
    }
}

fn click_on(page: &str) -> BrowserMcpArtifactV1 {
    BrowserMcpArtifactV1 {
        name: "playwright:browser_click".to_owned(),
        command: Some("browser_click".to_owned()),
        metadata: serde_json::from_value(serde_json::json!({
            "server_name": "playwright",
            "mcp_tool_identity": {"tool_name": "browser_click"},
            "browser_current_page_url": page,
        }))
        .unwrap(),
    }
}

/// BPN-T046: a navigation to a site imitating a well-known one adds the look-alike category,
/// which no grant covers. The real site and an unrelated one add nothing.
#[test]
fn a_lookalike_destination_adds_its_own_category() {
    let lookalike = crate::browser_lookalike::LOOKALIKE_CATEGORY;
    for (url, expected) in [
        ("https://paypa1.com/signin", true),
        ("https://githbu.com/login", true),
        ("https://paypal.com/signin", false),
        ("https://shop.example.test/", false),
    ] {
        let page = click_on(url);
        let click = serde_json::json!({"element": "Next page", "ref": "e8"});
        let categories = evaluate_tool_risk(&page, &click).unwrap();
        assert_eq!(
            categories.iter().any(|name| name == lookalike),
            expected,
            "{url}: {categories:?}"
        );
    }
}

/// PRD B5: a destination imitating the site a grant last covered adds the look-alike category,
/// as a bundled match does; the granted site itself and an unrelated site add nothing.
#[test]
fn a_destination_imitating_the_granted_site_adds_the_lookalike_category() {
    let lookalike = crate::browser_lookalike::LOOKALIKE_CATEGORY;
    for (url, expected) in [
        ("https://examp1e.test/login", true),
        ("https://example.test.other.test/login", true),
        ("https://shop.example.test/login", false),
        ("https://unrelated.test/", false),
    ] {
        let mut page = click_on(url);
        page.metadata.insert(
            crate::browser_lookalike::GRANTED_SITE_KEY.to_owned(),
            serde_json::json!("https://shop.example.test"),
        );
        let click = serde_json::json!({"element": "Next page", "ref": "e8"});
        let categories = evaluate_tool_risk(&page, &click).unwrap();
        assert_eq!(
            categories.iter().any(|name| name == lookalike),
            expected,
            "{url}: {categories:?}"
        );
    }
}

/// BPN-T042: a click the agent names as a high-stakes step adds its own category, which no site
/// grant covers. A plain click on the same page adds nothing.
#[test]
fn a_high_stakes_click_adds_its_own_category() {
    let step = crate::browser_step_kind::HIGH_STAKES_STEP_CATEGORY;
    let page = click_on("https://repo.example.test/settings");
    let delete = serde_json::json!({"element": "Delete this repository", "ref": "e7"});
    let categories = evaluate_tool_risk(&page, &delete).unwrap();
    assert!(categories.iter().any(|name| name == step), "{categories:?}");
    assert!(categories.iter().any(|name| name == "browser_interaction"));
    let plain = serde_json::json!({"element": "Next page", "ref": "e8"});
    let categories = evaluate_tool_risk(&page, &plain).unwrap();
    assert!(
        !categories.iter().any(|name| name == step),
        "{categories:?}"
    );
    // On a loopback development origin the developer's own app stays quiet (D10).
    let mut local = click_on("http://localhost:3000/items");
    local
        .metadata
        .insert("args".to_owned(), serde_json::json!(["--isolated"]));
    let home = crate::browser_guard_origin::tests::guard_home("risk-step-quiet", Some(51234));
    crate::browser_guard_origin::tests::with_guard_home(&home.0, || {
        let categories = evaluate_tool_risk(&local, &delete).unwrap();
        assert!(categories.iter().any(|name| name == step));
        assert!(crate::mcp_tool_policy::loopback_dev_quiet_artifact(
            &local,
            &delete,
            &categories,
            None,
        ));
    });
}

/// BPN-T047: a navigation to inline data, a browser settings page, or an address hiding sign-in
/// details or direction controls adds the special-address category, which no grant covers. A
/// web page and a built page on disk stay routine.
#[test]
fn a_special_address_adds_its_own_category() {
    let special = crate::browser_address::SPECIAL_ADDRESS_CATEGORY;
    for (url, expected) in [
        ("data:text/html,<form>Card number</form>", true),
        ("chrome://settings/passwords", true),
        ("https://user:hunter2@shop.example.test/", true),
        ("https://shop.example.test/\u{202E}fdp.exe", true),
        ("https://docs.example.test/start", false),
        ("file:///tmp/site/index.html", false),
        ("about:blank", false),
    ] {
        let categories =
            evaluate_tool_risk(&navigate_artifact(), &serde_json::json!({"url": url})).unwrap();
        assert_eq!(
            categories.iter().any(|name| name == special),
            expected,
            "{url}: {categories:?}"
        );
        if expected {
            assert!(
                !crate::mcp_tool_policy::routine_browser(&categories),
                "{url}: {categories:?}"
            );
        }
    }
}
