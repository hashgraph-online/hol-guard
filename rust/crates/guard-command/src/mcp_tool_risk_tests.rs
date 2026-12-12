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
