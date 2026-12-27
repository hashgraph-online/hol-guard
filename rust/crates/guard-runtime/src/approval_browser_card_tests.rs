use serde_json::{json, Value};

/// The card with no filed intent and no provider cache.
fn approval_browser_card(envelope: &Value, harness: &str) -> Option<Value> {
    filed_card(envelope, harness, &Value::Null)
}

/// The card for a call filed with `intent`, with no provider cache.
fn filed_card(envelope: &Value, harness: &str, intent: &Value) -> Option<Value> {
    super::approval_browser_card(envelope, harness, intent, &|_| Vec::new(), &|_, _| false)
}

fn hook_envelope(tool: &str, input: Value) -> Value {
    json!({
        "action_type": "mcp_tool",
        "tool_name": format!("mcp__playwright__{tool}"),
        "raw_payload_redacted": {"tool_name": format!("mcp__playwright__{tool}"), "tool_input": input},
    })
}

#[test]
fn a_listed_navigation_gets_a_card_that_names_the_site() {
    let card = approval_browser_card(
        &hook_envelope(
            "browser_navigate",
            json!({"url": "https://shop.example.test/cart"}),
        ),
        "claude-code",
    )
    .expect("card");
    assert_eq!(
        card["headline"],
        "Claude Code wants to open shop.example.test"
    );
    assert_eq!(card["verb"], "navigate");
    assert_eq!(card["site"]["origin"], "https://shop.example.test");
    assert_eq!(card["profile_line"], "unknown");
    assert_eq!(
        card["choices"],
        json!(["allow_once", "always_allow", "deny"])
    );
}

#[test]
fn typed_text_reaches_the_card_only_as_its_kind_and_length() {
    let card = approval_browser_card(
        &hook_envelope(
            "browser_type",
            json!({"element": "Search box", "text": "blue shoes", "ref": "e12"}),
        ),
        "codex",
    )
    .expect("card");
    assert_eq!(
        card["headline"],
        "Codex wants to type into a form in the browser"
    );
    assert_eq!(card["detail"]["element_preview"], "Search box");
    assert_eq!(card["detail"]["input_kind"], "text");
    assert_eq!(card["detail"]["input_length"], 10);
    assert_eq!(card["detail"]["input_masked"], false);
    assert!(!card.to_string().contains("blue shoes"));
}

#[test]
fn a_redacted_value_is_masked_and_names_no_length() {
    let card = approval_browser_card(
        &hook_envelope(
            "browser_type",
            json!({"element": "Account code", "text": "[redacted]"}),
        ),
        "claude-code",
    )
    .expect("card");
    assert_eq!(card["detail"]["input_masked"], true);
    assert_eq!(card["detail"]["input_length"], Value::Null);
}

#[test]
fn an_asterisk_mask_or_a_cut_short_value_names_no_length() {
    let long = format!("{}\u{2026}", "a".repeat(239));
    for text in [
        "*****",
        "sk-*****",
        "Bearer *****",
        "HLG-******",
        long.as_str(),
    ] {
        let card = approval_browser_card(
            &hook_envelope(
                "browser_type",
                json!({"element": "Account code", "text": text}),
            ),
            "claude-code",
        )
        .expect("card");
        assert_eq!(card["detail"]["input_masked"], true, "{text}");
        assert_eq!(card["detail"]["input_length"], Value::Null, "{text}");
    }
}

#[test]
fn server_and_tool_fields_and_json_text_input_are_read() {
    let envelope = json!({
        "action_type": "mcp_tool",
        "mcp_server": "playwright",
        "mcp_tool": "browser_navigate",
        "raw_payload_redacted": {"arguments": "{\"url\":\"http://localhost:4173/\"}"},
    });
    let card = approval_browser_card(&envelope, "cursor").expect("card");
    assert_eq!(card["headline"], "Cursor wants to open localhost:4173");
}

#[test]
fn calls_no_profile_classifies_have_no_card() {
    assert!(approval_browser_card(
        &hook_envelope("browser_not_a_listed_tool", json!({})),
        "claude-code"
    )
    .is_none());
    let unrelated = json!({
        "action_type": "mcp_tool",
        "tool_name": "mcp__example-notes__create_note",
        "raw_payload_redacted": {"tool_input": {"title": "x"}},
    });
    assert!(approval_browser_card(&unrelated, "claude-code").is_none());
    assert!(approval_browser_card(&json!({"action_type": "shell"}), "claude-code").is_none());
    assert!(approval_browser_card(&Value::Null, "claude-code").is_none());
}

#[test]
fn an_unknown_harness_is_named_generically() {
    let card = approval_browser_card(
        &hook_envelope("browser_take_screenshot", json!({})),
        "example-harness",
    )
    .expect("card");
    assert_eq!(
        card["headline"],
        "The agent wants to take a screenshot in the browser"
    );
}

#[test]
fn a_call_filed_after_leaving_the_granted_site_is_marked_with_its_page_site() {
    let click = hook_envelope("browser_click", json!({"ref": "e3"}));
    let plain = approval_browser_card(&click, "claude-code").expect("card");
    assert!(plain["site"]["origin"].is_null());
    assert_eq!(plain["site"]["left_granted_site"], false);
    let intent = json!({
        "target_origin": "https://pay.example.invalid",
        "origin_source": "page",
        "left_granted_site": true,
    });
    let card = filed_card(&click, "claude-code", &intent).expect("card");
    assert_eq!(card["site"]["left_granted_site"], true);
    assert_eq!(card["site"]["origin"], "https://pay.example.invalid");
    // The headline names the page's site too, not a site-less action.
    assert_ne!(card["headline"], plain["headline"]);
    assert!(card["headline"]
        .as_str()
        .is_some_and(|headline| headline.contains("pay.example.invalid")));
}

#[test]
fn a_call_on_a_site_first_reached_mid_task_says_so_with_its_page_site() {
    let click = hook_envelope("browser_click", json!({"ref": "e3"}));
    let plain = approval_browser_card(&click, "claude-code").expect("card");
    assert_eq!(plain["site"]["first_visit_in_task"], false);
    let intent = json!({
        "target_origin": "https://sign-in.example.invalid",
        "origin_source": "page",
        "first_visit_in_task": true,
    });
    let card = filed_card(&click, "claude-code", &intent).expect("card");
    assert_eq!(card["site"]["first_visit_in_task"], true);
    assert_eq!(card["site"]["left_granted_site"], false);
    assert_eq!(card["site"]["origin"], "https://sign-in.example.invalid");
}

#[test]
fn an_unmarked_intent_leaves_the_card_alone() {
    let navigate = hook_envelope(
        "browser_navigate",
        json!({"url": "https://shop.example.test/cart"}),
    );
    let before = approval_browser_card(&navigate, "claude-code").expect("card");
    let intent = json!({"target_origin": "https://pay.example.invalid"});
    assert_eq!(filed_card(&navigate, "claude-code", &intent), Some(before));
    // A marked intent never replaces the origin the call names itself.
    let marked = json!({
        "target_origin": "https://pay.example.invalid",
        "left_granted_site": true,
    });
    let card = filed_card(&navigate, "claude-code", &marked).expect("card");
    assert_eq!(card["site"]["origin"], "https://shop.example.test");
    assert_eq!(card["site"]["left_granted_site"], true);
}

fn cursor_envelope(command: &str) -> Value {
    json!({
        "action_type": "mcp_tool",
        "tool_name": "browser_navigate",
        "raw_payload_redacted": {
            "hook_event_name": "beforeMCPExecution",
            "command": command,
            "tool_name": "browser_navigate",
            "tool_input": {"url": "https://shop.example.com/"},
        },
    })
}

#[test]
fn a_cursor_call_takes_its_server_from_the_launched_package() {
    let card = approval_browser_card(&cursor_envelope("npx -y @playwright/mcp@latest"), "cursor")
        .expect("card");
    assert_eq!(card["headline"], "Cursor wants to open shop.example.com");
    let unlisted = cursor_envelope("npx -y @example-org/notes-mcp");
    assert!(approval_browser_card(&unlisted, "cursor").is_none());
    let other_harness = cursor_envelope("npx -y @playwright/mcp@latest");
    assert!(approval_browser_card(&other_harness, "claude-code").is_none());
}

/// Guard's relay wraps the server and the stored launch command is cut short, so it no longer
/// names the package. The card takes the server the hook filed on the browser intent.
#[test]
fn a_relayed_cursor_call_takes_its_server_from_the_filed_intent() {
    let mut envelope = cursor_envelope(
        "/opt/guard/bin/hol-guard-runtime mcp-relay /opt/guard/bin/python3 -m \
         codex_plugin_scanner.cli guard cursor-mcp-proxy --guard-home /opt/guard/home \
         --server-name playwright --source-scope glob…",
    );
    envelope["raw_payload_redacted"]["hook_event_name"] = json!("PreToolUse");
    envelope["raw_payload_redacted"]["cursor_source_hook_event"] = json!("beforeMCPExecution");
    assert!(approval_browser_card(&envelope, "cursor").is_none());
    let intent = json!({"mcp_server_name": "@playwright/mcp", "mcp_tool_name": "browser_navigate"});
    let card = filed_card(&envelope, "cursor", &intent).expect("card");
    assert_eq!(card["headline"], "Cursor wants to open shop.example.com");
    // An intent filed for another tool, another harness, or a call that is not Cursor's MCP event
    // names no server.
    let other_tool =
        json!({"mcp_server_name": "@playwright/mcp", "mcp_tool_name": "browser_click"});
    assert!(filed_card(&envelope, "cursor", &other_tool).is_none());
    assert!(filed_card(&envelope, "claude-code", &intent).is_none());
    let mut shell = envelope.clone();
    shell["raw_payload_redacted"]["cursor_source_hook_event"] = json!("beforeShellExecution");
    assert!(filed_card(&shell, "cursor", &intent).is_none());
}

/// A step read from the page the row was filed on names that page's site: its Always allow is
/// bound to it. A call that names its own address keeps that address.
#[test]
fn a_step_taken_from_the_filed_page_names_its_site() {
    let intent = json!({
        "target_origin": "https://id.example.test",
        "origin_source": "page",
        "step_kind": "grant_access",
    });
    let click = hook_envelope("browser_click", json!({"element": "Allow", "ref": "e2"}));
    let card = filed_card(&click, "claude-code", &intent).expect("card");
    assert_eq!(card["step"]["kind"], "grant_access");
    assert_eq!(card["site"]["origin"], "https://id.example.test");
    assert_eq!(card["site"]["left_granted_site"], false);
    let named = hook_envelope(
        "browser_navigate",
        json!({"url": "https://docs.example.test/"}),
    );
    let card = filed_card(&named, "claude-code", &intent).expect("card");
    assert_eq!(card["site"]["origin"], "https://docs.example.test");
}

/// The stored element name may be cut short, so the card names the step the decision filed, which
/// is the one an Always allow binds. With no usable filed step it reads the stored name.
#[test]
fn the_filed_step_wins_over_the_stored_element_name() {
    let click = hook_envelope(
        "browser_click",
        json!({"element": "Delete draft", "ref": "e2"}),
    );
    let kind = |step: Value| {
        let intent = json!({"target_origin": "https://shop.example.test", "step_kind": step});
        let card = filed_card(&click, "claude-code", &intent).expect("card");
        card["step"]["kind"].clone()
    };
    assert_eq!(kind(json!("pay")), "pay");
    assert_eq!(kind(json!("unknown_step")), "delete");
    assert_eq!(kind(Value::Null), "delete");
}

/// A hook call carries no launch, so the card reads the browser from what the hook filed. Without
/// it a separate test browser would read as one Guard could not identify.
#[test]
fn the_card_names_the_browser_the_hook_filed() {
    let open = hook_envelope(
        "browser_navigate",
        json!({"url": "https://shop.example.test/cart"}),
    );
    let line = |mode: Value| {
        let intent = json!({"target_origin": "https://shop.example.test", "profile_mode": mode});
        filed_card(&open, "claude-code", &intent).expect("card")["profile_line"].clone()
    };
    assert_eq!(line(json!("isolated")), "isolated");
    assert_eq!(line(json!("dedicated")), "dedicated");
    assert_eq!(line(json!("shared")), "shared");
    assert_eq!(line(json!("another_mode")), "unknown");
    assert_eq!(line(Value::Null), "unknown");
}

#[test]
fn an_upload_card_lists_each_file_with_its_size_and_marks_the_strict_ones() {
    let workspace = tempfile::tempdir().expect("workspace");
    std::fs::create_dir_all(workspace.path().join("reports")).expect("reports");
    std::fs::write(workspace.path().join("reports/summary.pdf"), b"0123456789").expect("report");
    std::fs::write(workspace.path().join(".env"), b"A=1").expect("env file");
    let mut envelope = hook_envelope(
        "browser_file_upload",
        json!({"paths": ["reports/summary.pdf", ".env"]}),
    );
    envelope["workspace"] = json!(workspace.path().to_string_lossy());
    let card = approval_browser_card(&envelope, "claude-code").expect("card");
    assert_eq!(card["verb"], "upload");
    assert_eq!(
        card["detail"]["files"],
        json!([
            {"name": "reports/summary.pdf", "size": 10},
            {"name": ".env", "size": 3, "strict": "secret_shaped"},
        ])
    );
}

#[test]
fn a_card_for_another_step_lists_no_files() {
    let card = approval_browser_card(
        &hook_envelope(
            "browser_navigate",
            json!({"url": "https://shop.example.test/", "path": "notes.txt"}),
        ),
        "claude-code",
    )
    .expect("card");
    assert!(card["detail"].get("files").is_none());
}

#[test]
fn an_upload_path_the_hook_redacted_stays_strict() {
    let workspace = tempfile::tempdir().expect("workspace");
    let mut envelope = hook_envelope("browser_file_upload", json!({"paths": ["[REDACTED]"]}));
    envelope["workspace"] = json!(workspace.path().to_string_lossy());
    let card = approval_browser_card(&envelope, "claude-code").expect("card");
    assert_eq!(card["detail"]["files"][0]["strict"], "secret_shaped");
}

#[test]
fn a_redacted_upload_path_past_the_list_is_counted_strict() {
    let workspace = tempfile::tempdir().expect("workspace");
    let mut paths: Vec<String> = (0..8).map(|index| format!("notes-{index}.txt")).collect();
    paths.push("[REDACTED]".to_owned());
    let mut envelope = hook_envelope("browser_file_upload", json!({ "paths": paths }));
    envelope["workspace"] = json!(workspace.path().to_string_lossy());
    let card = approval_browser_card(&envelope, "claude-code").expect("card");
    assert_eq!(card["detail"]["more_files"], 1);
    assert_eq!(card["detail"]["more_strict_files"], 1);
}

/// BPN-T075 and PRD N4: a card for typing a secret names the receiving site, the kind and, for a
/// saved secret, its name. It says when Guard has no earlier approval on that site.
#[test]
fn a_secret_card_names_the_kind_the_site_and_the_saved_name() {
    let intent = json!({
        "target_origin": "https://shop.example.test",
        "origin_source": "page",
        "secret_kind": "one_time_code",
    });
    let typed = hook_envelope(
        "browser_type",
        json!({"element": "Verification code", "ref": "e2", "text": "[redacted]"}),
    );
    let card = |envelope: &Value, intent: &Value, first: bool| {
        super::approval_browser_card(
            envelope,
            "claude-code",
            intent,
            &|_| Vec::new(),
            &|_, origin| {
                assert_eq!(origin, "https://shop.example.test");
                first
            },
        )
        .expect("card")
    };
    let code = card(&typed, &intent, true);
    assert_eq!(
        code["headline"],
        "Claude Code wants to type a one-time code on shop.example.test"
    );
    assert_eq!(
        code["secret"],
        json!({"kind": "one_time_code", "first_here": true})
    );
    assert_eq!(code["detail"]["input_masked"], true);
    assert_eq!(
        card(&typed, &intent, false)["secret"],
        json!({"kind": "one_time_code"})
    );

    let mut saved_intent = intent.clone();
    saved_intent["secret_kind"] = json!("password");
    let saved = hook_envelope(
        "browser_type",
        json!({"element": "Password", "ref": "e2", "text": "{{guard:shop-login}}"}),
    );
    assert_eq!(
        card(&saved, &saved_intent, true)["secret"],
        json!({"kind": "password", "saved": ["shop-login"], "first_here": true})
    );
}

#[test]
fn a_setup_that_skips_the_browsers_prompt_says_so() {
    let envelope = hook_envelope(
        "browser_navigate",
        json!({"url": "https://shop.example.test/cart"}),
    );
    let card = |intent: Value| filed_card(&envelope, "claude-code", &intent).expect("card");
    assert_eq!(
        card(json!({"skips_browser_prompt": true}))["skips_browser_prompt"],
        json!(true)
    );
    assert!(card(Value::Null).get("skips_browser_prompt").is_none());
}
