use super::*;

/// A row a relay files for a browser call, as `bind_exact_tool_target` leaves it.
fn row(intent: Value) -> Map<String, Value> {
    let row = json!({
        "action_envelope_json": {
            "exact_context_token": "sha256:token",
            "exact_identity_kind": "tool-target",
        },
        "browser_intent": intent,
    });
    row.as_object().unwrap().clone()
}

fn intent(tool: &str) -> Value {
    json!({
        "mcp_server_name": "playwright",
        "mcp_tool_name": tool,
        "target_origin": "https://shop.example.test",
    })
}

fn arguments(value: Value) -> Map<String, Value> {
    value.as_object().unwrap().clone()
}

fn card(item: &Map<String, Value>) -> Option<Value> {
    crate::approval_browser_card::approval_browser_card(
        &item["action_envelope_json"],
        "codex",
        item.get("browser_intent").unwrap_or(&Value::Null),
        &|_| Vec::new(),
        &|_, _| false,
    )
}

#[test]
fn a_relayed_click_gets_a_card_that_names_the_site() {
    let mut item = row(intent("browser_click"));
    assert!(card(&item).is_none(), "the bound version alone has no card");
    name_call(
        &mut item,
        &arguments(json!({"element": "Add to cart", "ref": "e4"})),
    );
    let card = card(&item).expect("card");
    assert_eq!(card["site"]["origin"], "https://shop.example.test");
    assert_eq!(card["detail"]["element_preview"], "Add to cart");
    assert_eq!(card["always_allow_label"], "Always allow this step");
    let envelope = &item["action_envelope_json"];
    assert_eq!(envelope["exact_context_token"], "sha256:token");
    assert_eq!(envelope["exact_identity_kind"], "tool-target");
    // The review text is derived only from these, so an Always allow still
    // binds to the exact version.
    assert!(envelope.get("action_type").is_none());
    assert!(envelope.get("command").is_none());
}

#[test]
fn typed_text_in_a_secret_field_is_not_stored() {
    let mut filed = intent("browser_fill_form");
    filed["secret_kind"] = json!("password");
    let mut item = row(filed);
    name_call(
        &mut item,
        &arguments(json!({
            "text": "blue heron",
            "fields": [{"name": "Phrase", "value": "blue heron"}],
        })),
    );
    let input = &item["action_envelope_json"]["raw_payload_redacted"]["tool_input"];
    assert_eq!(input["text"], REMOVED);
    assert_eq!(input["fields"][0]["value"], REMOVED);
    assert_eq!(input["fields"][0]["name"], "Phrase");
    assert!(!Value::Object(item).to_string().contains("blue heron"));
}

#[test]
fn a_row_that_files_no_browser_call_is_unchanged() {
    for filed in [Value::Null, json!({}), json!({"mcp_server_name": "shell"})] {
        let mut item = row(filed);
        let before = item.clone();
        name_call(&mut item, &arguments(json!({"command": "ls"})));
        assert_eq!(item, before);
    }
}
