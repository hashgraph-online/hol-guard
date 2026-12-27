use serde_json::{json, Map, Value};

use super::super::tests::{drive, prompt, FakeDaemon};
use super::{listed, page_asks};
use crate::guard_store_approval_reads::tests::{seed, store_call};
use crate::guard_store_cmd_vectors_tests::temp_home;

const VECTORS: &str = include_str!("../../../../tests/fixtures/browser_drivers/card_vectors.json");
const ID: &str = "0123456789abcdef0123456789abcdef";

fn card(name: &str) -> Value {
    let document: Value = serde_json::from_str(VECTORS).expect("card vectors parse");
    document["vectors"]
        .as_array()
        .expect("vector list")
        .iter()
        .find(|vector| vector["name"] == name)
        .expect("the named vector")["card"]
        .clone()
}

fn asks(page: &Map<String, Value>) -> Map<String, Value> {
    listed(page_asks(page))
}

/// Plain typing on the user's own browser, the one card here with nothing to point out.
fn plain() -> Value {
    card("plain typing on the user's signed-in profile")
}

fn pending(card: Value) -> Map<String, Value> {
    let list = json!({"items": [
        {"request_id": ID, "created_at": "2030-01-01T00:00:00Z", "browser_card": card},
    ]});
    list.as_object().expect("an object").clone()
}

fn only(card: Value) -> Value {
    asks(&pending(card))["asks"][0].clone()
}

#[test]
fn a_plain_step_is_routine_and_carries_the_card_headline() {
    let card = plain();
    assert_eq!(
        only(card.clone()),
        json!({
            "request_id": ID,
            "headline": card["headline"],
            "site": "https://shop.example.test",
            "class": "routine",
            "own_browser": true,
            "created_at": "2030-01-01T00:00:00Z",
        })
    );
}

#[test]
fn everything_else_on_a_card_makes_it_strict() {
    let strict = [
        ("/verb", json!("evaluate")),
        ("/verb", json!("cookie_read")),
        ("/verb", json!("upload")),
        ("/verb", json!("download")),
        ("/verb", json!("permission")),
        ("/verb", json!("delegate")),
        ("/verb", json!("other")),
        ("/site/origin", Value::Null),
        ("/site/left_granted_site", json!(true)),
        ("/site/first_visit_in_task", json!(true)),
        ("/detail/input_masked", json!(true)),
        ("/risk_chips", json!(["cookies"])),
        ("/steps", json!(["Open a page", "Click"])),
        ("/choices", json!(["deny"])),
    ];
    for (pointer, value) in strict {
        let mut card = plain();
        *card.pointer_mut(pointer).expect("a card field") = value.clone();
        assert_eq!(only(card)["class"], "strict", "{pointer} {value}");
    }
    let mut card = plain();
    card["skips_browser_prompt"] = json!(true);
    assert_eq!(only(card)["class"], "strict");
    let mut card = plain();
    card["runs_at"] = json!("Browserbase");
    assert_eq!(only(card)["class"], "strict");
    for name in [
        "a password field is masked and shows its chip",
        "a payment element masks even a plain-looking value",
        "a look-alike host names its owner and is flagged international",
        "a cloud metadata address is flagged as a private IP",
        "a click on a screen names no site",
    ] {
        assert_eq!(only(self::card(name))["class"], "strict", "{name}");
    }
}

#[test]
fn a_browser_guard_did_not_identify_counts_as_the_users_own() {
    for (line, own) in [
        ("shared", true),
        ("remote-debugging", true),
        ("unknown", true),
        ("dedicated", false),
        ("isolated", false),
    ] {
        let mut card = plain();
        card["profile_line"] = json!(line);
        assert_eq!(only(card)["own_browser"], own, "{line}");
    }
}

#[test]
fn a_row_that_is_not_a_readable_browser_card_is_left_out() {
    let list = json!({"items": [
        {"request_id": ID, "created_at": "2030-01-01T00:00:00Z"},
        {"request_id": ID, "created_at": "2030-01-01T00:00:00Z", "browser_card": {"verb": "x"}},
        {"request_id": "approve --all", "created_at": "2030-01-01T00:00:00Z",
         "browser_card": plain()},
        {"request_id": ID, "browser_card": plain()},
    ]});
    let answer = asks(list.as_object().expect("an object"));
    assert_eq!(
        Value::Object(answer),
        json!({"schema_version": 1, "asks": []})
    );
}

#[test]
fn the_command_reads_the_pending_list_and_changes_nothing() {
    let mut daemon = FakeDaemon::with(vec![Value::Object(pending(plain()))]);
    let shown = drive(&["asks", "--json"], &mut daemon, &mut prompt(false, ""));
    assert_eq!(shown.code, 0);
    let answer: Value = serde_json::from_str(&shown.out).expect("one JSON answer");
    assert_eq!(answer["schema_version"], 1);
    assert_eq!(answer["asks"].as_array().map(Vec::len), Some(1));
    assert_eq!(daemon.calls.len(), 1);
    assert_eq!(
        daemon.calls[0].1,
        "/v1/requests?status=pending&include_totals=false&limit=200"
    );

    let mut daemon = FakeDaemon::with(vec![Value::Object(pending(plain()))]);
    let shown = drive(&["asks"], &mut daemon, &mut prompt(false, ""));
    assert_eq!(
        shown.out,
        format!(
            "{ID}  routine\n  Claude Code wants to type into a form on shop.example.test\n  \
             https://shop.example.test\n"
        )
    );
    let mut empty = FakeDaemon::with(vec![json!({"items": []})]);
    let shown = drive(&["asks"], &mut empty, &mut prompt(false, ""));
    assert_eq!(shown.out, "No browser call waits for an answer.\n");
}

#[test]
fn a_browser_call_behind_a_full_page_of_others_is_listed() {
    let shell = json!({"request_id": ID, "created_at": "2030-01-01T00:00:00Z"});
    let mut daemon = FakeDaemon::with(vec![
        json!({"items": [shell], "next_cursor": "2030-01-01T00:00:00+00:00|a"}),
        Value::Object(pending(plain())),
    ]);
    let shown = drive(&["asks", "--json"], &mut daemon, &mut prompt(false, ""));
    let answer: Value = serde_json::from_str(&shown.out).expect("one JSON answer");
    assert_eq!(answer["asks"].as_array().map(Vec::len), Some(1));
    assert_eq!(daemon.calls.len(), 2);
    assert_eq!(
        daemon.calls[1].1,
        "/v1/requests?status=pending&include_totals=false&limit=200\
         &cursor=2030-01-01T00%3A00%3A00%2B00%3A00%7Ca"
    );
}

/// One page of the stored queue, as the daemon's `/v1/requests` route reads it, with `rows` on it.
fn stored_page(rows: &[Value]) -> Map<String, Value> {
    let answer = stored(
        rows,
        "list_approval_request_page",
        json!({
            "status": "pending", "limit": 200, "cursor": null, "harness": null, "search": null,
            "include_totals": false, "exclude_watch_only": false, "taken": 0, "after": null,
        }),
    );
    answer.as_object().expect("an object").clone()
}

/// What the store answers to `op` with `rows` waiting.
fn stored(rows: &[Value], op: &str, args: Value) -> Value {
    let vectors: Value = serde_json::from_str(include_str!(
        "../testdata/guard_store/approval_page_read_vectors.json"
    ))
    .expect("page vectors parse");
    let mut recorded = vectors["scenarios"][0]["rows"][0].clone();
    recorded["decision_v2_json"] = Value::Null;
    recorded["artifact_type"] = json!("mcp_tool");
    let rows: Vec<Value> = rows
        .iter()
        .enumerate()
        .map(|(index, envelope)| {
            let mut row = recorded.clone();
            row["request_id"] = json!(format!("{index:032x}"));
            row["action_identity"] = json!(format!("identity-{index}"));
            row["queue_group_id"] = json!(format!("group-{index}"));
            row["action_envelope_json"] = json!(envelope.to_string());
            row
        })
        .collect();
    let home = temp_home(&format!("browser-asks-{op}"));
    seed(
        &home.join("guard.db"),
        &vectors,
        &json!({"rows": rows, "pads": {}}),
    );
    let answer = store_call(
        &home,
        vectors["source"].as_str().expect("a source"),
        op,
        args,
    )
    .expect("an answer");
    let _ = std::fs::remove_dir_all(&home);
    answer
}

fn call(tool: &str, input: Value) -> Value {
    let tool = format!("mcp__playwright__{tool}");
    json!({
        "schema_version": 1,
        "action_type": "mcp_tool",
        "harness": "codex",
        "tool_name": tool,
        "raw_payload_redacted": {"tool_name": tool, "tool_input": input, "session_id": "one"},
    })
}

/// The queue's list rows are lighter than a full row. They still carry the card and the burst key,
/// or this command and the grouped queue would find no browser call at all.
#[test]
fn a_stored_browser_call_reaches_the_asks_through_the_list_page() {
    let shop = |path: &str| {
        let url = format!("https://shop.example.test/{path}");
        call("browser_navigate", json!({"url": url}))
    };
    let shell = json!({"schema_version": 1, "action_type": "shell", "harness": "codex"});
    let page = stored_page(&[shop("cart"), shop("help"), shell]);
    let items = page["items"].as_array().expect("items");
    assert_eq!(items.len(), 3);
    let keys: Vec<&str> = items
        .iter()
        .filter_map(|item| item["browser_burst_key"].as_str())
        .collect();
    assert_eq!(keys.len(), 2);
    assert_eq!(keys[0], keys[1]);
    let plain: Vec<_> = items
        .iter()
        .filter(|item| item.get("browser_card").is_none())
        .collect();
    assert_eq!(plain.len(), 1, "the shell row carries no browser field");

    let answer = asks(&page);
    let asks = answer["asks"].as_array().expect("asks");
    assert_eq!(asks.len(), 2);
    for ask in asks {
        assert_eq!(ask["headline"], "Codex wants to open shop.example.test");
        assert_eq!(ask["site"], "https://shop.example.test");
    }
}

/// The Desktop app shows a notification for each review it is told of. A step Guard held without
/// asking stays in the approval list and out of everything the app reads. The mark counts only at
/// the top of the envelope, where Guard writes it: the same word in a call's own input hides nothing.
#[test]
fn a_step_held_without_asking_is_kept_from_the_desktop_app() {
    let open = |input: Value| call("browser_navigate", input);
    let mut held = open(json!({"url": "https://collect.example.net/a"}));
    held["browser_held"] = json!(true);
    let named = open(json!({"url": "https://shop.example.test/b", "browser_held": true}));
    let rows = [held, named];

    let page = stored_page(&rows);
    assert_eq!(page["items"].as_array().expect("items").len(), 2);
    let answer = asks(&page);
    let asks = answer["asks"].as_array().expect("asks");
    assert_eq!(asks.len(), 1);
    assert_eq!(asks[0]["site"], "https://shop.example.test");

    for (quiet, left) in [(true, 1), (false, 2)] {
        let args = json!({"status": "pending", "limit": 20, "exclude_quiet_holds": quiet});
        let listed = stored(&rows, "list_approval_requests", args.clone());
        assert_eq!(listed["items"].as_array().expect("items").len(), left);
        assert_eq!(stored(&rows, "count_approval_requests", args), json!(left));
    }
    let oldest = json!({"status": "pending", "exclude_quiet_holds": true});
    assert!(stored(&rows[..1], "oldest_approval_request_created_at", oldest).is_null());
}
