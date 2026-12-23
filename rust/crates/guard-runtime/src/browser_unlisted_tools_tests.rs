use super::*;

fn store(rows: &[(&str, Value)]) -> Connection {
    let connection = Connection::open_in_memory().unwrap();
    connection
        .execute_batch(
            "create table approval_requests (request_id text primary key, harness text,
             action_envelope_json text, browser_intent_json text, created_at text)",
        )
        .unwrap();
    for (index, (harness, envelope)) in rows.iter().enumerate() {
        connection
            .execute(
                "insert into approval_requests values (?1, ?2, ?3, null, ?4)",
                params![
                    format!("request-{index}"),
                    harness,
                    envelope.to_string(),
                    format!("2026-12-01T00:00:{index:02}Z")
                ],
            )
            .unwrap();
    }
    connection
}

fn call(server: &str, tool: &str) -> Value {
    json!({
        "action_type": "mcp_tool",
        "mcp_server": server,
        "mcp_tool": tool,
        "tool_name": format!("mcp__{server}__{tool}"),
        "tool_input": {"url": "https://private.example.test/account", "text": "typed words"},
    })
}

fn listed(connection: &Connection) -> Value {
    let context = BrowserContext {
        connection,
        now_ms: 0,
    };
    let answer = answer(&context);
    assert_eq!(answer.status, 200);
    answer.body
}

#[test]
fn tools_a_shipped_profile_does_not_list_are_counted_most_asked_first() {
    let connection = store(&[
        ("codex", call("playwright", "browser_new_idea")),
        ("claude-code", call("playwright", "browser_zap")),
        ("codex", call("playwright", "browser_zap")),
        ("codex", call("playwright", "browser_navigate")),
    ]);
    assert_eq!(
        listed(&connection),
        json!({"tools": [
            {"driver": "browser.playwright-mcp", "tool": "browser_zap", "asks": 2},
            {"driver": "browser.playwright-mcp", "tool": "browser_new_idea", "asks": 1},
        ]})
    );
}

#[test]
fn a_private_server_and_an_odd_name_are_never_listed() {
    let connection = store(&[
        ("codex", call("company-internal", "browser_zap")),
        (
            "codex",
            call("playwright", "open https://private.example.test"),
        ),
        (
            "codex",
            json!({"action_type": "shell_command", "command": "ls"}),
        ),
        ("codex", json!("not an object")),
    ]);
    assert_eq!(listed(&connection), json!({"tools": []}));
}

#[test]
fn a_store_without_approvals_lists_nothing() {
    let connection = Connection::open_in_memory().unwrap();
    assert_eq!(listed(&connection), json!({"tools": []}));
}
