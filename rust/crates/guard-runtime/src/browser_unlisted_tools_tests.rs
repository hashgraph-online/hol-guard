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
        json!({"partial": false, "sampled": 4, "tools": [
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
    assert_eq!(
        listed(&connection),
        json!({"partial": true, "sampled": 4, "tools": []})
    );
}

#[test]
fn a_store_without_approvals_is_unavailable_not_a_clean_sample() {
    let connection = Connection::open_in_memory().unwrap();
    let context = BrowserContext {
        connection: &connection,
        now_ms: 0,
    };
    assert_eq!(answer(&context).status, 503);
}

#[test]
fn oversized_rows_are_not_copied_and_the_sample_is_partial() {
    let connection = store(&[("codex", call("playwright", "browser_zap"))]);
    connection
        .execute(
            "insert into approval_requests values ('large', 'codex', ?1, null, '2026-12-02')",
            ["x".repeat(MAX_ROW_BYTES as usize + 1)],
        )
        .unwrap();
    assert_eq!(
        listed(&connection),
        json!({"partial": true, "sampled": 2, "tools": [
            {"driver":"browser.playwright-mcp","tool":"browser_zap","asks":1}
        ]})
    );
}

#[test]
fn aggregate_budget_is_enforced_before_raw_rows_are_returned() {
    let connection = store(&[]);
    for i in 0..10 {
        connection
            .execute(
                "insert into approval_requests values (?1, 'codex', ?2, null, ?3)",
                params![format!("row-{i}"), "x".repeat(900_000), format!("{i:02}")],
            )
            .unwrap();
    }
    let mut query = connection.prepare(SAMPLE_SQL).unwrap();
    let mut rows = query
        .query(params![MAX_READ, MAX_ROW_BYTES, MAX_SAMPLE_BYTES])
        .unwrap();
    let mut copied = 0usize;
    let mut omitted = 0;
    while let Some(row) = rows.next().unwrap() {
        let admitted: bool = row.get(0).unwrap();
        let text: Option<String> = row.get(2).unwrap();
        if admitted {
            copied += text.unwrap().len();
        } else {
            assert!(text.is_none());
            assert!(row.get::<_, Option<String>>(1).unwrap().is_none());
            assert!(row.get::<_, Option<String>>(3).unwrap().is_none());
            omitted += 1;
        }
    }
    assert!(copied <= MAX_SAMPLE_BYTES as usize);
    assert!(omitted > 0);
}

#[test]
fn an_interrupted_sample_is_unavailable_not_a_clean_result() {
    let mut connection = store(&[("codex", call("playwright", "browser_zap"))]);
    connection.progress_handler(1, Some(|| true)).unwrap();
    assert!(counts(&connection).is_err());
    let context = BrowserContext {
        connection: &connection,
        now_ms: 0,
    };
    assert_eq!(answer(&context).status, 503);
}
