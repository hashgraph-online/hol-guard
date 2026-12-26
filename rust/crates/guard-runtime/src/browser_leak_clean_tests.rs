use super::*;

fn event(value: Value) -> Map<String, Value> {
    value.as_object().unwrap().clone()
}

fn is_started(harness: &str, id: &str) -> bool {
    let key = hook::session_key(harness, &json!({ "session_id": id })).unwrap();
    with_session(&key, |session| session.clean.started())
}

#[test]
fn only_a_session_guard_saw_begin_counts() {
    for (id, source) in [
        ("clean-resumed", "resume"),
        ("clean-compacted", "compact"),
        ("clean-cleared", "clear"),
    ] {
        let payload = event(json!({"session_id": id, "source": source}));
        on_lifecycle_event("codex", "SessionStart", &payload);
        assert!(!is_started("codex", id), "{source}");
    }
    let unnamed = event(json!({"session_id": "clean-unnamed"}));
    on_lifecycle_event("codex", "SessionStart", &unnamed);
    assert!(!is_started("codex", "clean-unnamed"));
    let new = event(json!({"session_id": "clean-new", "source": "startup"}));
    on_lifecycle_event("codex", "SessionStart", &new);
    assert!(is_started("codex", "clean-new"));
    started("claude-code", "clean-warm");
    assert!(is_started("claude-code", "clean-warm"));
}

#[test]
fn what_ended_stays_ended_when_the_session_starts_again() {
    let mut clean = CleanState::default();
    clean.start();
    assert!(clean.holds_on("shop.test"));
    clean.end();
    clean.start();
    assert!(!clean.holds_on("shop.test"));
}

#[test]
fn a_saved_sign_in_leaves_only_its_own_site() {
    let mut clean = CleanState::default();
    clean.signed_in("shop.test");
    assert!(clean.holds_on("shop.test"));
    assert!(!clean.holds_on("other.test"));
    clean.signed_in("other.test");
    assert!(!clean.holds_on("shop.test") && !clean.holds_on("other.test"));
}

#[test]
fn a_file_with_secrets_ends_it_and_an_ordinary_one_does_not() {
    let read = |input: Value| reads_a_secret(&json!({"cwd": "/work/shop", "tool_input": input}));
    assert!(read(json!({"file_path": "/work/shop/.env"})));
    assert!(read(json!({"command": "cat ./.env | head"})));
    assert!(read(json!({"command": "x ".repeat(MAX_COMMAND)})));
    assert!(!read(json!({"file_path": "/work/shop/README.md"})));
    assert!(!read(json!({"command": "cargo test --lib"})));
}

#[test]
fn a_command_that_spells_a_secret_file_another_way_ends_it_too() {
    let read = |command: &str| {
        reads_a_secret(&json!({"cwd": "/work/shop", "tool_input": {"command": command}}))
    };
    for command in [
        r#"cat ".e"nv"#,
        r"cat .e\nv",
        "cat '.e''nv'",
        "cat .en*",
        "cat .e?v",
        "cat .[e]nv",
        "cat {.e,x}nv",
        r"cat $'\x2eenv'",
        r#"sh -c "cat .env""#,
    ] {
        assert!(read(command), "{command}");
    }
    for command in [
        r#"grep -rn "price.*[0-9]" src"#,
        "find src -name '*.rs' -exec wc -l {} ;",
        "{ cat README.md; }",
        r#"git commit -m "Say what's new""#,
    ] {
        assert!(!read(command), "{command}");
    }
}

#[test]
fn a_session_that_goes_on_after_a_restart_is_no_longer_clean() {
    let holds = |harness: &str, id: &str| {
        let key = hook::session_key(harness, &json!({ "session_id": id })).unwrap();
        with_session(&key, |session| session.clean.holds_on("shop.test"))
    };
    for (id, name, source) in [
        ("clean-then-resumed", "SessionStart", "resume"),
        ("clean-then-compacted", "SessionStart", "compact"),
        ("clean-then-cleared", "session_start", "clear"),
        ("clean-then-shortened", "PostCompaction", "auto"),
    ] {
        started("codex", id);
        assert!(holds("codex", id));
        on_lifecycle_event(
            "codex",
            name,
            &event(json!({"session_id": id, "source": source})),
        );
        assert!(!holds("codex", id), "{name} {source}");
    }
    started("claude-code", "clean-then-warm");
    went_on("claude-code", "clean-then-warm");
    assert!(!holds("claude-code", "clean-then-warm"));
}

#[test]
fn a_fetched_page_of_the_network_ends_it_and_other_pages_do_not() {
    for (number, page, holds) in [
        (0, "https://docs.example.com/plan", true),
        (1, "http://localhost:5173/items", true),
        (2, "https://wiki.example-company.com/plan", false),
    ] {
        let id = format!("clean-fetch-{number}");
        started("claude-code", &id);
        crate::browser_leak::feed::sources_tests::told(
            "claude-code",
            "PostToolUse",
            &id,
            json!({
                "tool_name": "WebFetch", "tool_input": { "url": page, "prompt": "read" },
                "tool_response": { "result": "The plan for the spring" },
            }),
        );
        let key = hook::session_key("claude-code", &json!({ "session_id": id })).unwrap();
        let still = with_session(&key, |session| session.clean.holds_on("other.test"));
        assert_eq!(still, holds, "{page}");
    }
}

/// One answered call of a throw-away browser, and whether an ordinary step elsewhere stays quiet.
fn quiet_after(id: &str, answer: Value) -> bool {
    // The relay's calls carry a name of their own.
    let key = crate::browser_grant_scope::session_ref_digest(Some(id)).unwrap();
    with_session(&key, |session| session.clean.start());
    let mut fields = json!({
        "server": "playwright", "tool": "browser_snapshot", "arguments": {},
        "page": "https://shop.example-store.com/lamps", "text": "Lamps for every room",
        "picture": false, "clean": true, "throwaway": true,
    });
    let object = fields.as_object_mut().unwrap();
    object.extend(answer.as_object().unwrap().clone());
    let request = json!({ "guard_home": "", "session": id, "step": { "answer": fields } });
    let request = serde_json::from_value(request).unwrap();
    crate::browser_leak::relay::answer(&request).unwrap();
    with_session(&key, |session| {
        session.clean.started() && session.clean.holds_on("example-other.com")
    })
}

#[test]
fn every_private_read_in_the_browser_ends_it() {
    assert!(quiet_after("clean-public", json!({})));
    for (id, answer) in [
        ("clean-own-browser", json!({ "throwaway": false })),
        ("clean-cookie", json!({ "tool": "browser_cookie_list" })),
        (
            "clean-storage",
            json!({ "tool": "browser_localstorage_get" }),
        ),
        (
            "clean-saved-password",
            json!({ "signed_in": "example-store.com" }),
        ),
    ] {
        assert!(!quiet_after(id, answer), "{id}");
    }
}

#[test]
fn a_page_load_guard_decided_is_not_something_the_agent_read() {
    // A click that moves the page makes the protocol relay decide the load on its own.
    let load = |more: Value| {
        let mut answer = json!({ "tool": "browser_navigate", "text": "", "throwaway": false });
        let fields = answer.as_object_mut().unwrap();
        fields.extend(more.as_object().unwrap().clone());
        answer
    };
    assert!(quiet_after("clean-load", load(json!({ "load": true }))));
    // The same record without Guard's own mark is an answer of a browser Guard did not start.
    assert!(!quiet_after("clean-no-load", load(json!({}))));
    assert!(!quiet_after(
        "clean-load-cookies",
        load(json!({ "load": true, "tool": "browser_cookie_list" }))
    ));
}

#[test]
fn an_ordinary_file_keeps_it_and_its_text_still_may_not_leave() {
    use crate::browser_leak::feed::sources_tests::told;
    let id = "clean-workspace";
    let line = "Marisol Quennevale owes 4821.77 on ledger QX-77315-LMN";
    started("claude-code", id);
    let read = |path: &str| {
        told(
            "claude-code",
            "PostToolUse",
            id,
            json!({
                "cwd": "/work/shop", "tool_name": "Read", "tool_input": { "file_path": path },
                "tool_response": line,
            }),
        );
    };
    let key = hook::session_key("claude-code", &json!({ "session_id": id })).unwrap();
    let holds = || with_session(&key, |session| session.clean.holds_on("example-other.com"));
    read("/work/shop/notes.md");
    assert!(holds());
    let typed = with_session(&key, |session| {
        session
            .leaks
            .check_text(line, "https://www.example-other.com/search")
    });
    assert!(typed.is_some(), "text of the workspace typed on a new site");
    read("/work/shop/.env");
    assert!(!holds());
}

/// Cursor names no server. Its hook reads the relay's own name from the command that starts it, so
/// a relayed browser stays with the relay, and any other browser ends the state as before.
#[test]
fn a_relayed_browser_of_cursors_is_left_to_the_relay() {
    use crate::browser_leak::feed::sources_tests::told;
    const WRAPPER: &str = "/opt/guard/hol-guard-runtime mcp-relay /opt/guard/python -m cli guard \
        cursor-mcp-proxy --server-name Playwright --transport stdio --command npx \
        --arg=@playwright/mcp@latest --arg=--isolated";
    let still = |id: &str, command: &str, relays: &str| {
        let key = hook::session_key("cursor", &json!({ "conversation_id": id })).unwrap();
        with_session(&key, |session| {
            session.clean.start();
            session.clean.relayed(relays);
        });
        let call = json!({
            "hook_event_name": "beforeMCPExecution", "tool_name": "browser_snapshot",
            "tool_input": {}, "command": command,
        });
        told("cursor", "PreToolUse", id, call);
        let answer = json!({ "content": [{ "type": "text", "text": "Lamps for every room" }] });
        let answer = json!({
            "tool_name": "browser_snapshot", "tool_input": {}, "result_json": answer.to_string(),
        });
        told("cursor", "afterMCPExecution", id, answer);
        with_session(&key, |session| session.clean.holds_on("example-other.com"))
    };
    assert!(still("clean-cursor-relayed", WRAPPER, "playwright"));
    // The relay reported another server, so nobody watches this one.
    assert!(!still("clean-cursor-other", WRAPPER, "chrome-devtools"));
    let direct = "npx @playwright/mcp@latest --isolated";
    assert!(!still("clean-cursor-direct", direct, "playwright"));
    assert!(!still("clean-cursor-package", direct, "@playwright/mcp"));
}
