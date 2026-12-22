use super::*;

fn prompt(session: &str, text: &str) -> Value {
    json!({"session_id": session, "prompt": text})
}

fn allowed() -> Value {
    json!({"minimum_action": "allow"})
}

fn home() -> tempfile::TempDir {
    let home = tempfile::tempdir().expect("guard home");
    Connection::open(home.path().join(STORE_FILE_NAME)).expect("store");
    home
}

/// The line the card of a browser call in `session` would show.
fn line_for(home: &Path, harness: &str, session: &str) -> Option<String> {
    let payload = json!({"session_id": session});
    let mut intent = json!({"verb": "click"});
    file(
        home,
        harness,
        payload.as_object().expect("payload"),
        &mut intent,
    );
    let store = Connection::open(home.join(STORE_FILE_NAME)).expect("store");
    line_of(&store, &intent)
}

#[test]
fn a_browser_call_shows_the_request_of_its_own_session() {
    let home = home();
    for harness in HARNESSES {
        let session = format!("own-session-{harness}");
        let text = "Update the release notes page\nThen tell me when it is done.";
        note(harness, PROMPT_EVENT, &allowed(), &prompt(&session, text));
        assert_eq!(
            line_for(home.path(), harness, &session).as_deref(),
            Some("Update the release notes page"),
            "{harness}"
        );
        assert_eq!(line_for(home.path(), harness, "another-session"), None);
    }
}

#[test]
fn a_tool_that_passes_no_request_has_no_line() {
    let home = home();
    note(
        "gemini",
        PROMPT_EVENT,
        &allowed(),
        &prompt("s-gemini", "Open the page"),
    );
    assert_eq!(line_for(home.path(), "gemini", "s-gemini"), None);
    // Another event, and a prompt event without the text, name no request either.
    note(
        "codex",
        "PreToolUse",
        &allowed(),
        &prompt("s-event", "Open the page"),
    );
    note(
        "codex",
        PROMPT_EVENT,
        &allowed(),
        &json!({"session_id": "s-event"}),
    );
    assert_eq!(line_for(home.path(), "codex", "s-event"), None);
}

#[test]
fn a_newer_prompt_replaces_or_clears_the_older_one() {
    let home = home();
    let say = |text: &str, result: Value| {
        note("codex", PROMPT_EVENT, &result, &prompt("s-newer", text));
    };
    say("Open the first page", allowed());
    say("Open the second page", allowed());
    assert_eq!(
        line_for(home.path(), "codex", "s-newer").as_deref(),
        Some("Open the second page")
    );
    say("Open the third page", json!({"minimum_action": "review"}));
    assert_eq!(line_for(home.path(), "codex", "s-newer"), None);
}

#[test]
fn the_row_carries_only_a_reference() {
    let home = home();
    note(
        "codex",
        PROMPT_EVENT,
        &allowed(),
        &prompt("s-ref", "Book the meeting room"),
    );
    let payload = json!({"session_id": "s-ref"});
    let mut intent = json!({"verb": "click", REF_FIELD: "planted"});
    file(
        home.path(),
        "codex",
        payload.as_object().expect("payload"),
        &mut intent,
    );
    assert!(!intent.to_string().contains("meeting"));
    let reference = intent[REF_FIELD].as_str().expect("reference");
    assert_eq!(reference.len(), 32);
    // A home without a store files nothing and creates no store.
    let bare = tempfile::tempdir().expect("bare home");
    file(
        bare.path(),
        "codex",
        payload.as_object().expect("payload"),
        &mut intent,
    );
    assert!(intent.get(REF_FIELD).is_none());
    assert!(!bare.path().join(STORE_FILE_NAME).exists());
}

#[test]
fn an_expired_line_is_not_shown_and_is_removed() {
    let home = home();
    let store = Connection::open(home.path().join(STORE_FILE_NAME)).expect("store");
    let reference = super::store(home.path(), "Old request").expect("stored");
    let intent = json!({REF_FIELD: reference});
    assert_eq!(line_of(&store, &intent).as_deref(), Some("Old request"));
    store
        .execute(
            "update guard_browser_user_requests set expires_unix = 1",
            [],
        )
        .expect("aged");
    assert_eq!(line_of(&store, &intent), None);
    super::store(home.path(), "New request").expect("stored");
    let kept: i64 = store
        .query_row(
            "select count(*) from guard_browser_user_requests",
            [],
            |row| row.get(0),
        )
        .expect("count");
    assert_eq!(kept, 1);
}

#[test]
fn what_an_agent_tool_adds_is_not_the_persons_request() {
    assert_eq!(
        shown_line("<context>\nfile list\n</context>\n\nFix the footer").as_deref(),
        Some("Fix the footer")
    );
    assert_eq!(shown_line("<notice>the job ended</notice>"), None);
    assert_eq!(shown_line("<notice>the job ended"), None);
    assert_eq!(shown_line(" \n\t\n"), None);
    assert_eq!(
        shown_line("<- go back one page").as_deref(),
        Some("<- go back one page")
    );
}

#[test]
fn a_named_secret_is_hidden_and_plain_words_stay() {
    for (text, value) in [
        ("Sign in, the password is bluebird now", "bluebird"),
        ("Use pin 4821 on the form", "4821"),
        ("code: 118204", "118204"),
    ] {
        let shown = shown_line(text).expect("line");
        assert!(!shown.contains(value), "{shown}");
        assert_eq!(shown.matches(MASK).count(), 1, "{shown}");
        assert!(!shown.contains("[redacted]"), "{shown}");
    }
    for text in ["Fix the checkout page", "Review the code on the help page"] {
        assert_eq!(shown_line(text).as_deref(), Some(text));
    }
    // The shared masks hide the word after "password" even when it is no value.
    assert_eq!(
        shown_line("Fix the password reset page"),
        Some(format!("Fix the {MASK} page"))
    );
}

#[test]
fn a_quoted_tabbed_or_assigned_secret_is_hidden_whole() {
    for (text, shown) in [
        (
            "Use password is \"blue bird\" to sign in",
            "Use [hidden] to sign in",
        ),
        (
            "Sign in with pin \u{201c}blue green bird\u{201d} now",
            "Sign in with pin [hidden] now",
        ),
        ("The password is 'don't tell bird'.", "The [hidden]"),
        ("The pin is 'blue bird", "The pin is [hidden]"),
        ("Use pin \"code blue bird\" now", "Use pin [hidden] now"),
        ("Use PIN=4821 to sign in", "Use PIN=[hidden] to sign in"),
        ("Use pin:\"blue bird\" here", "Use pin:[hidden] here"),
    ] {
        assert_eq!(shown_line(text).as_deref(), Some(shown), "{text}");
    }
    for text in ["Use password\tbluebird", "Use pwd=bluebird to sign in"] {
        let shown = shown_line(text).expect("line");
        assert!(!shown.contains("bluebird"), "{shown}");
    }
}

#[test]
fn a_long_request_is_masked_before_it_is_cut() {
    let long = format!("{} password is bluebird", "word ".repeat(27).trim_end());
    let shown = shown_line(&long).expect("line");
    assert!(shown.chars().count() <= MAX_CHARS);
    assert!(shown.ends_with('…'));
    assert!(!shown.contains("blue"));
    // A prompt cut inside a multi-byte character is still read.
    assert!(shown_line(&"é".repeat(MAX_READ_BYTES)).is_some());
}
