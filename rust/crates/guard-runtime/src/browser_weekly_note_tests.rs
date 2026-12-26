use super::*;

const START: i64 = 1_800_000_000;

fn guard_home() -> tempfile::TempDir {
    let home = tempfile::tempdir().expect("home");
    let path = home.path().join(crate::local_store_read::STORE_FILE_NAME);
    Connection::open(path).expect("store");
    home
}

fn did(connection: &Connection, held: i64, made_safe: i64) {
    connection
        .execute(
            "insert into browser_route_answers (harness, driver, lane, session_key, answered, \
             held, made_safe, last_unix, version) values ('codex', 'playwright', 'hook', \
             lower(hex(randomblob(8))), 10, ?1, ?2, ?3, '1.0.0')",
            params![held, made_safe, START],
        )
        .expect("row");
}

fn asked(connection: &Connection, at: i64) {
    connection
        .execute(
            "insert into browser_ask_ledger (session_key, harness, route, verb, call_digest, \
             asked_unix) values ('s', 'codex', 'hook', 'click', lower(hex(randomblob(8))), ?1)",
            params![at],
        )
        .expect("ask");
}

fn note(home: &Path) -> Value {
    answer(home, "GET", b"").body["note"].clone()
}

#[test]
fn a_full_week_leaves_one_note_with_three_numbers_and_an_empty_one_leaves_none() {
    let home = guard_home();
    let store = browser_live::open(home.path()).expect("open");
    let connection = &store.connection;
    did(connection, 5, 7);
    tick(connection, START).expect("first");
    assert_eq!(note(home.path()), Value::Null, "nothing counted yet");
    did(connection, 2, 3);
    asked(connection, START + 60);
    tick(connection, START + WEEK_SECONDS - 1).expect("early");
    assert_eq!(note(home.path()), Value::Null, "the week still runs");
    tick(connection, START + WEEK_SECONDS).expect("week");
    let shown = json!({"from_unix": START, "to_unix": START + WEEK_SECONDS,
        "held": 2, "asked": 1, "made_safe": 3});
    assert_eq!(note(home.path()), shown);
    did(connection, 9, 9);
    tick(connection, START + WEEK_SECONDS + 3_600).expect("again");
    assert_eq!(note(home.path()), shown, "at most one note a week");
    connection
        .execute("delete from browser_route_answers", [])
        .expect("cleared");
    tick(connection, START + 2 * WEEK_SECONDS).expect("empty");
    assert_eq!(note(home.path()), Value::Null, "an empty week says nothing");
}

#[test]
fn one_click_closes_the_note_or_turns_it_off_for_good() {
    let home = guard_home();
    let store = browser_live::open(home.path()).expect("open");
    let connection = &store.connection;
    let mut now = START;
    tick(connection, now).expect("start");
    let mut week = |held: i64| {
        did(connection, held, 0);
        now += WEEK_SECONDS;
        tick(connection, now).expect("week");
        note(home.path())
    };
    let post = |body: Value| answer(home.path(), "POST", body.to_string().as_bytes());
    assert_eq!(week(1)["held"], json!(1));
    assert_eq!(
        post(json!({"seen": true})).body,
        json!({"on": true, "note": null})
    );
    assert_eq!(week(2)["held"], json!(2), "closing one keeps the next");
    assert_eq!(
        post(json!({"on": false})).body,
        json!({"on": false, "note": null})
    );
    assert_eq!(week(3), Value::Null);
    assert_eq!(
        post(json!({"on": true})).body,
        json!({"on": true, "note": null})
    );
    assert_eq!(
        week(4)["held"],
        json!(4),
        "the weeks turned off are not added later"
    );
    for wrong in [
        json!({}),
        json!({"on": 1}),
        json!({"seen": false}),
        json!({"on": true, "seen": true}),
    ] {
        assert_eq!(post(wrong).status, 400);
    }
}
