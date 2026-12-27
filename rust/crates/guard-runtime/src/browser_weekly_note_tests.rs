use super::*;

const START: i64 = 1_700_000_000;

fn guard_home() -> tempfile::TempDir {
    let home = tempfile::tempdir().expect("home");
    let path = home.path().join(crate::local_store_read::STORE_FILE_NAME);
    state::create_for_test(&Connection::open(path).expect("store"));
    home
}

fn did(connection: &Connection, held: i64, made_safe: i64) {
    did_in(connection, "hook", held, made_safe);
}

fn did_in(connection: &Connection, lane: &str, held: i64, made_safe: i64) {
    connection
        .execute(
            "insert into browser_route_answers (harness, driver, lane, session_key, answered, \
             held, made_safe, last_unix, version) values ('codex', 'playwright', ?4, \
             lower(hex(randomblob(8))), 10, ?1, ?2, ?3, '1.0.0')",
            params![held, made_safe, START, lane],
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
        // Turning the note on starts the week at the real time.
        let began = state::read::<Week>(connection, NAME).expect("state").began;
        now = now.max(began.expect("began").0);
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
    did(connection, 30, 0);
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
        json!({"seen": 1.5}),
        json!({"on": true, "seen": true}),
    ] {
        assert_eq!(post(wrong).status, 400);
    }
}

#[test]
fn a_note_that_arrived_since_stays_when_the_older_one_is_closed() {
    let home = guard_home();
    let store = browser_live::open(home.path()).expect("open");
    let connection = &store.connection;
    tick(connection, START).expect("start");
    for week in 1..=2 {
        did(connection, week, 0);
        tick(connection, START + week * WEEK_SECONDS).expect("week");
    }
    let seen = |ends: i64| {
        let body = json!({"seen": ends}).to_string();
        answer(home.path(), "POST", body.as_bytes()).body["note"].clone()
    };
    assert_eq!(seen(START + WEEK_SECONDS)["held"], json!(2));
    assert_eq!(seen(START + 2 * WEEK_SECONDS), Value::Null);
}

/// The hook was far ahead when the week began, so the relay's own week must not hide behind it.
#[test]
fn a_connection_counts_the_lane_that_saw_the_most_this_week() {
    let home = guard_home();
    let store = browser_live::open(home.path()).expect("open");
    let connection = &store.connection;
    did_in(connection, "hook", 50, 50);
    tick(connection, START).expect("start");
    did_in(connection, "hook", 1, 0);
    did_in(connection, "mcp", 4, 2);
    tick(connection, START + WEEK_SECONDS).expect("week");
    let note = note(home.path());
    assert_eq!((&note["held"], &note["made_safe"]), (&json!(4), &json!(2)));
}

#[test]
fn the_same_ask_later_is_another_one_and_the_other_route_adds_none() {
    let home = guard_home();
    let store = browser_live::open(home.path()).expect("open");
    let connection = &store.connection;
    let ask = |route: &str, at: i64| {
        connection
            .execute(
                "insert into browser_ask_ledger (session_key, harness, route, verb, \
                 call_digest, asked_unix) values ('s', 'codex', ?1, 'click', 'same', ?2)",
                params![route, at],
            )
            .expect("ask");
    };
    ask("hook", START);
    ask("mcp", START + 5);
    assert_eq!(super::asked(connection, START, 0).expect("count"), 1);
    ask("hook", START + 86_400);
    ask("mcp", START + 86_403);
    ask("mcp", START + 2 * 86_400);
    assert_eq!(super::asked(connection, START, 0).expect("count"), 3);
}

/// An ask in the second a week ends belongs to that week only. One written later in that second
/// belongs to the next.
#[test]
fn an_ask_is_counted_in_one_week() {
    let home = guard_home();
    let store = browser_live::open(home.path()).expect("open");
    let connection = &store.connection;
    let end = START + WEEK_SECONDS;
    tick(connection, START).expect("start");
    asked(connection, end);
    tick(connection, end).expect("week");
    assert_eq!(note(home.path())["asked"], 1);
    asked(connection, end);
    asked(connection, end);
    tick(connection, end + WEEK_SECONDS).expect("next week");
    assert_eq!(note(home.path())["asked"], 2);
}

#[test]
fn forgetting_removes_the_note_and_its_counts_and_keeps_the_choice() {
    let home = guard_home();
    let store = browser_live::open(home.path()).expect("open");
    let connection = &store.connection;
    tick(connection, START).expect("start");
    did(connection, 5, 5);
    tick(connection, START + WEEK_SECONDS).expect("week");
    forget(connection, START + WEEK_SECONDS + 9).expect("forget");
    let week: Week = state::read(connection, NAME).expect("state");
    assert_eq!((week.off, week.note), (false, None));
    assert_eq!(week.began.expect("began").0, START + WEEK_SECONDS + 9);
    answer(home.path(), "POST", br#"{"on": false}"#);
    forget(connection, START + WEEK_SECONDS + 10).expect("forget");
    assert!(state::read::<Week>(connection, NAME).expect("state").off);
}

/// The hourly tick and a click at the same moment: neither may undo the other.
#[test]
fn a_tick_and_a_click_at_once_both_stay() {
    let home = guard_home();
    let first = browser_live::open(home.path()).expect("open");
    tick(&first.connection, START).expect("start");
    did(&first.connection, 1, 0);
    let path = home.path().to_owned();
    let click = std::thread::spawn(move || answer(&path, "POST", br#"{"on": false}"#).status);
    tick(&first.connection, START + WEEK_SECONDS).expect("week");
    assert_eq!(click.join().expect("click"), 200);
    let week: Week = state::read(&first.connection, NAME).expect("state");
    assert!(week.off);
    assert_eq!(week.began.expect("began").0, START + WEEK_SECONDS);
    assert_eq!(note(home.path()), Value::Null);
}
