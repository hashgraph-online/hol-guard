use rusqlite::Connection;
use serde_json::{json, Value};

use super::*;
use crate::browser_routes::GRANT_SOURCE;

const NOW: i64 = 1_800_000_000;

fn store() -> Connection {
    let store = Connection::open_in_memory().expect("store");
    browser_live::prepare(&store).expect("tables");
    store
        .execute_batch(
            "create table policy_decisions (decision_id integer primary key, harness text,
               scope text, artifact_id text, action text, source text, expires_at text,
               updated_at text)",
        )
        .expect("policy table");
    for session in ["s", "t"] {
        store
            .execute(
                "insert into browser_live_sessions values (?1, 'codex', 'mcp', 'throwaway', ?2, ?2)",
                rusqlite::params![session, NOW],
            )
            .expect("session");
        store
            .execute(
                "insert into browser_live_sites values (?1, 'https://a.example.com', ?2)",
                rusqlite::params![session, NOW],
            )
            .expect("site");
        for access in ["site", "read"] {
            grant(
                &store,
                &format!("browser-grant:v2:driver:session:{session}:{access}:d"),
            );
        }
    }
    grant(&store, "browser-grant:v2:driver:always:d");
    store
}

fn grant(store: &Connection, selector: &str) {
    store
        .execute(
            "insert into policy_decisions (harness, scope, artifact_id, action, source) \
             values ('codex', 'artifact', ?1, 'allow', ?2)",
            [selector, GRANT_SOURCE],
        )
        .expect("grant");
}

fn send(store: &Connection, method: &str, path: &str, body: Value) -> Step {
    assert!(owns(method, path));
    let context = BrowserContext {
        connection: store,
        now_ms: NOW as u64 * 1_000,
    };
    answer(&context, path, body.to_string().as_bytes())
}

fn control(store: &Connection, body: Value) -> Step {
    send(store, "POST", CONTROL, body)
}

fn done(step: Step) -> RouteAnswer {
    match step {
        Step::Done(answer) => answer,
        other => panic!("not an answer: {other:?}"),
    }
}

fn states(store: &Connection) -> Vec<(String, String)> {
    let answer = done(send(store, "GET", LIVE, Value::Null));
    assert_eq!(answer.status, 200);
    let mut states: Vec<_> = answer.body["sessions"]
        .as_array()
        .expect("sessions")
        .iter()
        .map(|row| {
            let field = |name: &str| row[name].as_str().expect("text").to_owned();
            (field("session"), field("state"))
        })
        .collect();
    states.sort();
    states
}

fn pairs(expected: [(&str, &str); 2]) -> Vec<(String, String)> {
    expected
        .map(|(session, state)| (session.to_owned(), state.to_owned()))
        .to_vec()
}

#[test]
fn a_pause_and_a_continue_change_only_the_named_session() {
    let store = store();
    let paused = done(control(&store, json!({"action": "pause", "session": "s"})));
    assert_eq!(paused.body, json!({"state": "paused"}));
    assert_eq!(states(&store), pairs([("s", "paused"), ("t", "running")]));
    let running = done(control(
        &store,
        json!({"action": "continue", "session": "s"}),
    ));
    assert_eq!(running.body, json!({"state": "running"}));
    assert_eq!(states(&store), pairs([("s", "running"), ("t", "running")]));
}

#[test]
fn a_stop_names_every_grant_of_that_session_and_no_other() {
    let store = store();
    let Step::Stopped(stop) = control(&store, json!({"action": "stop", "session": "s"})) else {
        panic!("not a stop");
    };
    assert_eq!(stop.sessions, 1);
    assert_eq!(stop.grants.len(), 2);
    assert!(stop
        .grants
        .iter()
        .all(|grant| grant.artifact_id.contains(":session:s:")));
    assert_eq!(states(&store), pairs([("s", "stopped"), ("t", "running")]));
    let refused = done(control(
        &store,
        json!({"action": "continue", "session": "s"}),
    ));
    assert_eq!(refused.status, 409);
    assert_eq!(refused.body, json!({"error": SESSION_STOPPED}));
    let sites: i64 = store
        .query_row("select count(*) from browser_live_sites", [], |row| {
            row.get(0)
        })
        .expect("sites");
    assert_eq!(sites, 1);
}

#[test]
fn stop_all_stops_each_session_and_marks_relays_no_call_has_named() {
    let store = store();
    let Step::Stopped(stop) = control(&store, json!({"action": "stop", "all": true})) else {
        panic!("not a stop");
    };
    assert_eq!((stop.sessions, stop.grants.len()), (2, 4));
    assert_eq!(states(&store), pairs([("s", "stopped"), ("t", "stopped")]));
    assert_eq!(control::stops_of_all(&store).expect("marker"), 1);
    // A second stop finds nothing left to stop.
    let Step::Stopped(again) = control(&store, json!({"action": "stop", "all": true})) else {
        panic!("not a stop");
    };
    assert_eq!(again.sessions, 0);
}

#[test]
fn a_session_unused_for_weeks_keeps_its_pause_and_loses_its_grants_on_a_stop_of_all() {
    let store = store();
    done(control(&store, json!({"action": "pause", "session": "s"})));
    store
        .execute(
            "update browser_live_sessions set last_unix = ?1",
            [NOW - 40 * 86_400],
        )
        .expect("age");
    store
        .execute(
            "update browser_session_control set changed_unix = ?1",
            [NOW - 40 * 86_400],
        )
        .expect("age");
    // Another session's call clears old rows, never the paused one.
    browser_live::strip::seen(&store, "u", "codex", "mcp", "throwaway", NOW).expect("seen");
    let paused = ("s".to_owned(), "paused".to_owned());
    assert_eq!(
        states(&store),
        vec![paused, ("u".to_owned(), "running".to_owned())]
    );
    let Step::Stopped(stop) = control(&store, json!({"action": "stop", "all": true})) else {
        panic!("not a stop");
    };
    // `t` left the list, and its session grants go as well.
    assert_eq!((stop.sessions, stop.grants.len()), (2, 4));
}

#[test]
fn an_old_pause_can_still_be_continued() {
    let store = store();
    done(control(&store, json!({"action": "pause", "session": "s"})));
    store
        .execute(
            "update browser_live_sessions set last_unix = ?1",
            [NOW - 40 * 86_400],
        )
        .expect("age");
    let answer = done(control(
        &store,
        json!({"action": "continue", "session": "s"}),
    ));
    assert_eq!(answer.body, json!({"state": "running"}));
}

#[test]
fn a_stop_says_how_many_grants_are_left() {
    let stop = SessionStop {
        sessions: 1,
        grants: Vec::new(),
    };
    assert_eq!(
        stopped(&stop, &[Some(1), None, Some(0)]).body,
        json!({"state": "stopped", "sessions": 1, "grants_removed": 1, "grants_left": 1})
    );
}

#[test]
fn an_unknown_session_and_a_malformed_body_change_nothing() {
    let store = store();
    let unknown = done(control(&store, json!({"action": "stop", "session": "u"})));
    assert_eq!(unknown.status, 404);
    for body in [
        json!({}),
        json!({"action": "stop"}),
        json!({"session": "s"}),
        json!({"action": "allow", "session": "s"}),
        json!({"action": "continue", "all": true}),
        json!({"action": "stop", "all": false}),
        json!({"action": "stop", "session": "*"}),
        json!({"action": "stop", "session": "s", "all": true}),
    ] {
        assert_eq!(done(control(&store, body.clone())).status, 400, "{body}");
    }
    assert_eq!(states(&store), pairs([("s", "running"), ("t", "running")]));
}

#[test]
fn a_store_without_the_tables_lists_no_session() {
    let store = Connection::open_in_memory().expect("store");
    let answer = done(send(&store, "GET", LIVE, Value::Null));
    assert_eq!(answer.body, json!({"sessions": []}));
}

#[test]
fn a_turn_is_listed_and_only_its_own_session_gives_the_browser_back() {
    let store = store();
    let held = turn::Held {
        id: "now".to_owned(),
        site: Some("a.example.com".to_owned()),
        reason: turn::Reason::SecondFactor,
        started_unix: NOW,
        expires_unix: NOW + 600,
    };
    turn::begin(&store, ("s", "codex"), &held).expect("turn");
    let listed = done(send(&store, "GET", LIVE, Value::Null));
    for row in listed.body["sessions"].as_array().expect("sessions") {
        let turn = match row["session"].as_str() {
            Some("s") => json!({
                "id": "now", "reason": "second-factor", "site": "a.example.com",
                "expires_unix": NOW + 600,
            }),
            _ => Value::Null,
        };
        assert_eq!(row["turn"], turn);
    }
    let back = |session: &str, turn: &str| {
        let answer = done(control(
            &store,
            json!({"action": "give-back", "session": session, "turn": turn}),
        ));
        (answer.status, answer.body["error"].clone())
    };
    assert_eq!(back("t", "now"), (409, json!(NO_TURN)));
    assert_eq!(back("other", "now"), (404, json!(SESSION_NOT_FOUND)));
    let all = done(control(&store, json!({"action": "give-back", "all": true})));
    assert_eq!(all.status, 400);
    // The card of an earlier turn ends nothing, and one that names no turn is no answer.
    assert_eq!(back("s", "before"), (409, json!(NO_TURN)));
    let unnamed = done(control(
        &store,
        json!({"action": "give-back", "session": "s"}),
    ));
    assert_eq!(unnamed.status, 400);
    assert_eq!(back("s", "now"), (200, Value::Null));
    assert_eq!(back("s", "now"), (409, json!(NO_TURN)));
    // Nobody was asked to keep a sign-in, so there is nothing to say yes to.
    for action in ["keep", "no-keep"] {
        let answer = done(control(
            &store,
            json!({"action": action, "session": "s", "offer": "none"}),
        ));
        assert_eq!(
            (answer.status, &answer.body["error"]),
            (409, &json!(NO_OFFER))
        );
        // An answer that does not say which offer it is for is none.
        let answer = done(control(&store, json!({"action": action, "session": "s"})));
        assert_eq!(answer.status, 400);
    }
    // The session runs on as it was.
    assert_eq!(states(&store), pairs([("s", "running"), ("t", "running")]));
}
