use super::*;

fn route(harness: &str, state: State) -> Route {
    Route {
        harness: harness.to_owned(),
        driver: "playwright".to_owned(),
        state,
        reason: None,
        fix: None,
        last: None,
    }
}

fn recorded(harness: &str) -> Route {
    let mut route = route(harness, State::Ready);
    route.last = Some((1_800_000_000, "3.62.0".to_owned()));
    route
}

fn status(routes: Vec<Route>) -> Status {
    Status {
        running: true,
        unreadable: None,
        routes,
        direct: Vec::new(),
        direct_checked: true,
    }
}

fn store() -> Connection {
    let store = Connection::open_in_memory().expect("store");
    state::create_for_test(&store);
    store
        .execute_batch(browser_live::CREATE)
        .expect("browser tables");
    store
}

/// What the person is shown, by a system that shows it.
fn shown(connection: &Connection, status: &Status) -> Option<String> {
    let (notice, gone) = lost(connection, status).expect("store")?;
    told(connection, &gone).expect("told");
    Some(notice.message)
}

/// One week, hour by hour: work that Guard holds, makes safe or lets through says nothing, and the
/// one connection that breaks is told once.
#[test]
fn a_week_raises_one_notice_for_the_connection_that_broke() {
    let store = store();
    let mut notices = Vec::new();
    for hour in 0..24 * 7 {
        let codex = if (50..90).contains(&hour) {
            route("codex", State::NotProtected)
        } else {
            recorded("codex")
        };
        let cursor = if hour < 100 {
            recorded("cursor")
        } else {
            route("cursor", State::Off)
        };
        let never = route("opencode", State::NotProtected);
        let now = status(vec![codex, cursor, never]);
        notices.extend(shown(&store, &now).map(|words| (hour, words)));
    }
    assert_eq!(notices.len(), 1, "{notices:?}");
    assert_eq!(notices[0].0, 50);
    assert_eq!(
        notices[0].1,
        "Guard found a browser connection in Codex that needs attention. Open Guard to fix it."
    );
}

#[test]
fn a_stopped_guard_or_unread_records_say_nothing_and_forget_nothing() {
    let store = store();
    let broken = || status(vec![route("codex", State::NotProtected)]);
    assert_eq!(shown(&store, &status(vec![recorded("codex")])), None);
    let mut stopped = broken();
    stopped.running = false;
    assert_eq!(shown(&store, &stopped), None);
    let mut unread = broken();
    unread.unreadable = Some("unreadable");
    assert_eq!(shown(&store, &unread), None);
    assert!(shown(&store, &broken()).is_some());
    assert_eq!(shown(&store, &broken()), None, "told once");
}

#[test]
fn a_connection_waiting_for_its_first_call_is_still_watched() {
    let store = store();
    for row in [recorded("codex"), route("codex", State::Ready)] {
        assert_eq!(shown(&store, &status(vec![row])), None);
    }
    let both = vec![
        route("codex", State::NotProtected),
        route("cursor", State::NotProtected),
    ];
    assert!(shown(&store, &status(both))
        .expect("notice")
        .contains("Codex"));
}

#[test]
fn no_notice_names_a_page_or_uses_a_long_line() {
    let two = [
        route("codex", State::NotProtected),
        route("cursor", State::NotProtected),
    ];
    let lost = lost_words(&two.iter().collect::<Vec<_>>()).expect("notice");
    assert!(lost.message.contains("2 browser connections"));
    for notice in [lost, paused()] {
        assert!(notice.id.starts_with("browser-"));
        assert!(notice.message.len() <= 120 && !notice.message.contains("http"));
    }
}

#[test]
fn a_notice_that_could_not_be_shown_comes_again() {
    let store = store();
    let now = |state| status(vec![route("codex", state)]);
    assert_eq!(
        lost(&store, &status(vec![recorded("codex")])).expect("store"),
        None
    );
    let first = lost(&store, &now(State::NotProtected)).expect("store");
    assert!(first.is_some());
    let again = lost(&store, &now(State::NotProtected)).expect("store");
    assert_eq!(first, again, "nobody saw the first one");
    told(&store, &again.expect("notice").1).expect("told");
    assert_eq!(
        lost(&store, &now(State::NotProtected)).expect("store"),
        None
    );
}

#[test]
fn a_pause_stays_owed_until_it_is_shown_or_old() {
    const AT: i64 = 1_800_000_000;
    let store = store();
    let owed_at = |now| owed(&store, now).expect("store");
    assert_eq!(owed_at(AT), None);
    owe_paused(&store, AT).expect("owe");
    assert_eq!(owed_at(AT), None, "no session waits any more");
    store
        .execute(
            "insert into browser_session_control \
             (session_key, harness, state, reason, changed_unix, joined) \
             values ('s', 'codex', 'paused', 'ask-cap', ?1, 's')",
            [AT],
        )
        .expect("pause");
    assert_eq!(
        owed_at(AT + 30),
        Some(AT),
        "a try that failed changes nothing"
    );
    assert_eq!(owed_at(AT + PAUSED_SECONDS), None, "no news any more");
    owe_paused(&store, AT + 60).expect("owe");
    settle(&store, AT).expect("settle");
    assert_eq!(
        owed_at(AT + 61),
        Some(AT + 60),
        "a later pause is still news"
    );
    let set = |state: &str, reason: &str| {
        store
            .execute(
                "update browser_session_control set state = ?1, reason = ?2",
                [state, reason],
            )
            .expect("change");
    };
    for (state, reason) in [("running", "user"), ("stopped", "user"), ("paused", "user")] {
        set(state, reason);
        assert_eq!(owed_at(AT + 61), None, "the person has already acted");
    }
    set("paused", "ask-cap");
    settle(&store, AT + 60).expect("settle");
    assert_eq!(owed_at(AT + 61), None);
}

#[test]
fn pre_upgrade_tracking_and_new_unanswered_routes_stay_distinct() {
    let store = store();
    // An older runtime recorded this route before the current-state proof
    // changed. Keep its existing notification obligation without reasserting
    // current protection or requiring a new answer.
    state::write(
        &store,
        PROTECTED,
        &BTreeSet::from(["codex/playwright".to_owned()]),
    )
    .expect("pre-upgrade tracking");
    let waiting = status(vec![
        route("codex", State::Ready),
        route("cursor", State::Ready),
    ]);
    assert_eq!(shown(&store, &waiting), None);
    let tracked: BTreeSet<String> = state::read(&store, PROTECTED).unwrap();
    assert_eq!(tracked, BTreeSet::from(["codex/playwright".to_owned()]));

    let both = status(vec![
        route("codex", State::NotProtected),
        route("cursor", State::NotProtected),
    ]);
    let (notice, gone) = lost(&store, &both).unwrap().unwrap();
    assert_eq!(
        gone,
        vec![LostRoute {
            key: "codex/playwright".to_owned(),
            last: None,
        }]
    );
    assert!(notice.message.contains("Codex"));
    assert!(!notice.message.contains("Cursor"));
    told(&store, &gone).unwrap();
    assert_eq!(lost(&store, &both).unwrap(), None);
}

#[test]
fn old_answers_do_not_rearm_a_notice_but_a_new_answer_can() {
    let store = store();
    let broken = || status(vec![route("codex", State::NotProtected)]);
    let original = recorded("codex");
    assert_eq!(shown(&store, &status(vec![original.clone()])), None);
    assert!(shown(&store, &broken()).is_some());

    // Reinstalling hooks does not turn the same recorded answer into a new
    // observation, even if the reported version changes.
    let mut old = original.clone();
    old.last = Some((1_800_000_000, "different-version".to_owned()));
    assert_eq!(shown(&store, &status(vec![old])), None);
    assert_eq!(shown(&store, &broken()), None);

    let mut older = original.clone();
    older.last = Some((1_799_999_999, "older-version".to_owned()));
    assert_eq!(shown(&store, &status(vec![older])), None);
    assert_eq!(shown(&store, &broken()), None);

    // A new historical answer is eligible for a later hook-gap notice.
    let mut fresh = original;
    fresh.last = Some((1_800_000_001, "3.62.0".to_owned()));
    assert_eq!(shown(&store, &status(vec![fresh])), None);
    assert!(shown(&store, &broken()).is_some());
    assert_eq!(shown(&store, &broken()), None);
}

#[test]
fn a_later_answer_keeps_its_notice_when_an_older_one_is_delivered() {
    let store = store();
    let broken = || status(vec![route("codex", State::NotProtected)]);
    let original = recorded("codex");
    assert_eq!(shown(&store, &status(vec![original.clone()])), None);
    let (_, old) = lost(&store, &broken()).unwrap().unwrap();
    let mut fresh = original;
    fresh.last = Some((1_800_000_001, "3.62.0".to_owned()));
    assert_eq!(shown(&store, &status(vec![fresh])), None);
    told(&store, &old).unwrap();
    assert!(shown(&store, &broken()).is_some());
    assert_eq!(shown(&store, &broken()), None);
}
