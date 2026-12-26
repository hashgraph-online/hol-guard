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

fn status(routes: Vec<Route>) -> Status {
    Status {
        running: true,
        unreadable: None,
        routes,
        direct: Vec::new(),
        direct_checked: true,
    }
}

fn told(connection: &Connection, status: &Status) -> Option<String> {
    lost(connection, status)
        .expect("store")
        .map(|notice| notice.message)
}

/// One week, hour by hour: work that Guard holds, makes safe or lets through says nothing, and the
/// one connection that breaks is told once.
#[test]
fn a_week_raises_one_notice_for_the_connection_that_broke() {
    let store = Connection::open_in_memory().expect("store");
    let mut notices = Vec::new();
    for hour in 0..24 * 7 {
        let codex = if (50..90).contains(&hour) {
            State::NotProtected
        } else {
            State::Protected
        };
        let cursor = if hour < 100 {
            State::Protected
        } else {
            State::Off
        };
        let never = route("opencode", State::NotProtected);
        let now = status(vec![route("codex", codex), route("cursor", cursor), never]);
        notices.extend(told(&store, &now).map(|words| (hour, words)));
    }
    assert_eq!(notices.len(), 1, "{notices:?}");
    assert_eq!(notices[0].0, 50);
    assert_eq!(
        notices[0].1,
        "Guard no longer checks the browser in Codex. Open Guard to fix it."
    );
}

#[test]
fn a_stopped_guard_or_unread_records_say_nothing_and_forget_nothing() {
    let store = Connection::open_in_memory().expect("store");
    let broken = || status(vec![route("codex", State::NotProtected)]);
    assert_eq!(
        told(&store, &status(vec![route("codex", State::Protected)])),
        None
    );
    let mut stopped = broken();
    stopped.running = false;
    assert_eq!(told(&store, &stopped), None);
    let mut unread = broken();
    unread.unreadable = Some("unreadable");
    assert_eq!(told(&store, &unread), None);
    assert!(told(&store, &broken()).is_some());
    assert_eq!(told(&store, &broken()), None, "told once");
}

#[test]
fn a_connection_waiting_for_its_first_call_is_still_watched() {
    let store = Connection::open_in_memory().expect("store");
    for state in [State::Protected, State::Ready] {
        assert_eq!(told(&store, &status(vec![route("codex", state)])), None);
    }
    let both = vec![
        route("codex", State::NotProtected),
        route("cursor", State::NotProtected),
    ];
    assert!(told(&store, &status(both))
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
