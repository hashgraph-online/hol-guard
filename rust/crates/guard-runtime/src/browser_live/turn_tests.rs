use super::*;

fn names(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

fn held(expires_unix: i64) -> Held {
    Held {
        id: format!("turn-{expires_unix}"),
        site: Some("shop.example.test".to_owned()),
        reason: Reason::Passkey,
        started_unix: 100,
        expires_unix,
    }
}

#[test]
fn every_reason_reads_back_as_itself() {
    for reason in Reason::EVERY {
        assert_eq!(Reason::parse(reason.name()), Some(reason));
    }
    assert_eq!(Reason::parse("the page asked"), None);
}

#[test]
fn only_the_sessions_own_standing_turn_is_given_back() {
    let connection = Connection::open_in_memory().unwrap();
    let ours = names(&["a", "b"]);
    assert_eq!(standing(&connection, &ours, 100).unwrap(), None);
    crate::browser_live::prepare(&connection).unwrap();
    begin(&connection, ("b", "codex"), &held(200)).unwrap();
    assert_eq!(standing(&connection, &ours, 100).unwrap(), Some(held(200)));
    assert!(!is_given_back(&connection, "b").unwrap());

    assert!(!give_back(&connection, &names(&["c"]), "turn-200", 100).unwrap());
    assert!(!is_given_back(&connection, "b").unwrap());
    assert!(give_back(&connection, &ours, "turn-200", 100).unwrap());
    assert!(is_given_back(&connection, "b").unwrap());
    assert_eq!(standing(&connection, &ours, 100).unwrap(), None);
    // A second press finds nothing to end.
    assert!(!give_back(&connection, &ours, "turn-200", 100).unwrap());
}

#[test]
fn a_turn_past_its_time_no_longer_stands_and_the_next_one_replaces_it() {
    let connection = Connection::open_in_memory().unwrap();
    crate::browser_live::prepare(&connection).unwrap();
    let ours = names(&["a"]);
    begin(&connection, ("a", "codex"), &held(200)).unwrap();
    assert_eq!(standing(&connection, &ours, 200).unwrap(), None);
    assert!(!give_back(&connection, &ours, "turn-200", 200).unwrap());
    begin(&connection, ("a", "codex"), &held(400)).unwrap();
    // The card of the turn before does not end this one.
    assert!(!give_back(&connection, &ours, "turn-200", 200).unwrap());
    assert_eq!(standing(&connection, &ours, 200).unwrap(), Some(held(400)));
    over(&connection, "a").unwrap();
    assert_eq!(standing(&connection, &ours, 200).unwrap(), None);
    assert!(is_given_back(&connection, "a").unwrap());
}
