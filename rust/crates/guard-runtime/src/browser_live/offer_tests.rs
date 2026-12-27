use super::*;

const SITE: &str = "example-shop.com";
const ID: &str = "first";

fn names(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

fn store() -> Connection {
    let connection = Connection::open_in_memory().unwrap();
    crate::browser_live::prepare(&connection).unwrap();
    make(&connection, ("b", "codex"), (ID, SITE), 200).unwrap();
    connection
}

#[test]
fn a_store_without_offers_has_none() {
    let connection = Connection::open_in_memory().unwrap();
    assert_eq!(standing(&connection, &names(&["b"]), 0), Ok(None));
}

#[test]
fn only_the_sessions_own_offer_is_answered_and_only_once() {
    let connection = store();
    let ours = names(&["a", "b"]);
    let offered = Some(Offer {
        id: ID.to_owned(),
        site: SITE.to_owned(),
        state: State::Offered,
    });
    assert_eq!(standing(&connection, &ours, 100), Ok(offered));
    assert_eq!(standing(&connection, &names(&["c"]), 100), Ok(None));
    assert_eq!(
        answer(&connection, &names(&["c"]), ID, true, 100),
        Ok(false)
    );

    assert_eq!(answer(&connection, &ours, ID, true, 100), Ok(true));
    assert_eq!(state(&connection, ID), Ok(Some(State::Keeping)));
    // Neither a second yes nor a late no changes what the relay is doing.
    assert_eq!(answer(&connection, &ours, ID, true, 100), Ok(false));
    assert_eq!(answer(&connection, &ours, ID, false, 100), Ok(false));
    over(&connection, ID).unwrap();
    assert_eq!(state(&connection, ID), Ok(None));
}

#[test]
fn no_removes_an_offer_and_a_failure_that_was_read() {
    let connection = store();
    let ours = names(&["b"]);
    assert_eq!(answer(&connection, &ours, ID, false, 100), Ok(true));
    assert_eq!(state(&connection, ID), Ok(None));

    let connection = store();
    failed(&connection, ID).unwrap();
    assert_eq!(answer(&connection, &ours, ID, true, 100), Ok(false));
    assert_eq!(answer(&connection, &ours, ID, false, 100), Ok(true));
}

#[test]
fn an_offer_runs_out() {
    let connection = store();
    let ours = names(&["b"]);
    assert_eq!(standing(&connection, &ours, 200), Ok(None));
    assert_eq!(answer(&connection, &ours, ID, true, 200), Ok(false));
    assert_eq!(state(&connection, ID), Ok(Some(State::Offered)));
}

/// A dashboard that still shows the offer of an earlier turn must not answer the newer one.
#[test]
fn a_late_answer_and_a_late_end_leave_a_newer_offer_alone() {
    let connection = store();
    let ours = names(&["b"]);
    make(&connection, ("b", "codex"), ("second", "example.org"), 200).unwrap();
    for keep in [true, false] {
        assert_eq!(answer(&connection, &ours, ID, keep, 100), Ok(false));
    }
    failed(&connection, ID).unwrap();
    over(&connection, ID).unwrap();
    assert_eq!(state(&connection, ID), Ok(None));
    assert_eq!(state(&connection, "second"), Ok(Some(State::Offered)));
    withdraw(&connection, "b").unwrap();
    assert_eq!(state(&connection, "second"), Ok(None));
}
