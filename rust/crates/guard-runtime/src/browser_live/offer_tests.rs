use super::*;

const SITE: &str = "example-shop.com";

fn names(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

fn store() -> Connection {
    let connection = Connection::open_in_memory().unwrap();
    crate::browser_live::prepare(&connection).unwrap();
    make(&connection, ("b", "codex"), SITE, 200).unwrap();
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
    let offered = Some((SITE.to_owned(), State::Offered));
    assert_eq!(standing(&connection, &ours, 100), Ok(offered));
    assert_eq!(standing(&connection, &names(&["c"]), 100), Ok(None));
    assert_eq!(answer(&connection, &names(&["c"]), true, 100), Ok(false));

    assert_eq!(answer(&connection, &ours, true, 100), Ok(true));
    assert_eq!(state(&connection, "b"), Ok(Some(State::Keeping)));
    // Neither a second yes nor a late no changes what the relay is doing.
    assert_eq!(answer(&connection, &ours, true, 100), Ok(false));
    assert_eq!(answer(&connection, &ours, false, 100), Ok(false));
    over(&connection, "b").unwrap();
    assert_eq!(state(&connection, "b"), Ok(None));
}

#[test]
fn no_removes_an_offer_and_a_failure_that_was_read() {
    let connection = store();
    let ours = names(&["b"]);
    assert_eq!(answer(&connection, &ours, false, 100), Ok(true));
    assert_eq!(state(&connection, "b"), Ok(None));

    let connection = store();
    failed(&connection, "b").unwrap();
    assert_eq!(answer(&connection, &ours, true, 100), Ok(false));
    assert_eq!(answer(&connection, &ours, false, 100), Ok(true));
}

#[test]
fn an_offer_runs_out() {
    let connection = store();
    let ours = names(&["b"]);
    assert_eq!(standing(&connection, &ours, 200), Ok(None));
    assert_eq!(answer(&connection, &ours, true, 200), Ok(false));
    assert_eq!(state(&connection, "b"), Ok(Some(State::Offered)));
}
