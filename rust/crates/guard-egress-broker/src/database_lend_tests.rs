use super::*;

const SERVER: &str = "db.example.test";
const PASSWORD: &str = "synthetic-database-pass";

fn database(host: Host, port: u16, user: &str, name: &str, password: &str) -> Option<Database> {
    Database::new(
        host,
        port,
        (user.to_owned(), name.to_owned()),
        password.to_owned(),
        None,
    )
}

#[test]
fn a_database_is_a_named_remote_host_with_a_user_a_name_and_a_password() {
    let named = || Host::Name(SERVER.to_owned());
    let lent = database(named(), 5432, "reader", "orders", PASSWORD).unwrap();
    assert_eq!(lent.host(), &named());
    assert_eq!(lent.port(), 5432);
    assert_eq!(lent.lent().key_pair().1, PASSWORD);
    // Its debug form names where it goes, never who signs in or how.
    let shown = format!("{lent:?}");
    assert!(!shown.contains(PASSWORD) && !shown.contains("reader"));

    let address = Host::Address("192.0.2.10".parse().unwrap());
    assert!(database(address, 5432, "reader", "orders", PASSWORD).is_none());
    assert!(database(
        Host::Name("localhost".to_owned()),
        5432,
        "reader",
        "orders",
        PASSWORD
    )
    .is_none());
    assert!(database(named(), 0, "reader", "orders", PASSWORD).is_none());
    assert!(database(named(), 5432, "", "orders", PASSWORD).is_none());
    assert!(database(named(), 5432, "reader", "or\0ders", PASSWORD).is_none());
    // A password too short for the filter to hold is never lent.
    assert!(database(named(), 5432, "reader", "orders", "short").is_none());
}

#[test]
fn an_authority_that_holds_no_certificate_is_refused() {
    let refused = Database::new(
        Host::Name(SERVER.to_owned()),
        5432,
        ("reader".to_owned(), "orders".to_owned()),
        PASSWORD.to_owned(),
        Some(b"not a certificate"),
    );
    assert!(refused.is_none());
}

#[test]
fn the_answer_stream_is_between_messages_only_on_a_boundary() {
    let mut frames = Frames::default();
    assert!(frames.at_boundary());
    let ready = wire::message(b'Z', b"I");
    // Split anywhere, a whole message ends on a boundary.
    frames.feed(&ready[..3]).unwrap();
    assert!(!frames.at_boundary());
    frames.feed(&ready[3..]).unwrap();
    assert!(frames.at_boundary());
    let mut two = wire::message(b'C', b"SELECT 1\0");
    two.extend(wire::message(b'Z', b"I"));
    frames.feed(&two[..two.len() - 1]).unwrap();
    assert!(!frames.at_boundary());
    frames.feed(&two[two.len() - 1..]).unwrap();
    assert!(frames.at_boundary());
    // A length below its own size is malformed.
    let mut bad = vec![b'Z'];
    bad.extend_from_slice(&2u32.to_be_bytes());
    assert!(Frames::default().feed(&bad).is_none());
}
