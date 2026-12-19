use super::*;
use crate::database_relay::{Activity, Frames, Patient};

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

#[test]
fn a_drain_read_stops_at_the_end_of_the_message_in_progress() {
    let mut frames = Frames::default();
    let ready = wire::message(b'Z', b"I");
    // Within the header, the body's length is not known yet.
    frames.feed(&ready[..2]).unwrap();
    assert_eq!(frames.to_boundary(), 3);
    frames.feed(&ready[2..5]).unwrap();
    assert_eq!(frames.to_boundary(), 1);
    frames.feed(&ready[5..]).unwrap();
    assert!(frames.at_boundary());
}

#[test]
fn a_read_in_flight_at_a_stop_passes_only_the_rest_of_its_message() {
    let row = wire::message(b'D', b"row-bytes");
    let ready = wire::message(b'Z', b"I");
    let both = [row.as_slice(), ready.as_slice()].concat();
    // Stopped two bytes into the row's header: the rest of the row goes,
    // the next message does not.
    let mut frames = Frames::default();
    frames.feed(&both[..2]).unwrap();
    assert_eq!(frames.feed_to_boundary(&both[2..]), Some(row.len() - 2));
    assert!(frames.at_boundary());
}

#[test]
fn a_passphrase_and_a_name_with_symbols_are_lent() {
    let named = || Host::Name(SERVER.to_owned());
    let passphrase = "correct horse battery staple";
    let lent = database(named(), 5432, "app$prod", "orders db", passphrase).unwrap();
    assert_eq!(lent.lent().key_pair().1, passphrase);
    // A name the client would read as a connection string is not a name.
    assert!(database(named(), 5432, "reader", "host=elsewhere", PASSWORD).is_none());
    assert!(database(named(), 5432, "reader", "postgres://elsewhere", PASSWORD).is_none());
    assert!(database(named(), 5432, "reader", "orders", "pass\nword-long").is_none());
    assert!(database(named(), 5432, "reader", "orders", "pass\u{7}word-long").is_none());
}

#[test]
fn the_box_side_waits_while_answers_are_still_flowing() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::time::Duration;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    server
        .set_read_timeout(Some(Duration::from_millis(40)))
        .unwrap();
    let activity = std::sync::Arc::new(Activity::new());
    let answering = {
        let activity = activity.clone();
        std::thread::spawn(move || {
            // The database answers for longer than the idle limit while
            // the box sends nothing, then the box speaks.
            for _ in 0..12 {
                activity.touch();
                std::thread::sleep(Duration::from_millis(25));
            }
            client.write_all(b"Q").unwrap();
            client
        })
    };
    let mut patient = Patient {
        stream: &server,
        activity: &activity,
        idle: Duration::from_millis(150),
    };
    let mut byte = [0u8; 1];
    assert_eq!(patient.read(&mut byte).unwrap(), 1);
    let _client = answering.join().unwrap();

    // Quiet both ways for the idle limit ends the connection.
    let error = patient.read(&mut byte).unwrap_err();
    assert!(matches!(
        error.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    ));
}
