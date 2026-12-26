//! The ids of Guard's own questions, next to a driver's.

use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

use serde_json::{json, Value};

use crate::asker::Asker;
use crate::pump::Writer;

const LARGEST_ID: u64 = i32::MAX as u64;

/// A writer whose text goes nowhere.
fn browser() -> (Writer, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let ours = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (theirs, _) = listener.accept().unwrap();
    (Writer::new(ours, true), theirs)
}

#[test]
fn a_question_never_takes_the_id_of_a_waiting_command() {
    let asker = Arc::new(Asker::default());
    let (browser, _open) = browser();
    let asking = Arc::clone(&asker);
    // The driver's command under the largest id still waits for its answer.
    let answer =
        std::thread::spawn(move || asking.ask(&browser, None, "1", &|id| id == LARGEST_ID));
    while !asker.awaits(LARGEST_ID - 1) {
        std::thread::yield_now();
    }
    let reply = |id: u64, value: &str| -> String {
        json!({"id": id, "result": {"result": {"value": Value::from(value)}}}).to_string()
    };
    assert!(!asker.take(&reply(LARGEST_ID, "the driver's")));
    assert!(asker.take(&reply(LARGEST_ID - 1, "Guard's")));
    assert_eq!(answer.join().unwrap().as_deref(), Some("Guard's"));
    assert!(!asker.awaits(LARGEST_ID - 1));
}
