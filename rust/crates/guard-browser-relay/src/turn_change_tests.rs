//! Tests of pages that open or change just as the person gives the browser back.

use std::sync::atomic::Ordering;
use std::time::Duration;

use serde_json::json;

use crate::turn_tests::{bench, Bench};

fn ready() -> Bench {
    let mut bench = bench();
    let text = json!({"expression": "text"});
    bench.driver.ask(1, "Runtime.evaluate", text);
    bench
}

/// The new document was not there when the fields of the old one were emptied.
#[test]
fn a_page_that_shows_another_document_meanwhile_is_emptied_again() {
    for (moves, times) in [(false, 1), (true, 2)] {
        let bench = ready();
        assert!(bench.turn.begin());
        bench.page.moves.store(moves, Ordering::SeqCst);
        bench.turn.end();
        let sent = bench.page.sent.lock().unwrap();
        let emptied = sent.iter().filter(|one| one["method"] == "Page.enable");
        assert_eq!(emptied.count(), times, "{moves}");
    }
}

/// Between hearing of a page and writing it down, no turn can end without it.
#[test]
fn a_turn_cannot_end_while_a_new_page_is_written_down() {
    let bench = ready();
    // The relay may still hold the turn for the answer that `ready` just read.
    drop(bench.turn.now.write().unwrap());
    let link = bench.turn.links().pop().unwrap();
    // Receiving a reply does not mean the relay has released the turn read
    // lock around its send. Establish that the preceding traffic is idle
    // before blocking the tracker, in the same lock order as the relay.
    let initial = (0..200)
        .find_map(|_| match bench.turn.now.try_write() {
            Ok(now) => Some(now),
            Err(std::sync::TryLockError::WouldBlock) => {
                std::thread::sleep(Duration::from_millis(10));
                None
            }
            Err(std::sync::TryLockError::Poisoned(error)) => panic!("turn lock poisoned: {error}"),
        })
        .expect("the preceding reply still holds the turn lock");
    let tracker = link.tracker.lock().unwrap();
    drop(initial);
    bench
        .page
        .say(json!({"method": "Target.attachedToTarget", "params": {
            "sessionId": "S9", "waitingForDebugger": false,
            "targetInfo": {"targetId": "P9", "type": "page", "url": "https://shop.example"},
        }}));
    let waits = (0..200).any(|_| {
        std::thread::sleep(Duration::from_millis(10));
        bench.turn.now.try_write().is_err()
    });
    drop(tracker);
    assert!(waits);
}

/// Each frame is looked at once more after the last one was emptied.
#[test]
fn a_page_where_one_frame_fills_another_is_left() {
    for refills in [false, true] {
        let bench = ready();
        assert!(bench.turn.begin());
        bench.page.refills.store(refills, Ordering::SeqCst);
        bench.turn.end();
        let sent = bench.page.sent.lock().unwrap();
        let left = sent.iter().any(|one| one["method"] == "Page.navigate");
        assert_eq!(left, refills);
    }
}

/// A turn marks a waiting command by its id, so the id may not stand for a newer one too.
#[test]
fn an_id_that_still_waits_for_its_answer_is_not_taken_again() {
    let mut bench = ready();
    bench
        .driver
        .write(5, "Runtime.evaluate", json!({"expression": "slow"}));
    let answer = bench
        .driver
        .ask(5, "Runtime.evaluate", json!({"expression": "text"}));
    let said = answer["error"]["message"].as_str().unwrap_or_default();
    assert!(said.contains("command id"), "{answer}");
}
