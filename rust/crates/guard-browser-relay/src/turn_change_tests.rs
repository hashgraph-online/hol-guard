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
    let link = bench.turn.links().pop().unwrap();
    let tracker = link.tracker.lock().unwrap();
    assert!(bench.turn.now.try_write().is_ok());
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
