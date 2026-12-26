//! A finished call whose start is stored late still pairs with it.
//!
//! The daemon's first write can be slow, and a start can take the library
//! route while the finish goes straight to the writer. The finish then arrived
//! first and was stored as a second, unpaired row.

use super::*;

fn submit_post(writer: &RuntimeHookEvidenceWriter) {
    assert!(writer.submit_command_activity(
        "claude-code",
        "PostToolUse",
        &command_payload(),
        true,
        None,
        None,
        false,
        "not-applicable",
    ));
}

/// Returns once the finish is waiting: a second look means the first one came
/// back empty.
fn wait_until_waiting(store: &StubStore) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while store.calls().len() < 2 {
        assert!(Instant::now() < deadline, "the writer never looked again");
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn recorded(calls: &[StoreCall]) -> usize {
    calls
        .iter()
        .filter(|call| matches!(call, StoreCall::RecordCommandActivity { .. }))
        .count()
}

#[test]
fn a_start_stored_after_its_finish_still_pairs() {
    let (store, writer) = fixture(false);
    submit_post(&writer);
    wait_until_waiting(&store);
    store.set_previous(stored_row("allowed_unconfirmed"));

    let deadline = Instant::now() + Duration::from_secs(5);
    while !writer.settlement().settled {
        assert!(Instant::now() < deadline, "the finish never paired");
        std::thread::sleep(Duration::from_millis(5));
    }
    let stats = writer.stats();
    assert_eq!(stats.failures, 0, "waiting for a start is no failure");
    assert!(!stats.degraded);
    assert!(writer.stop(5.0), "writer drained");

    let calls = store.calls();
    assert_eq!(recorded(&calls), 0, "{calls:?}");
    let Some(StoreCall::Transition(current)) = calls.last() else {
        panic!("{calls:?}");
    };
    assert_eq!(current["execution_status"], json!("confirmed_success"));
}

#[test]
fn a_stop_decides_an_unpaired_finish_without_sitting_the_wait_out() {
    let (store, writer) = fixture(false);
    submit_post(&writer);
    wait_until_waiting(&store);

    let begun = Instant::now();
    assert!(writer.stop(5.0), "writer drained");
    assert!(begun.elapsed() < Duration::from_secs(2));

    let calls = store.calls();
    assert_eq!(recorded(&calls), 1, "{calls:?}");
}

#[test]
fn records_behind_a_waiting_finish_keep_moving() {
    let (store, writer) = fixture(false);
    submit_post(&writer);
    wait_until_waiting(&store);
    assert!(writer.submit_native_decision_receipt(&receipt("decision-1")));

    let deadline = Instant::now() + Duration::from_secs(5);
    while writer.stats().receipt_processed == 0 {
        assert!(Instant::now() < deadline, "the receipt never got through");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(recorded(&store.calls()), 0, "the finish is still waiting");
    assert!(writer.stop(5.0), "writer drained");
}

#[test]
fn a_stop_keeps_the_pause_after_a_failed_look() {
    let (store, writer) = fixture(false);
    submit_post(&writer);
    wait_until_waiting(&store);

    // Three failures pause for 50, 100 and 200 ms. Without those pauses a
    // store that is briefly unreadable would use up every attempt at once.
    let begun = Instant::now();
    store.state.lock().expect("state").failing_lookups = 3;
    assert!(writer.stop(5.0), "writer drained");
    assert!(begun.elapsed() >= Duration::from_millis(350));

    let calls = store.calls();
    assert_eq!(recorded(&calls), 1, "{calls:?}");
}
