use super::*;
use crate::mcp_relay_pending::Commit;

// A relay commit queues evidence without the consumer gate, so a ticket the
// relay still holds keeps the final flush open on both drain paths.

#[test]
fn final_flush_waits_for_a_relay_ticket_the_owner_still_holds() {
    let fixture = managed_fixture("native-evidence-held-ticket");
    let lease = bind(&fixture, FIRST);
    write_ack(&fixture, FIRST);
    let pending = fixture.store.mcp_relay_pending();
    let ticket = pending
        .hold(json!({"kind": "held"}), Instant::now())
        .unwrap();

    fs::remove_file(ack_path(&fixture)).unwrap();
    fs2::FileExt::unlock(&lease).unwrap();
    let held = request(&fixture, GENERATION, FIRST, true).unwrap();
    assert_eq!(held["consumer"]["quiesced"], false);

    let queue = fixture.store.direct_evidence();
    assert!(matches!(
        pending.commit_into(&ticket, false, queue, Instant::now()),
        Commit::Committed
    ));
    let complete = request(&fixture, GENERATION, FIRST, true).unwrap();
    assert_eq!(complete["consumer"]["quiesced"], true);
    assert_eq!(complete["record_count"], 1);
}

#[test]
fn retired_peer_handoff_waits_for_a_relay_ticket_still_held() {
    let fixture = managed_fixture("native-evidence-retired-held-ticket");
    let older = bind(&fixture, SECOND);
    let newer = bind(&fixture, FIRST);
    write_ack(&fixture, FIRST);
    drop(older);
    drop(newer);
    fs::remove_file(ack_path(&fixture)).unwrap();
    let settled = request(&fixture, GENERATION, SECOND, true).unwrap();
    assert_eq!(settled["consumer"]["quiesced"], true);

    let pending = fixture.store.mcp_relay_pending();
    pending
        .hold(json!({"kind": "held"}), Instant::now())
        .unwrap();
    let held = request(&fixture, GENERATION, SECOND, true).unwrap();
    assert_eq!(held["consumer"]["quiesced"], false);
}
