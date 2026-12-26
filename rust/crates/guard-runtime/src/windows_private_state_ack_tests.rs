use super::tests::{ask, FakeStore};
use super::*;

const ROOT: &str = r"C:\Users\guard\.hol-guard";
const DIRECTORY: &str = r"C:\Users\guard\.hol-guard\native-runtime\direct-lane";

fn ack(publication: char, creation: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "schema": "guard-direct-lane-ack.v1",
        "generation": 3,
        "policy_digest": "a".repeat(64),
        "lease_expires_at_ms": 9_000,
        "windows_publication": publication.to_string().repeat(32),
        "windows_owner": {"pid": 12, "startToken": creation},
    }))
    .unwrap()
}

#[test]
fn prune_is_scoped_to_the_direct_lane_ack() {
    let store = FakeStore::default();
    for op in ["prune_direct_lane_ack", "prune_stopped_direct_lane_ack"] {
        let mut request = json!({"op": op, "directory": DIRECTORY,
            "name": "other.json", "private_root": ROOT});
        assert_eq!(ask(&store, request.clone()), Err(invalid()));
        request["name"] = json!(DIRECT_LANE_ACK_FILE_NAME);
        request["directory"] = json!(ROOT);
        assert_eq!(ask(&store, request.clone()), Err(invalid()));
        request["directory"] = json!(DIRECTORY);
        assert_eq!(ask(&store, request), Ok(json!({"deleted": false})));
    }
}

#[test]
fn prune_keeps_live_and_replacement_publications() {
    let store = FakeStore::default();
    let name = DIRECT_LANE_ACK_FILE_NAME;
    let original = ack('a', "windows:123");
    let peer = ack('b', "windows:456");
    store.write(DIRECTORY, name, &original, ROOT).unwrap();
    assert_eq!(
        prune_direct_lane_ack(&store, DIRECTORY, ROOT, |pid, token| {
            assert_eq!((pid, token), (12, "windows:123"));
            false
        }),
        Ok(false)
    );
    assert_eq!(
        prune_direct_lane_ack(&store, DIRECTORY, ROOT, |_, _| {
            store.write(DIRECTORY, name, &peer, ROOT).unwrap();
            true
        }),
        Ok(false)
    );
    assert_eq!(store.read(DIRECTORY, name, 1_024, None), Ok(Some(peer)));
    assert_eq!(
        prune_direct_lane_ack(&store, DIRECTORY, ROOT, |pid, token| {
            assert_eq!((pid, token), (12, "windows:456"));
            true
        }),
        Ok(true)
    );
    assert_eq!(store.read(DIRECTORY, name, 1_024, None), Ok(None));
}

#[test]
fn prune_removes_a_renewal_by_the_same_retiring_owner() {
    let store = FakeStore::default();
    let name = DIRECT_LANE_ACK_FILE_NAME;
    let original = ack('a', "windows:123");
    let renewal = ack('b', "windows:123");
    store.write(DIRECTORY, name, &original, ROOT).unwrap();

    assert_eq!(
        prune_direct_lane_ack(&store, DIRECTORY, ROOT, |pid, token| {
            assert_eq!((pid, token), (12, "windows:123"));
            store.write(DIRECTORY, name, &renewal, ROOT).unwrap();
            true
        }),
        Ok(true)
    );
    assert_eq!(store.read(DIRECTORY, name, 1_024, None), Ok(None));
}
