use super::*;
#[cfg(unix)]
use crate::daemon_edge::library::{
    call_resident_within, start_resident, tests::RESIDENT_REGISTRY_TEST_LOCK,
};
use serde_json::json;

fn reply(generation: u64) -> Value {
    json!({
        "prepared": true,
        "direct_lane_proof": {
            "generation": generation, "policy_digest": "a".repeat(64), "publication": "1".repeat(32)
        },
    })
}

#[test]
fn old_and_malformed_readiness_replies_cannot_prime_the_probe() {
    assert!(proof_from_reply(&json!({"prepared": true})).is_none());
    let mut malformed = reply(1);
    malformed["direct_lane_proof"]["policy_digest"] = json!("invalid");
    assert!(proof_from_reply(&malformed).is_none());
    let mut malformed = reply(1);
    malformed["direct_lane_proof"]["publication"] = json!("invalid");
    assert!(proof_from_reply(&malformed).is_none());
    assert!(proof_from_reply(&reply(0)).is_none());
    assert!(proof_from_reply(&reply(1)).is_some());
}

#[test]
fn pending_overlay_cannot_prime_the_readiness_proof() {
    let mut response = reply(1);
    response["workspace_preparation"] =
        json!({"acknowledged": true, "covered_by_ack": false, "overlay_pending": true});
    assert!(proof_from_reply(&response).is_none());
    response["workspace_preparation"]["overlay_pending"] = json!(false);
    assert!(proof_from_reply(&response).is_some());
}

#[test]
#[cfg(unix)]
fn readiness_probes_the_requested_workspace_with_the_live_childs_publication() {
    let _registry = RESIDENT_REGISTRY_TEST_LOCK.lock().unwrap();
    let home = tempfile::tempdir().unwrap();
    let guard_home = home.path().to_str().unwrap();
    let legacy = json!({"id": 1, "ok": {"prepared": true}});
    let ready = json!({"id": 2, "ok": reply(1)});
    let script = format!(
        "read line; printf '%s\\n' '{legacy}'; read line; printf '%s\\n' '{ready}'; read line"
    );
    let config = ReadConfig::from_line(
        &serde_json::to_vec(&json!({
            "schema": crate::daemon_edge::reads::HANDSHAKE_SCHEMA,
            "auth_token": "library-readiness-test",
            "guard_home": guard_home,
            "store_path": home.path().join("guard.db"),
            "source": "default",
            "busy_timeout_ms": 2000,
            "cli_command": ["/bin/sh", "-c", script, "sh"],
        }))
        .unwrap(),
    )
    .unwrap();
    let call = |method| {
        call_resident_within(
            &config,
            method,
            json!({"workspace": "/work", "readiness_proof_version": PROOF_VERSION}),
            Duration::from_secs(5),
        )
    };
    let no_probe = |_: &str, _: &Proof| panic!("child has no usable publication proof");
    assert_eq!(call("hook.ready"), Ok(json!({"prepared": true})));
    assert!(!check_workspace(&config, "/work", no_probe));
    assert_eq!(call("hook.prepare"), Ok(reply(1)));
    assert!(check_workspace(
        &config,
        "/other-work",
        |requested, proof| {
            assert_eq!(requested, "/other-work");
            assert_eq!(Some(proof), proof_from_reply(&reply(1)).as_ref());
            true
        }
    ));
    assert!(!check_workspace(&config, "/work/child", |requested, _| {
        assert_eq!(requested, "/work/child");
        false
    }));

    let original = current_resident(guard_home).unwrap();
    let mut changed_proof = false;
    record(&original, "/work/child", None);
    assert!(check_workspace(&config, "/work", |_, _| true));
    assert!(!check_workspace(&config, "/work", |_, _| {
        record(&original, "/other-work", Some(&reply(2)));
        changed_proof = true;
        true
    }));
    assert!(changed_proof);
    record(&original, "/other-work", None);
    assert!(!check_workspace(&config, "/other-work", no_probe));
    record(&original, "/work", Some(&reply(2)));
    let replacement = Arc::new(start_resident(&config).unwrap());
    let mut swapped_resident = false;
    assert!(!check_workspace(&config, "/work", |_, _| {
        residents()
            .lock()
            .unwrap()
            .insert(guard_home.to_owned(), Arc::clone(&replacement));
        swapped_resident = true;
        true
    }));
    assert!(swapped_resident);
    assert!(!check_workspace(&config, "/work", no_probe));

    residents().lock().unwrap().remove(guard_home);
    original.stop();
    replacement.stop();
}
