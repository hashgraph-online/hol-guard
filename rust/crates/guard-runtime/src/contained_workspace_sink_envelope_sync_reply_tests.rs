use super::*;
use serde_json::json;

fn empty() -> Value {
    json!({"applied": [], "held": [], "conflicts": [], "failed": [], "pending": [], "leftover": [], "incomplete": false})
}

#[test]
fn a_complete_empty_reply_is_evidence_of_no_waiting_changes() {
    let reply = SyncReply::decode(empty()).unwrap();
    assert_eq!(reply.waiting(), Some(0));
    assert!(reply.applied_was_checked(&SyncReply::decode(empty()).unwrap()));
    assert!(reply.leftover.is_empty());
}

#[test]
fn every_category_must_be_present_and_typed() {
    for key in [
        "applied",
        "held",
        "conflicts",
        "failed",
        "pending",
        "leftover",
        "incomplete",
    ] {
        let mut value = empty();
        value.as_object_mut().unwrap().remove(key);
        assert!(SyncReply::decode(value).is_none(), "missing {key}");
        let mut value = empty();
        value[key] = Value::Null;
        assert!(SyncReply::decode(value).is_none(), "null {key}");
        let mut value = empty();
        value[key] = json!({"unexpected": true});
        assert!(SyncReply::decode(value).is_none(), "wrong type {key}");
    }
    let mut value = empty();
    value["held"] = json!(["ordinary", 42]);
    assert!(SyncReply::decode(value).is_none());
    let mut value = empty();
    value["future"] = json!(true);
    assert!(SyncReply::decode(value).is_none());
}

#[test]
fn escaped_or_duplicate_applied_paths_cannot_authorize_a_journal_or_apply() {
    for applied in [
        json!([""]),
        json!(["."]),
        json!(["../escape"]),
        json!(["src/../../escape"]),
        json!(["/outside"]),
        json!(["a", "a"]),
    ] {
        let mut value = empty();
        value["applied"] = applied;
        assert!(SyncReply::decode(value).is_none());
    }
}

#[test]
fn a_successful_apply_is_a_subset_of_the_checked_paths_not_a_new_grant() {
    let mut value = empty();
    value["applied"] = json!(["a", "src/b"]);
    let checked = SyncReply::decode(value).unwrap();
    let mut value = empty();
    value["applied"] = json!(["src/b"]);
    let settled = SyncReply::decode(value).unwrap();
    assert!(settled.applied_was_checked(&checked));
    let mut value = empty();
    value["applied"] = json!(["src/b", "late"]);
    assert!(!SyncReply::decode(value)
        .unwrap()
        .applied_was_checked(&checked));
    assert!(SyncReply::decode(empty())
        .unwrap()
        .applied_was_checked(&checked));
}

#[test]
fn valid_held_conflicted_failed_pending_and_leftover_work_is_not_clean() {
    let mut value = empty();
    value["held"] = json!(["held"]);
    value["conflicts"] = json!(["conflict"]);
    value["failed"] = json!(["failed"]);
    value["pending"] = json!(["pending"]);
    value["leftover"] = json!(["side-copy"]);
    let reply = SyncReply::decode(value).unwrap();
    assert_eq!(reply.waiting(), Some(4));
    assert_eq!(reply.leftover, vec![PathBuf::from("side-copy")]);
    let mut value = empty();
    value["incomplete"] = json!(true);
    assert_eq!(SyncReply::decode(value).unwrap().waiting(), None);
}

#[test]
fn malformed_or_incomplete_receipts_cannot_be_erased_by_a_later_clean_reply() {
    let mut progress = SyncProgress::default();
    assert!(progress.read_reply(json!({"applied": []})).is_none());
    assert!(!progress.can_sync());
    assert!(progress.read_reply(empty()).is_none());
    assert_eq!(progress.final_waiting(Some(0)), None);

    let mut progress = SyncProgress::default();
    let mut value = empty();
    value["leftover"] = json!(["preserved"]);
    value["incomplete"] = json!(true);
    let reply = progress.read_reply(value).unwrap();
    assert!(!progress.require_complete(&reply));
    assert_eq!(
        progress.leftover,
        BTreeSet::from([PathBuf::from("preserved")])
    );
    assert!(progress.read_reply(empty()).is_none());
    assert_eq!(progress.final_waiting(Some(0)), None);
}

#[test]
fn unchecked_apply_or_interrupted_apply_refuses_future_syncs() {
    let mut progress = SyncProgress::default();
    let checked = progress.read_reply(empty()).unwrap();
    let mut value = empty();
    value["applied"] = json!(["unapproved"]);
    let settled = progress.read_reply(value).unwrap();
    assert!(!progress.require_checked_subset(&checked, &settled));
    assert!(!progress.can_sync());
    assert_eq!(progress.final_waiting(Some(0)), None);
    let mut interrupted = SyncProgress::default();
    interrupted.mark_unverified();
    assert!(interrupted.read_reply(empty()).is_none());
}

#[test]
fn a_known_leftover_is_counted_even_after_a_later_empty_replay() {
    let mut progress = SyncProgress::default();
    let mut value = empty();
    value["leftover"] = json!(["side-copy"]);
    let receipt = progress.read_reply(value).unwrap();
    assert!(progress.require_complete(&receipt));
    let replay = progress.read_reply(empty()).unwrap();
    assert!(progress.require_complete(&replay));
    assert_eq!(progress.final_waiting(replay.waiting()), Some(1));
}

#[test]
fn conformance_disposal_requires_exact_synthetic_paths_and_complete_receipt() {
    let synced = std::path::Path::new("probe-file");
    let held = std::path::Path::new("probe-held");
    let mut value = empty();
    value["applied"] = json!(["probe-file"]);
    value["held"] = json!(["probe-held"]);
    value["pending"] = json!(["probe-held/report"]);
    assert!(SyncReply::decode(value.clone())
        .unwrap()
        .only_probe_paths(synced, held));
    for field in [
        "applied",
        "held",
        "pending",
        "conflicts",
        "failed",
        "leftover",
    ] {
        let mut unexpected = value.clone();
        unexpected[field]
            .as_array_mut()
            .unwrap()
            .push(json!("user-data"));
        assert!(
            !SyncReply::decode(unexpected)
                .unwrap()
                .only_probe_paths(synced, held),
            "{field}"
        );
    }
    value["incomplete"] = json!(true);
    assert!(!SyncReply::decode(value)
        .unwrap()
        .only_probe_paths(synced, held));
}

#[test]
fn a_held_or_pending_path_that_leaves_the_probe_directory_is_not_the_probes_own() {
    let synced = std::path::Path::new("probe-file");
    let held = std::path::Path::new("probe-held");
    for field in ["held", "pending"] {
        let mut value = empty();
        value["applied"] = json!(["probe-file"]);
        value["held"] = json!(["probe-held"]);
        value[field] = json!(["probe-held/../victim"]);
        assert!(
            !SyncReply::decode(value)
                .unwrap()
                .only_probe_paths(synced, held),
            "{field}"
        );
    }
}

#[test]
fn an_incomplete_apply_cannot_narrow_the_published_undo_even_for_checked_paths() {
    let mut progress = SyncProgress::default();
    let mut value = empty();
    value["applied"] = json!(["first", "second"]);
    let checked = progress.read_reply(value).unwrap();
    let mut value = empty();
    value["applied"] = json!(["first"]);
    value["incomplete"] = json!(true);
    let incomplete = progress.read_reply(value.clone()).unwrap();
    assert!(incomplete.applied_was_checked(&checked));
    assert!(!progress.may_narrow_undo(&checked, &incomplete));
    assert!(!progress.can_sync());
    assert_eq!(progress.final_waiting(Some(0)), None);
    value["incomplete"] = json!(false);
    let mut confirmed = SyncProgress::default();
    let settled = confirmed.read_reply(value).unwrap();
    assert!(!progress.may_narrow_undo(&checked, &settled));
    assert!(confirmed.may_narrow_undo(&checked, &settled));
}
