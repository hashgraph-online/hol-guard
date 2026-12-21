use std::fs;

use super::{restore, Selection};
use crate::record::{Origin, Prior};
use crate::store::Journal;
use crate::Budget;

#[test]
fn an_unknown_record_schema_cannot_make_restore_silently_partial() {
    let home = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let mut writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    writer.set_group("fixture");
    writer.keep(b"marker.txt", Prior::Absent);
    let call = writer.commit().unwrap().unwrap();
    let mut future = journal.begin("s", root.path(), Origin::Run).unwrap();
    future.set_group("fixture");
    future.keep(b"future.txt", Prior::Absent);
    let unknown = future.commit().unwrap().unwrap();
    let digest = Journal::session_digest("s");
    let record_path = journal
        .sessions_dir()
        .join(&digest)
        .join(unknown)
        .join("record.json");
    let mut record: serde_json::Value =
        serde_json::from_slice(&fs::read(&record_path).unwrap()).unwrap();
    record["schema"] = serde_json::Value::String("guard-undo-call.future".to_owned());
    fs::write(&record_path, serde_json::to_vec(&record).unwrap()).unwrap();
    fs::write(root.path().join("marker.txt"), "keep me").unwrap();
    fs::write(root.path().join("future.txt"), "new history").unwrap();
    // Ordinary inventory still lists what this reader understands, but must
    // never be taken as the complete inventory by a restore.
    assert_eq!(journal.sessions().unwrap()[0].calls.len(), 1);
    for selection in [
        Selection::Call(call),
        Selection::Session(digest),
        Selection::Path {
            root: root.path().to_path_buf(),
            path: b"marker.txt".to_vec(),
        },
    ] {
        assert!(restore(&journal, &selection, Budget::default()).is_err());
        assert_eq!(
            fs::read_to_string(root.path().join("marker.txt")).unwrap(),
            "keep me"
        );
        assert_eq!(
            fs::read_to_string(root.path().join("future.txt")).unwrap(),
            "new history"
        );
    }
}

#[test]
fn an_unknown_blob_format_refuses_restore_before_removing_other_paths() {
    let home = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let mut writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    writer.keep(b"marker.txt", Prior::Absent);
    writer.keep(
        b"notes.txt",
        Prior::File {
            mode: 0o644,
            len: 3,
            blob: "t0:616263".to_owned(),
        },
    );
    let call = writer.commit().unwrap().unwrap();
    fs::write(root.path().join("marker.txt"), "keep me").unwrap();
    fs::write(root.path().join("notes.txt"), "current bytes").unwrap();
    for selection in [
        Selection::Call(call),
        Selection::Session(Journal::session_digest("s")),
        Selection::Path {
            root: root.path().to_path_buf(),
            path: b"notes.txt".to_vec(),
        },
    ] {
        assert!(restore(&journal, &selection, Budget::default()).is_err());
        assert_eq!(
            fs::read_to_string(root.path().join("marker.txt")).unwrap(),
            "keep me"
        );
        assert_eq!(
            fs::read_to_string(root.path().join("notes.txt")).unwrap(),
            "current bytes"
        );
    }
}

#[test]
fn a_known_standalone_call_needs_no_unrelated_session_inventory() {
    let home = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let mut writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    writer.keep(b"marker.txt", Prior::Absent);
    let call = writer.commit().unwrap().unwrap();
    let mut future = journal.begin("s", root.path(), Origin::Run).unwrap();
    future.set_group("unrelated");
    future.keep(b"future.txt", Prior::Absent);
    let unknown = future.commit().unwrap().unwrap();
    let digest = Journal::session_digest("s");
    let record_path = journal
        .sessions_dir()
        .join(&digest)
        .join(&unknown)
        .join("record.json");
    let mut record: serde_json::Value =
        serde_json::from_slice(&fs::read(&record_path).unwrap()).unwrap();
    record["schema"] = serde_json::Value::String("guard-undo-call.future".to_owned());
    fs::write(&record_path, serde_json::to_vec(&record).unwrap()).unwrap();
    fs::write(root.path().join("marker.txt"), "undo me").unwrap();
    fs::write(root.path().join("future.txt"), "keep unrelated").unwrap();

    // Selecting the unknown record by id still refuses, without edits.
    assert!(restore(&journal, &Selection::Call(unknown), Budget::default()).is_err());
    assert_eq!(
        fs::read_to_string(root.path().join("marker.txt")).unwrap(),
        "undo me"
    );
    assert_eq!(
        fs::read_to_string(root.path().join("future.txt")).unwrap(),
        "keep unrelated"
    );
    // A known standalone selection can restore just its own path.
    restore(&journal, &Selection::Call(call), Budget::default()).unwrap();
    assert!(!root.path().join("marker.txt").exists());
    assert_eq!(
        fs::read_to_string(root.path().join("future.txt")).unwrap(),
        "keep unrelated"
    );
}

#[test]
fn an_ambiguous_selected_call_id_refuses_before_mutation() {
    let home = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let mut writer = journal.begin("one", root.path(), Origin::Run).unwrap();
    writer.keep(b"marker.txt", Prior::Absent);
    let call = writer.commit().unwrap().unwrap();
    let known = journal
        .sessions_dir()
        .join(Journal::session_digest("one"))
        .join(&call)
        .join("record.json");
    let duplicate_dir = journal
        .sessions_dir()
        .join(Journal::session_digest("two"))
        .join(&call);
    fs::create_dir_all(&duplicate_dir).unwrap();
    let mut record: serde_json::Value = serde_json::from_slice(&fs::read(&known).unwrap()).unwrap();
    record["schema"] = serde_json::Value::String("guard-undo-call.future".to_owned());
    fs::write(
        duplicate_dir.join("record.json"),
        serde_json::to_vec(&record).unwrap(),
    )
    .unwrap();
    fs::write(root.path().join("marker.txt"), "keep me").unwrap();
    assert!(restore(&journal, &Selection::Call(call), Budget::default()).is_err());
    assert_eq!(
        fs::read_to_string(root.path().join("marker.txt")).unwrap(),
        "keep me"
    );
}
