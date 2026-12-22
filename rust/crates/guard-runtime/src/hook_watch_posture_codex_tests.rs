//! The Watch file a posture commit leaves for the shell guard around Codex.

use super::*;

fn commit(home: &Path, snapshot: &PolicySnapshotV3, postures: Value) -> Result<Value, String> {
    let request = json!({
        "guard_home": home,
        "generation": snapshot.generation,
        "policy_digest": snapshot.policy_digest,
        "postures": {
            "harness_postures": postures,
            "harness_watch_ends_at_us": {},
            "watch_ends_at_us": null,
        },
    });
    commit_posture_command(&serde_json::to_vec(&request).unwrap())
}

fn watch_file(home: &Path) -> PathBuf {
    home.join(STATE_DIRECTORY)
        .join(crate::codex_hook_fail_closed::WATCH_FILE)
}

#[test]
fn a_committed_codex_watch_is_readable_by_the_shell_guard() {
    for (label, postures, expected) in [
        ("watch-file-on", json!({}), Some("watch 0\n")),
        ("watch-file-off", json!({"codex": "protected"}), None),
    ] {
        let home = test_root(label);
        let snapshot = snapshot_in_mode(&home, OBSERVE_MODE);
        write_posture_state(&home, &snapshot, &KEY, None);
        fs::write(watch_file(&home), "watch 0\n").unwrap();
        commit(&home, &snapshot, postures).unwrap();
        let written = fs::read_to_string(watch_file(&home)).ok();
        assert_eq!(written.as_deref(), expected);
    }
}

#[test]
fn a_refused_commit_leaves_the_signed_posture_and_its_watch_file() {
    let home = test_root("watch-file-refused");
    let snapshot = snapshot_in_mode(&home, OBSERVE_MODE);
    write_posture_state(&home, &snapshot, &KEY, None);
    commit(&home, &snapshot, json!({})).unwrap();
    assert!(commit(&home, &snapshot, json!({"codex": "protected"})).is_err());
    assert!(harness_in_watch(&home, "codex"));
    assert!(watch_file(&home).exists());
}
