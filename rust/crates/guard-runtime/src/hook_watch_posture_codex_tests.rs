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

#[test]
fn a_commit_leaves_a_watch_file_for_exactly_the_watched_harnesses() {
    let files = |home: &Path| {
        crate::codex_hook_fail_closed::WATCH_FILES
            .iter()
            .filter(|(_, file)| home.join(STATE_DIRECTORY).join(file).exists())
            .map(|(harness, _)| *harness)
            .collect::<Vec<_>>()
    };
    for (label, mode, postures, expected) in [
        (
            "watch-files-all",
            OBSERVE_MODE,
            json!({}),
            vec!["codex", "claude-code", "cursor"],
        ),
        (
            "watch-files-one",
            "enforce",
            json!({"claude-code": "watch"}),
            vec!["claude-code"],
        ),
        (
            "watch-files-but-one",
            OBSERVE_MODE,
            json!({"claude-code": "protected"}),
            vec!["codex", "cursor"],
        ),
        ("watch-files-none", "enforce", json!({}), vec![]),
    ] {
        let home = test_root(label);
        let snapshot = snapshot_in_mode(&home, mode);
        write_posture_state(&home, &snapshot, &KEY, None);
        for (_, file) in crate::codex_hook_fail_closed::WATCH_FILES {
            fs::write(home.join(STATE_DIRECTORY).join(file), "watch 0\n").unwrap();
        }
        commit(&home, &snapshot, postures).unwrap();
        assert_eq!(files(&home), expected, "{label}");
    }
}
