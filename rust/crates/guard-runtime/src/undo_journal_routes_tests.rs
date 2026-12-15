use super::*;

#[test]
fn owns_only_its_two_routes() {
    assert!(owns("GET", "/v1/undo"));
    assert!(owns("POST", "/v1/undo/restore"));
    for (method, path) in [
        ("POST", "/v1/undo"),
        ("GET", "/v1/undo/restore"),
        ("GET", "/v1/undo/"),
        ("DELETE", "/v1/undo"),
    ] {
        assert!(!owns(method, path), "{method} {path}");
    }
}

#[test]
fn a_restore_names_exactly_one_call_or_session() {
    assert_eq!(
        target(br#"{"call":"00000000000000000001-abcdef01"}"#),
        Some(Target::Call("00000000000000000001-abcdef01".into()))
    );
    assert_eq!(
        target(br#"{"session":"0123abcd"}"#),
        Some(Target::Session("0123abcd".into()))
    );
    let long = format!(r#"{{"call":"{}"}}"#, "a".repeat(MAX_ID_CHARS + 1));
    for bad in [
        &b""[..],
        b"[]",
        b"{}",
        br#"{"path":"notes.txt"}"#,
        br#"{"call":"a","session":"b"}"#,
        br#"{"call":""}"#,
        br#"{"call":7}"#,
        br#"{"call":"../outside"}"#,
        br#"{"session":"a/b"}"#,
        long.as_bytes(),
    ] {
        assert_eq!(target(bad), None, "{}", String::from_utf8_lossy(bad));
    }
}

#[test]
fn an_invalid_body_is_a_bad_request() {
    let home = tempfile::tempdir().unwrap();
    let (status, answer) = serve(home.path(), "POST", RESTORE, br#"{"path":"notes.txt"}"#);
    assert_eq!(status, 400);
    assert_eq!(answer["code"], "invalid_request");
}

#[cfg(unix)]
mod journal_backed {
    use std::fs;

    use guard_undo_journal::capture::{keep_named, Depth, Named};
    use guard_undo_journal::record::Origin;
    use guard_undo_journal::store::Journal;
    use guard_undo_journal::Budget;

    use super::*;

    #[test]
    fn lists_counts_and_restores_a_call() {
        let home = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path().canonicalize().unwrap();
        fs::write(root.join("notes-synthetic.txt"), b"old").unwrap();
        let journal = Journal::open(home.path()).unwrap();
        let mut writer = journal.begin("session-x", &root, Origin::Run).unwrap();
        let named = [Named {
            path: b"notes-synthetic.txt".to_vec(),
            depth: Depth::Tree,
        }];
        keep_named(&mut writer, &named, Budget::default()).unwrap();
        let call = writer.commit().unwrap().unwrap();
        fs::remove_file(root.join("notes-synthetic.txt")).unwrap();

        let (status, listed) = serve(home.path(), "GET", LIST, b"");
        assert_eq!(status, 200);
        assert_eq!(listed["sessions"][0]["calls"][0]["call"], call.as_str());
        assert_eq!(listed["sessions"][0]["calls"][0]["paths"], 1);
        assert!(!listed.to_string().contains("notes-synthetic"));

        let body = json!({"call": call}).to_string();
        let (status, restored) = serve(home.path(), "POST", RESTORE, body.as_bytes());
        assert_eq!(status, 200, "{restored}");
        assert_eq!(restored["restored"], 1);
        assert!(!restored.to_string().contains("notes-synthetic"));
        assert_eq!(fs::read(root.join("notes-synthetic.txt")).unwrap(), b"old");
    }

    #[test]
    fn a_grouped_call_counts_every_path_its_restore_puts_back() {
        let home = tempfile::tempdir().unwrap();
        let (workspace, metadata) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let journal = Journal::open(home.path()).unwrap();
        for (root, names) in [
            (&workspace, &["a-synthetic.txt", "b-synthetic.txt"][..]),
            (&metadata, &["index"][..]),
        ] {
            let root = root.path().canonicalize().unwrap();
            let mut writer = journal.begin("session-x", &root, Origin::Run).unwrap();
            writer.set_group("group-x");
            let named: Vec<Named> = names
                .iter()
                .map(|name| {
                    fs::write(root.join(name), b"old").unwrap();
                    Named {
                        path: name.as_bytes().to_vec(),
                        depth: Depth::Tree,
                    }
                })
                .collect();
            keep_named(&mut writer, &named, Budget::default()).unwrap();
            writer.commit().unwrap().unwrap();
        }
        let (status, listed) = serve(home.path(), "GET", LIST, b"");
        assert_eq!(status, 200);
        let calls = listed["sessions"][0]["calls"].as_array().unwrap();
        assert_eq!(calls.len(), 2);
        for call in calls {
            assert_eq!(call["restore_paths"], 3, "{call}");
        }
    }

    #[test]
    fn an_unknown_call_or_session_is_not_found() {
        let home = tempfile::tempdir().unwrap();
        for body in [
            &br#"{"call":"00000000000000000001-abcdef01"}"#[..],
            br#"{"session":"0123"}"#,
        ] {
            let (status, answer) = serve(home.path(), "POST", RESTORE, body);
            assert_eq!(status, 404);
            assert_eq!(answer["code"], "undo_not_found");
        }
        let (status, listed) = serve(home.path(), "GET", LIST, b"");
        assert_eq!(status, 200);
        assert_eq!(listed["sessions"], json!([]));
    }

    #[test]
    fn the_listing_keeps_the_newest_calls_and_every_session_total() {
        let home = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path().canonicalize().unwrap();
        fs::write(root.join("notes-synthetic.txt"), b"old").unwrap();
        let journal = Journal::open(home.path()).unwrap();
        let named = [Named {
            path: b"notes-synthetic.txt".to_vec(),
            depth: Depth::Tree,
        }];
        let mut calls = Vec::new();
        for _ in 0..LIST_CALLS + 2 {
            let mut writer = journal.begin("session-y", &root, Origin::Run).unwrap();
            keep_named(&mut writer, &named, Budget::default()).unwrap();
            calls.push(writer.commit().unwrap().unwrap());
        }
        let (status, listed) = serve(home.path(), "GET", LIST, b"");
        assert_eq!(status, 200);
        let session = &listed["sessions"][0];
        assert_eq!(session["call_count"], LIST_CALLS + 2);
        assert_eq!(session["run_paths"], LIST_CALLS + 2);
        let shown = session["calls"].as_array().unwrap();
        assert_eq!(shown.len(), LIST_CALLS);
        // The newest call leads, even when calls share a second.
        assert_eq!(shown[0]["call"], calls.last().unwrap().as_str());
        assert!(!shown.iter().any(|call| call["call"] == calls[0].as_str()));
    }
}
