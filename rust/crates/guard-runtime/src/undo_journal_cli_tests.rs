use super::*;

fn args(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

#[test]
fn parses_each_action() {
    let list = parse(&args(&["list", "--guard-home", "/g"])).unwrap();
    assert_eq!(list.action, Some(Action::List));
    let call = parse(&args(&[
        "restore",
        "--call=c1",
        "--guard-home",
        "/g",
        "--json",
    ]))
    .unwrap();
    assert_eq!(
        call.action,
        Some(Action::Restore(Target::Call("c1".into())))
    );
    assert!(call.json);
    let path = parse(&args(&[
        "restore",
        "--path",
        "docs/a.txt",
        "--guard-home",
        "/g",
    ]))
    .unwrap();
    assert_eq!(
        path.action,
        Some(Action::Restore(Target::Path(PathBuf::from("docs/a.txt"))))
    );
}

#[test]
fn refuses_unclear_requests() {
    for bad in [
        &["--guard-home", "/g"][..],
        &["restore", "--guard-home", "/g"],
        &[
            "restore",
            "--call",
            "a",
            "--session",
            "b",
            "--guard-home",
            "/g",
        ],
        &["list", "--call", "a", "--guard-home", "/g"],
        &["restore", "--call", "a"],
        &["restore", "--call", "--json", "--guard-home", "/g"],
        &["list", "list", "--guard-home", "/g"],
        &["remove", "--guard-home", "/g"],
    ] {
        assert!(parse(&args(bad)).is_err(), "{bad:?}");
    }
    assert!(parse(&args(&["--help"])).unwrap().help);
}

#[cfg(unix)]
mod journaled {
    use std::fs;

    use guard_undo_journal::capture::{keep_named, Depth, Named};
    use guard_undo_journal::record::Origin;
    use guard_undo_journal::store::Journal;
    use guard_undo_journal::Budget;

    use super::*;

    fn run_in(home: &std::path::Path, cwd: &std::path::Path, items: &[&str]) -> (i32, String) {
        let mut argv = args(items);
        argv.extend(["--guard-home".to_owned(), home.display().to_string()]);
        let options = parse(&argv).unwrap();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = execute(&options, Some(cwd), &mut out, &mut err);
        let mut text = String::from_utf8(out).unwrap();
        text.push_str(&String::from_utf8(err).unwrap());
        (code, text)
    }

    #[test]
    fn lists_counts_and_restores_a_relative_path() {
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
        keep_named(&mut writer, &root, &named, Budget::default()).unwrap();
        let call = writer.commit().unwrap().unwrap();
        fs::write(root.join("notes-synthetic.txt"), b"new").unwrap();

        let (code, listed) = run_in(home.path(), &root, &["list"]);
        assert_eq!(code, 0);
        assert!(listed.contains(&call));
        assert!(listed.contains("1 paths"));
        assert!(!listed.contains("notes-synthetic"));

        let (code, restored) = run_in(
            home.path(),
            &root,
            &["restore", "--path", "notes-synthetic.txt", "--json"],
        );
        assert_eq!(code, 0, "{restored}");
        let report: Value = serde_json::from_str(restored.trim()).unwrap();
        assert_eq!(report["restored"], 1);
        assert!(!restored.contains("notes-synthetic"));
        assert_eq!(fs::read(root.join("notes-synthetic.txt")).unwrap(), b"old");

        // The restore kept what it replaced, so undoing it brings back "new".
        let undo = report["undo"].as_str().unwrap().to_owned();
        let (code, _) = run_in(home.path(), &root, &["restore", "--call", &undo]);
        assert_eq!(code, 0);
        assert_eq!(fs::read(root.join("notes-synthetic.txt")).unwrap(), b"new");
    }

    #[test]
    fn an_unknown_target_is_not_found() {
        let home = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        for target in [
            &[
                "restore",
                "--call",
                "00000000000000000001-abcdef01",
                "--json",
            ][..],
            &["restore", "--session", "0123", "--json"],
            &["restore", "--path", "missing.txt", "--json"],
        ] {
            let (code, text) = run_in(home.path(), workspace.path(), target);
            assert_eq!(code, 1);
            assert!(text.contains("undo_not_found"), "{target:?}: {text}");
        }
        let (code, text) = run_in(home.path(), workspace.path(), &["list"]);
        assert_eq!(code, 0);
        assert_eq!(text, "The undo journal is empty.\n");
    }
}
