#![cfg(unix)]

//! A listing glob that ends in `/` outside the workspace.
//!
//! `ls -d ~/work/*` was allowed and `ls -d ~/work/*/` was reviewed: the slash
//! left the leaf proof an empty pattern. The slash only keeps the matches that
//! are directories, so the listing is a subset of the bare pattern's and is
//! screened the same way. A matched link keeps the review, because the slash
//! makes `ls -l` and `du` follow it.

use guard_command::pretool::evaluate_pre_tool_envelope_with_context;
use serde_json::json;

#[test]
fn a_leaf_glob_ending_in_a_slash_lists_like_the_bare_glob() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/leaf-glob-directory-fixtures")
        .join(format!("fixture-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for directory in [
        "home/work/one",
        "home/work/two",
        "home/linked/plain",
        "home/.ssh",
        "home/app",
    ] {
        std::fs::create_dir_all(root.join(directory)).unwrap();
    }
    let root = std::fs::canonicalize(&root).unwrap();
    let home = root.join("home");
    std::fs::write(home.join("work/notes.txt"), "notes\n").unwrap();
    std::fs::write(home.join(".ssh/config"), "Host x\n").unwrap();
    std::os::unix::fs::symlink(home.join(".ssh"), home.join("linked/keys")).unwrap();
    let home_text = home.to_str().unwrap();
    let cwd = home.join("app");
    let cwd = cwd.to_str().unwrap();
    for harness in ["codex", "omp", "claude-code"] {
        for (command, allowed) in [
            ("ls -d ~/work/*".to_owned(), true),
            ("ls -d ~/work/*/".to_owned(), true),
            ("ls ~/work/*/".to_owned(), true),
            ("ls -la ~/work/o*/".to_owned(), true),
            ("ls -d ~/work/*//".to_owned(), true),
            ("du -sh ~/work/*/".to_owned(), true),
            (format!("ls -d {home_text}/work/*/"), true),
            // The slash makes `ls -l` follow a matched link into what it names.
            ("ls -ld ~/linked/*/".to_owned(), false),
            ("du -sh ~/linked/*/".to_owned(), false),
            // The bare pattern's screens still hold.
            ("ls -d ~/.ss*/".to_owned(), false),
            ("ls -R ~/work/*/".to_owned(), false),
            ("ls -d ~/*/".to_owned(), false),
        ] {
            let result = evaluate_pre_tool_envelope_with_context(
                harness,
                "PreToolUse",
                &json!({"tool_name":"bash", "tool_input":{"command":command}}),
                None,
                None,
                Some(home_text),
                Some(cwd),
            );
            assert_eq!(
                result.minimum_action == "allow",
                allowed,
                "{harness}: {command} => {} / {}",
                result.minimum_action,
                result.reason_code
            );
        }
    }
    let _ = std::fs::remove_dir_all(&root);
}
