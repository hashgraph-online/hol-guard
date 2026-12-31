//! A second name of a credential inside a folder a shell search prints from.

use std::path::{Path, PathBuf};

/// A home folder with a key, and two projects: `kept` holds a second name of
/// that key, `plain` holds an ordinary file in the same place.
fn homes() -> (tempfile::TempDir, PathBuf) {
    let root = tempfile::Builder::new()
        .prefix("guard-linked-search")
        .tempdir()
        .expect("temp root");
    let home = crate::runtime_read_paths::canonicalize_text(root.path()).expect("canonical home");
    std::fs::create_dir_all(home.join(".ssh")).expect("store");
    std::fs::write(home.join(".ssh/id_ed25519"), "placeholder key text\n").expect("key");
    for project in ["kept", "plain"] {
        let src = home.join("work").join(project).join("src");
        std::fs::create_dir_all(&src).expect("project");
        std::fs::write(src.join("app.py"), "print('hello')\n").expect("source");
    }
    std::fs::hard_link(
        home.join(".ssh/id_ed25519"),
        home.join("work/kept/src/notes.txt"),
    )
    .expect("second name");
    std::fs::write(home.join("work/plain/src/notes.txt"), "a note\n").expect("note");
    (root, home)
}

fn action(command: &str, home: &Path, cwd: &Path) -> String {
    tool_action("Bash", serde_json::json!({"command": command}), home, cwd)
}

fn tool_action(tool: &str, input: serde_json::Value, home: &Path, cwd: &Path) -> String {
    crate::pretool::evaluate_pre_tool_envelope_with_context(
        "claude-code",
        "PreToolUse",
        &serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": tool,
            "tool_input": input,
        }),
        None,
        None,
        home.to_str(),
        cwd.to_str(),
    )
    .minimum_action
    .to_string()
}

#[test]
fn a_search_that_prints_a_linked_key_is_held() {
    let (_root, home) = homes();
    for command in [
        "grep -rn . .",
        "grep -rn \"\" src",
        "grep -rnv zzz src",
        "grep -rn placeholder src",
        "grep -d recurse -n key src",
        "rg -n . src",
        "rg -n \"\" src",
        "rg -n -e zzz -e key src",
        "rg -l --json key src",
        "grep -n . src/*",
        "grep -n . src/*.txt",
        "rg -n . src/*",
    ] {
        assert_ne!(
            action(command, &home, &home.join("work/kept")),
            "allow",
            "{command}"
        );
    }
    for command in ["grep -rn . ../kept", "grep -rn . ../kept/src"] {
        assert_ne!(
            action(command, &home, &home.join("work/plain")),
            "allow",
            "{command}"
        );
    }
}

#[test]
fn a_search_that_cannot_print_the_linked_key_is_allowed() {
    let (_root, home) = homes();
    for command in [
        "grep -rn hello src",
        "grep -rln . src",
        "rg -n hello src",
        "rg -l key src",
        "rg --files src",
        "grep -n hello src/*",
        "grep -d skip -n . src",
    ] {
        assert_eq!(
            action(command, &home, &home.join("work/kept")),
            "allow",
            "{command}"
        );
    }
    for command in ["grep -rn . src", "rg -n . src", "grep -rn key src"] {
        assert_eq!(
            action(command, &home, &home.join("work/plain")),
            "allow",
            "{command}"
        );
    }
}

#[test]
fn a_built_in_search_answers_as_the_shell_does() {
    let (_root, home) = homes();
    let search = |project: &str, pattern: &str, mode: &str| {
        let cwd = home.join("work").join(project);
        let input = serde_json::json!({"pattern": pattern, "path": "src", "output_mode": mode});
        tool_action("Grep", input, &home, &cwd)
    };
    assert_ne!(search("kept", "key", "content"), "allow");
    assert_eq!(search("kept", "hello", "content"), "allow");
    assert_eq!(search("plain", "key", "content"), "allow");
}

#[test]
fn a_gnupg_lock_file_is_not_a_second_name_of_a_key() {
    let (_root, home) = homes();
    let store = home.join(".gnupg");
    std::fs::create_dir_all(&store).expect("store");
    std::fs::write(store.join("pubring.kbx.lock"), "4242\n").expect("lock");
    let lock = store.join(".#lk0x0000000000000001.host.4242");
    std::fs::hard_link(store.join("pubring.kbx.lock"), lock).expect("lock name");
    let found = |home: &Path| super::credentials(&home.join("work/plain"), Some(home));
    std::fs::remove_file(home.join("work/kept/src/notes.txt")).expect("one name left");
    assert!(found(&home).is_empty());
    std::fs::write(store.join("secring.gpg"), "placeholder\n").expect("key");
    std::fs::hard_link(store.join("secring.gpg"), store.join("copy.lock")).expect("second name");
    assert!(!found(&home).is_empty());
}

#[test]
fn a_credential_elsewhere_in_the_project_is_found() {
    let (_root, home) = homes();
    let work = home.join("work");
    for (project, secret, git) in [
        ("sibling", "config/deploy/.env", true),
        ("beside", ".env", false),
    ] {
        let base = work.join(project);
        std::fs::create_dir_all(base.join("src")).expect("source");
        std::fs::create_dir_all(base.join(secret).parent().expect("folder")).expect("folder");
        if git {
            std::fs::create_dir_all(base.join(".git")).expect("repository");
        }
        std::fs::write(base.join(secret), "KEY=placeholder\n").expect("secret");
        std::fs::write(base.join("src/notes.txt"), "a note\n").expect("note");
        assert_eq!(action("grep -rn . src", &home, &base), "allow", "{project}");
        std::fs::hard_link(base.join(secret), base.join("src/linked.txt")).expect("second name");
        for command in ["grep -rn . src", "rg -n . src"] {
            assert_ne!(
                action(command, &home, &base),
                "allow",
                "{project}: {command}"
            );
        }
    }
}

#[test]
fn a_linked_vault_token_is_found() {
    let (_root, home) = homes();
    let plain = home.join("work/plain");
    std::fs::write(home.join(".vault-token"), "placeholder\n").expect("token");
    assert_eq!(action("grep -rn . src", &home, &plain), "allow");
    std::fs::hard_link(home.join(".vault-token"), plain.join("src/linked.txt")).expect("link");
    assert_ne!(action("grep -rn . src", &home, &plain), "allow");
}

#[test]
fn a_credential_linked_under_its_own_name_is_left_to_the_name_checks() {
    let (_root, home) = homes();
    let env = home.join("work/plain/.env");
    std::fs::write(&env, "KEY=placeholder\n").expect("secret");
    let copy = home.join("work/plain/src/.env");
    std::fs::hard_link(&env, &copy).expect("second checkout");
    let linked = super::credentials(&home.join("work/plain"), Some(&home));
    assert!(!linked.is_empty());
    assert!(!linked.hold(&copy));
}
