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
fn a_wildcard_that_names_a_folder_reads_only_what_it_names() {
    let (_root, home) = homes();
    let project = home.join("work/kept");
    std::fs::create_dir_all(project.join("tests/unit-a")).expect("tests");
    std::fs::write(project.join("tests/unit-a/case.txt"), "a case\n").expect("case");
    std::fs::create_dir_all(project.join("tests/{unit,none}-b")).expect("braces");
    // The linked note is elsewhere in the project, out of the wildcard's reach.
    for command in [
        "rg -n case tests/unit-*",
        "rg -n . tests/unit-?",
        "grep -rn . tests/unit-*",
    ] {
        assert_eq!(action(command, &home, &project), "allow", "{command}");
    }
    // These may leave the search without a folder, or name the linked one.
    for command in [
        "rg -n . tests/none-*",
        "grep -rn . tests/none-*",
        "rg -n . tests/{unit,none}-b*",
        "rg -n . sr*",
        "grep -rn . sr*",
        "rg -n . tests/unit-* src",
        "rg -n . tests/unit-* sr*",
        // Without its pattern the search loses the folder.
        "rg -n k?y tests/unit-*",
        "grep -rn k?y tests/unit-*",
        "grep -rn [a-z] tests/unit-*",
    ] {
        assert_ne!(action(command, &home, &project), "allow", "{command}");
    }
    // A name that reads as an option leaves no folder either.
    std::fs::write(project.join("-n"), "").expect("option name");
    for command in ["rg -n . -*", "rg -n . ?n"] {
        assert_ne!(action(command, &home, &project), "allow", "{command}");
    }
}

#[test]
fn a_folder_named_like_the_wildcard_does_not_hide_the_others() {
    let (_root, home) = homes();
    for (name, linked) in [("kept", true), ("plain", false)] {
        let project = home.join("work").join(name);
        for folder in ["tests/unit-*", "tests/unit-a"] {
            std::fs::create_dir_all(project.join(folder)).expect("tests");
            std::fs::write(project.join(folder).join("case.txt"), "a case\n").expect("case");
        }
        if linked {
            std::fs::hard_link(
                home.join(".ssh/id_ed25519"),
                project.join("tests/unit-a/note.txt"),
            )
            .expect("second name");
        }
        for command in ["rg -n . tests/unit-*", "grep -rn . tests/unit-*"] {
            let allowed = action(command, &home, &project) == "allow";
            assert_eq!(allowed, !linked, "{command} in {name}");
        }
    }
}

#[test]
fn a_step_up_behind_a_wildcard_is_followed() {
    let (_root, home) = homes();
    let project = home.join("work/kept");
    std::fs::create_dir_all(project.join("tests/unit-a")).expect("tests");
    for command in [
        "rg -n . tests/unit-*/../../src",
        "grep -rn . tests/unit-*/../../src",
    ] {
        assert_ne!(action(command, &home, &project), "allow", "{command}");
    }
}

#[test]
fn a_wildcard_is_sure_only_while_no_other_step_changes_its_match() {
    let (_root, home) = homes();
    let project = home.join("work/kept");
    std::fs::create_dir_all(project.join("tests/unit-a")).expect("tests");
    std::fs::write(project.join("tests/unit-a/case.txt"), "a case\n").expect("case");
    let context = crate::pretool::PathContext {
        home_dir: home.to_str(),
        cwd: project.to_str(),
        ..Default::default()
    };
    let prints = |command: &str| {
        let model = crate::parse_command(&crate::CommandModelRequestV1 {
            command: command.to_owned(),
            dialect: "posix".to_owned(),
            transport: "shell_string".to_owned(),
            extraction_provenance: "guard-shell".to_owned(),
        })
        .expect("model");
        // A command that is not read into steps has no search to clear.
        model
            .segments
            .iter()
            .find(|step| step.executable.as_deref() == Some("rg"))
            .is_none_or(|search| super::prints_linked_credential(&model, search, context))
    };
    for command in [
        "rg -n . tests/unit-*",
        "pwd; rg -n . tests/unit-*",
        "rg -n . tests/unit-* | head -5",
    ] {
        assert!(!prints(command), "{command}");
    }
    for command in [
        "rm -rf tests/unit-a; rg -n . tests/unit-*",
        "mv tests/unit-a old && rg -n . tests/unit-*",
        "shopt -s nullglob; rg -n . tests/unit-*",
        "echo $(rm -rf tests/unit-a); rg -n . tests/unit-*",
        "python3 clean.py; rg -n . tests/unit-*",
    ] {
        assert!(prints(command), "{command}");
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
    let found = |home: &Path| super::credentials(&home.join("work/plain"), None, Some(home));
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
fn every_credential_file_of_the_home_folder_is_known() {
    let (_root, home) = homes();
    let plain = home.join("work/plain");
    let alias = plain.join("src/linked.txt");
    for name in [
        ".vault-token",
        ".yarnrc.yml",
        ".my.cnf",
        "identity.p12",
        ".env.local",
    ] {
        std::fs::write(home.join(name), "placeholder\n").expect("token");
        assert_eq!(action("grep -rn . src", &home, &plain), "allow", "{name}");
        std::fs::hard_link(home.join(name), &alias).expect("link");
        for command in ["grep -rn . src", "cat src/linked.txt"] {
            assert_ne!(action(command, &home, &plain), "allow", "{name}: {command}");
        }
        std::fs::remove_file(&alias).expect("unlink");
    }
}

#[test]
fn the_deepest_key_of_each_store_is_known() {
    let (_root, home) = homes();
    let plain = home.join("work/plain");
    let alias = plain.join("src/linked.txt");
    for name in [
        ".docker/contexts/tls/0a1b/docker/key.pem",
        ".config/gcloud/legacy_credentials/account/adc.json",
        ".aws/sso/cache/token.json",
        ".gnupg/private-keys-v1.d/0A1B.key",
    ] {
        let path = home.join(name);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("store");
        std::fs::write(&path, "placeholder\n").expect("key");
        assert_eq!(action("grep -rn . src", &home, &plain), "allow", "{name}");
        std::fs::hard_link(&path, &alias).expect("link");
        for command in ["grep -rn . src", "cat src/linked.txt"] {
            assert_ne!(action(command, &home, &plain), "allow", "{name}: {command}");
        }
        std::fs::remove_file(&alias).expect("unlink");
    }
}

#[test]
fn a_crowded_store_does_not_hide_the_home_folders_files() {
    let (_root, home) = homes();
    let plain = home.join("work/plain");
    let alias = plain.join("src/linked.txt");
    for number in 0..20_001 {
        std::fs::write(home.join(format!(".ssh/{number}")), "").expect("entry");
    }
    for name in [".my.cnf", "identity.p12"] {
        std::fs::write(home.join(name), "placeholder\n").expect("credential");
        std::fs::hard_link(home.join(name), &alias).expect("link");
        assert_ne!(action("grep -rn . src", &home, &plain), "allow", "{name}");
        std::fs::remove_file(&alias).expect("unlink");
    }
}

#[test]
fn a_listing_turned_into_a_search_is_read_as_one() {
    let (_root, home) = homes();
    let kept = home.join("work/kept");
    assert_eq!(action("rg --files", &home, &kept), "allow");
    assert_ne!(action("rg --files --json . src", &home, &kept), "allow");
    assert_ne!(action("rg --files --json .", &home, &kept), "allow");
}

#[test]
fn a_credential_that_is_a_symbolic_link_counts_as_its_target() {
    let (_root, home) = homes();
    let plain = home.join("work/plain");
    std::fs::create_dir_all(home.join("data")).expect("data");
    std::fs::write(home.join("data/value"), "placeholder\n").expect("value");
    std::os::unix::fs::symlink("../data/value", home.join(".ssh/id_rsa")).expect("store link");
    assert_eq!(action("grep -rn . src", &home, &plain), "allow");
    std::fs::hard_link(home.join("data/value"), plain.join("src/linked.txt")).expect("link");
    assert_ne!(action("grep -rn . src", &home, &plain), "allow");
}

#[test]
fn a_key_linked_as_a_test_fixture_is_held() {
    let (_root, home) = homes();
    let fixtures = home.join("work/plain/tests/fixtures");
    std::fs::create_dir_all(&fixtures).expect("fixtures");
    std::fs::hard_link(home.join(".ssh/id_ed25519"), fixtures.join("id_rsa")).expect("link");
    let linked = super::credentials(&home.join("work/plain"), None, Some(&home));
    assert!(linked.hold(&fixtures.join("id_rsa")));
}

#[test]
fn a_nested_search_without_git_reads_the_working_folder() {
    let (_root, home) = homes();
    let plain = home.join("work/plain");
    std::fs::create_dir_all(plain.join("src/a/b")).expect("nested");
    std::fs::write(plain.join(".env"), "KEY=placeholder\n").expect("secret");
    std::fs::hard_link(plain.join(".env"), plain.join("src/a/b/linked.txt")).expect("link");
    assert_ne!(action("grep -rn . src/a/b", &home, &plain), "allow");
}

#[test]
fn a_credential_linked_under_its_own_name_is_left_to_the_name_checks() {
    let (_root, home) = homes();
    let env = home.join("work/plain/.env");
    std::fs::write(&env, "KEY=placeholder\n").expect("secret");
    let copy = home.join("work/plain/src/.env");
    std::fs::hard_link(&env, &copy).expect("second checkout");
    let linked = super::credentials(&home.join("work/plain"), None, Some(&home));
    assert!(!linked.is_empty());
    assert!(!linked.hold(&copy));
}

#[test]
fn a_symbolic_link_to_the_second_name_is_followed() {
    let (_root, home) = homes();
    let kept = home.join("work/kept");
    std::fs::create_dir_all(kept.join("links")).expect("links");
    std::fs::write(kept.join("links/a.txt"), "a note\n").expect("note");
    std::os::unix::fs::symlink("../src/notes.txt", kept.join("links/l.txt")).expect("file link");
    assert_ne!(action("grep -n . links/*", &home, &kept), "allow");
    std::fs::remove_file(kept.join("links/l.txt")).expect("unlink");
    std::os::unix::fs::symlink("../src", kept.join("links/d")).expect("folder link");
    std::os::unix::fs::symlink("../links", kept.join("links/loop")).expect("loop");
    for command in ["grep -Rn . links", "rg -nL . links"] {
        assert_ne!(action(command, &home, &kept), "allow", "{command}");
    }
}

#[test]
fn the_last_output_option_decides_what_ripgrep_prints() {
    let words = |line: &str| line.split(' ').map(str::to_owned).collect::<Vec<_>>();
    let names = |line: &str| super::Reading::of(&words(line), true).names_only;
    assert!(names("--json -l key src"));
    assert!(!names("-l --json key src"));
    assert!(names("-l -e --json src"));
    assert!(names("--json --files src"));
    assert!(!names("--files --json key"));
}
