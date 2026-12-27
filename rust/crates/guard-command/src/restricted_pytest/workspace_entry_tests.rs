//! Contained entry at launch: the sink runs an unshaped command whole only
//! when the user turned entry on, and never anything the text checks keep.
use super::*;
use std::path::Path;

/// A command the classifier does not shape, which contained entry admits.
pub(crate) const RAW: &str = "make -C ../lib";

fn root(name: &str) -> PathBuf {
    let root =
        std::env::temp_dir().join(format!("guard-entry-prepare-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    root.canonicalize().unwrap()
}

fn input(root: &Path, text: &str, entry: bool) -> Input {
    Input {
        text: text.into(),
        workspace: root.into(),
        cwd: root.into(),
        platform: if cfg!(target_os = "macos") {
            "darwin"
        } else {
            "linux"
        }
        .into(),
        search_path: std::env::var("PATH").unwrap_or_default(),
        contained_entry: entry,
        ..Input::default()
    }
}

/// The host runs the workspace sandbox; elsewhere every case is unavailable.
fn host(root: &Path) -> bool {
    match prepare(&input(root, "true", false)) {
        Ok(_) => true,
        Err(error) => {
            assert_eq!(error.reason_code, PYTEST_SANDBOX_UNAVAILABLE_REASON_CODE);
            false
        }
    }
}

#[test]
fn an_unshaped_command_runs_whole_only_with_entry_on() {
    let root = root("whole");
    if !host(&root) {
        return;
    }
    assert!(
        exact_shape(RAW, &root).is_none(),
        "the fixture must be unshaped"
    );
    let refused = prepare(&input(&root, RAW, false)).unwrap_err();
    assert_eq!(refused.reason_code, PYTEST_INVALID_COMMAND_REASON_CODE);

    let plan = prepare(&input(&root, RAW, true)).unwrap();
    assert_eq!(
        plan["command"],
        json!(crate::restricted_pytest::workspace_shell_argv(RAW).unwrap())
    );
    assert_eq!(plan["read_only_roots"], json!([]));
    assert!(plan["bootstrap_git"].is_null() && plan["prefix_command"].is_null());
    assert_eq!(plan["profile_version"], json!(WORKSPACE_PROFILE));
    for capability in ["network", "host-home-read", "workspace-credential-read"] {
        assert!(
            plan["denied_capabilities"]
                .as_array()
                .unwrap()
                .contains(&json!(capability)),
            "{capability}"
        );
    }
}

#[test]
fn entry_still_refuses_what_the_text_checks_keep() {
    let root = root("kept");
    if !host(&root) {
        return;
    }
    let secret = format!("echo DB_PASSWORD={}", ["qeyj", "jicm"].concat());
    for text in [
        "curl -s https://example.invalid/a",
        "sudo touch /opt/x",
        "npm install left-pad",
        "npx cowsay hi",
        secret.as_str(),
    ] {
        if exact_shape(text, &root).is_some() {
            // The classifier route shapes it; its own receipt decides.
            continue;
        }
        let Err(refused) = prepare(&input(&root, text, true)) else {
            panic!("{text}: entry admitted a kept command");
        };
        assert_eq!(
            refused.reason_code, PYTEST_INVALID_COMMAND_REASON_CODE,
            "{text}"
        );
    }
}

#[test]
fn entry_never_widens_a_publish_suffix_or_a_grant() {
    let root = root("suffix");
    if !host(&root) {
        return;
    }
    let mut publish = input(&root, &format!("{RAW} && git push"), true);
    publish.publish_suffix = true;
    assert!(prepare(&publish).is_err());
}

#[test]
fn entry_runs_only_from_the_workspace_root() {
    let root = root("below");
    if !host(&root) {
        return;
    }
    std::fs::create_dir_all(root.join("src")).unwrap();
    let mut below = input(&root, RAW, true);
    below.cwd = root.join("src");
    let refused = prepare(&below).unwrap_err();
    assert_eq!(refused.reason_code, PYTEST_INVALID_WORKSPACE_REASON_CODE);
}
