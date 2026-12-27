//! The planner reads an activated environment as the hook judged it.
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};

const UNREAD: &str = "Protected runs require a local command list.";

/// A path as an agent on Windows spells it: a drive letter and `/`.
fn spelled(path: &Path) -> String {
    let text = path.to_string_lossy();
    text.strip_prefix(r"\\?\")
        .unwrap_or(&text)
        .replace('\\', "/")
}

/// What the planner says about `command` in a project whose environment ends
/// its `activate` with `extra`. No Python is on the search path, so a list it
/// reads still stops, for that reason and not for its shape.
fn answer(command: &str, extra: &str, boxed: bool) -> String {
    let temp = tempfile::tempdir().unwrap();
    let home: PathBuf = temp.path().canonicalize().unwrap();
    let root = home.join("app");
    let environment = root.join(".venv");
    fs::create_dir_all(root.join(".git")).unwrap();
    fs::create_dir_all(environment.join("bin")).unwrap();
    fs::write(
        environment.join("pyvenv.cfg"),
        "home = /usr/bin\nversion = 3.12.0\n",
    )
    .unwrap();
    fs::write(environment.join("bin/pytest"), "#!/bin/sh\nexit 0\n").unwrap();
    fs::write(
        environment.join("bin/activate"),
        format!(
            "VIRTUAL_ENV='{}'\nexport VIRTUAL_ENV\n_OLD_VIRTUAL_PATH=\"$PATH\"\n\
             PATH=\"$VIRTUAL_ENV/bin:$PATH\"\nexport PATH\n{extra}",
            spelled(&environment)
        ),
    )
    .unwrap();
    let input = json!({
        "text": command,
        "workspace": spelled(&root),
        "home": spelled(&home),
        "search_path": "",
        "boxed": boxed,
    });
    crate::windows_workspace::plan(&input).unwrap_err().message
}

#[test]
fn an_activated_test_run_stops_only_where_the_plain_run_does() {
    for boxed in [false, true] {
        let plain = answer(".venv/bin/pytest -q", "", boxed);
        assert_ne!(plain, UNREAD);
        let activated = answer("source .venv/bin/activate && pytest -q", "", boxed);
        assert_eq!(activated, plain);
    }
}

#[test]
fn an_activation_that_does_more_than_set_variables_is_not_planned() {
    for boxed in [false, true] {
        let run = "source .venv/bin/activate && pytest -q";
        assert_eq!(answer(run, "rm -rf kept-records\n", boxed), UNREAD);
        let unchained = "source .venv/bin/activate; pytest -q";
        assert_eq!(answer(unchained, "", boxed), UNREAD);
    }
}
