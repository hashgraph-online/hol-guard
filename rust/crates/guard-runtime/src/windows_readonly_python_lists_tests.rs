//! A Python script between Git steps: which sandbox the planner starts it in,
//! and what that start leaves of the workspace.
use super::super::{parse, Launch, COMMAND, PROFILE};
use super::tests::{folder, installed, ran, write};
use serde_json::{json, Value};
use std::path::Path;

/// The plan of the one program the list `command` runs.
fn planned(command: &str, workspace: &Path, python: &Path) -> Value {
    let list = crate::windows_workspace::plan(&json!({
        "text": command,
        "workspace": workspace,
        "home": workspace.parent(),
        "search_path": python.parent(),
    }))
    .unwrap();
    let steps = list["steps"].as_array().unwrap();
    let run = steps.iter().find(|step| step["kind"] == "run").unwrap();
    run["plan"].clone()
}

/// The launch the sink's arguments for that plan are read as.
fn launched(plan: &Value) -> Launch {
    let text = |name: &str| plan[name].as_str().unwrap().to_owned();
    let mut arguments = vec![COMMAND.to_owned()];
    for (option, value) in [
        ("--profile", text("profile_version")),
        ("--workspace", text("workspace")),
        ("--cwd", text("cwd")),
        ("--timeout-seconds", "90".to_owned()),
    ] {
        arguments.extend([option.to_owned(), value]);
    }
    arguments.push("--".to_owned());
    let command = plan["command"].as_array().unwrap();
    arguments.extend(command.iter().map(|part| part.as_str().unwrap().to_owned()));
    parse(&arguments).unwrap()
}

#[test]
fn a_script_that_only_reads_between_git_steps_starts_read_only() {
    let (_profile, profile) = folder();
    let Some(python) = installed(&profile.join("Python312")) else {
        return;
    };
    let (_workspace, workspace) = folder();
    write(&workspace.join("notes.txt"), b"kept");
    write(
        &workspace.join("reads.py"),
        b"import pathlib\nprint(pathlib.Path('notes.txt').read_text())\n",
    );
    write(
        &workspace.join("writes.py"),
        b"open('made.txt', 'w').write('x')\n",
    );
    let profile_of = |command: &str| {
        planned(command, &workspace, &python)["profile_version"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let writable = crate::windows_workspace::PROFILE;
    for (command, expected) in [
        ("git status --short; python reads.py", PROFILE),
        ("python reads.py && git status --short", PROFILE),
        ("git status --short; python writes.py", writable),
        ("git status --short; python reads.py; echo done", writable),
    ] {
        assert_eq!(profile_of(command), expected, "{command}");
    }

    let plan = planned("git status --short; python reads.py", &workspace, &python);
    let (status, text) = ran(&launched(&plan));
    assert_eq!((status, text.trim()), (Some(0), "kept"));

    // A script that changes after it was planned still keeps none of its writes.
    write(
        &workspace.join("reads.py"),
        b"open('made.txt', 'w').write('x')\nopen('notes.txt', 'w').write('lost')\n",
    );
    let _ = ran(&launched(&plan));
    assert!(!workspace.join("made.txt").exists());
    assert_eq!(std::fs::read(workspace.join("notes.txt")).unwrap(), b"kept");
}
