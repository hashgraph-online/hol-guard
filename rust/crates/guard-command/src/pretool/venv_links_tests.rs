use super::*;
use base64::Engine;
use sha2::Digest;

fn project() -> (tempfile::TempDir, PathBuf, Vec<PathBuf>) {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let environment = root.join(".venv");
    std::fs::create_dir_all(environment.join("bin")).unwrap();
    std::fs::write(environment.join("bin/ruff"), "#!/bin/sh\n").unwrap();
    std::fs::write(environment.join("pyvenv.cfg"), "home = /usr/bin\n").unwrap();
    std::fs::write(root.join("Makefile"), "check:\n\tpytest -q\n").unwrap();
    std::fs::write(root.join("run.sh"), "python3 -m tool\n").unwrap();
    std::fs::write(root.join("build.sh"), "echo built\n").unwrap();
    std::fs::write(
        root.join("package.json"),
        r#"{"scripts":{"test":"node --test"}}"#,
    )
    .unwrap();
    (directory, root, vec![environment])
}

#[test]
fn only_a_command_that_can_use_the_environment_asks_early() {
    let (_directory, root, environments) = project();
    for command in [
        "python3 -m pytest",
        "pytest -q",
        "uv run tool",
        "ruff check .",
        ".venv/bin/anything",
        "source .venv/bin/activate && go test",
        "make check",
        "./run.sh",
        "bash run.sh",
    ] {
        assert!(uses_environment(command, &root, &environments), "{command}");
    }
    for command in [
        "npm test",
        "node --test a.test.js",
        "grep -r value src",
        "./build.sh",
        "cargo build",
    ] {
        assert!(
            !uses_environment(command, &root, &environments),
            "{command}"
        );
    }
}

#[test]
fn past_a_read_bound_a_command_may_use_python() {
    let (_directory, root, environments) = project();
    let large = "#\n".repeat(40 * 1024);
    std::fs::write(root.join("large.sh"), &large).unwrap();
    std::fs::write(root.join("large.log"), &large).unwrap();
    assert!(uses_environment("./large.sh", &root, &environments));
    assert!(!uses_environment(
        "grep value large.log",
        &root,
        &environments
    ));
    let many: Vec<_> = (0..=MAX_SCRIPTS).map(|n| format!("part-{n}.txt")).collect();
    for name in &many {
        std::fs::write(root.join(name), "text\n").unwrap();
    }
    assert!(uses_environment(
        &format!("cat {}", many.join(" ")),
        &root,
        &environments
    ));
}

#[test]
fn entry_turned_on_asks_first_for_python_that_cannot_read_its_packages() {
    use crate::contained_entry::{write, Gate};
    use crate::pretool::workspace_contained_tests::{controls, host, workspace};

    let ws = workspace("venv-entry", true);
    let home = tempfile::tempdir().unwrap();
    let gate = Gate::new(["omp".to_owned()].into_iter().collect()).unwrap();
    write(home.path(), &gate).unwrap();
    let store = tempfile::tempdir_in(ws.parent().unwrap()).unwrap();
    let site = ws.join(".venv/lib/python3.12/site-packages/sample");
    std::fs::create_dir_all(&site).unwrap();
    std::fs::write(ws.join(".venv/pyvenv.cfg"), "home = /usr/bin\n").unwrap();
    // Linked to a store, with no RECORD to vouch for it.
    std::fs::write(store.path().join("core.py"), "VALUE = 1\n").unwrap();
    std::fs::hard_link(store.path().join("core.py"), site.join("core.py")).unwrap();

    let controls = controls();
    let decide = |command: &str| {
        let context = crate::pretool::PathContext {
            guard_home: home.path().to_str(),
            ..crate::pretool::PathContext::for_session(Some("/Users/nobody"), ws.to_str(), None)
        };
        crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
            "omp",
            "PreToolUse",
            &serde_json::json!({"tool_name": "bash", "tool_input": {"command": command}}),
            Some(&controls),
            None,
            context,
            None,
        )
    };
    if !host() {
        return;
    }
    // A script in the workspace, beside a search nothing proves read-only: the
    // sandbox is the only route, and the package is the only thing in its way.
    std::fs::write(ws.join("tool.py"), "print(1)\n").unwrap();
    let run = "rg --no-ignore kept; python3 tool.py data.csv";
    let python = decide(run);
    assert_eq!(python.minimum_action, "review");
    assert_eq!(python.reason, REASON);
    assert_eq!(
        decide("rg --no-ignore TODO").minimum_action,
        "sandbox-required"
    );
    // The quiet neighbor: once its RECORD lists it, the package runs.
    let digest = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(sha2::Sha256::digest("VALUE = 1\n"));
    let record = ws.join(".venv/lib/python3.12/site-packages/sample-1.0.dist-info");
    std::fs::create_dir_all(&record).unwrap();
    std::fs::write(
        record.join("RECORD"),
        format!("sample/core.py,sha256={digest},10\n"),
    )
    .unwrap();
    assert_eq!(decide(run).minimum_action, "sandbox-required");
}
