//! The box reads the approved text as bash does, on a host whose `/bin/sh` is
//! another shell as well.

use super::*;

fn boxed(label: &str) -> Option<Fixture> {
    let fixture = Fixture::new(label, Some("omp"));
    fixture.sandboxed().then_some(fixture)
}

#[test]
fn bash_only_text_runs_as_written_and_keeps_its_exit_status() {
    let Some(fixture) = boxed("entry-run-bash") else {
        return;
    };
    for (command, status, output) in [
        (
            "if [[ a == a* ]]; then echo yes > out; else echo no > out; fi",
            0,
            "yes\n",
        ),
        ("a[1]=two; echo \"${a[1]}\" > out; exit 5", 5, "two\n"),
        (
            "set -o pipefail; false | cat; rc=$?; echo \"$rc\" > out; false | cat",
            1,
            "1\n",
        ),
        (
            "false | tail -5; echo \"${PIPESTATUS[0]}\" > out; exit 4",
            4,
            "1\n",
        ),
        ("echo {1..3} > out", 0, "1 2 3\n"),
    ] {
        let _ = std::fs::remove_file(fixture.workspace.join("out"));
        let ran = fixture.run(command).unwrap_or_else(|_| panic!("{command}"));
        assert_eq!(ran, status, "{command}");
        assert_eq!(fixture.written("out"), output, "{command}");
    }
}

/// Guard keeps the review of a list assignment, so it never reaches the box on
/// its own; the shell the box starts still has to read one.
#[test]
fn the_boxes_shell_reads_a_list_assignment() {
    let argv = guard_command::restricted_pytest::workspace_shell_argv(
        "a=(one two); echo \"${a[1]}\"; exit 5",
    )
    .expect("a shell");
    let ran = std::process::Command::new(&argv[0])
        .args(&argv[1..])
        .output()
        .unwrap();
    assert_eq!(ran.status.code(), Some(5));
    assert_eq!(ran.stdout, b"two\n");
}

const CHILD: &str = "ENTRY_RUN_UNDER_BASH_ENV";

/// The caller's environment names a startup file in the workspace, for the box
/// and for the shell itself. Runs in a test process of its own.
#[test]
fn a_startup_file_in_the_workspace_is_not_run() {
    if std::env::var_os(CHILD).is_none() {
        let module = module_path!().split_once("::").unwrap().1;
        let name = format!("{module}::a_startup_file_in_the_workspace_is_not_run");
        let root = tempfile::tempdir().unwrap();
        let startup = root.path().join("startup.sh");
        std::fs::write(&startup, "echo ran > started\n").unwrap();
        let ran = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &name, "--test-threads", "1"])
            .env(CHILD, "1")
            .env("BASH_ENV", &startup)
            .env("ENV", &startup)
            .status()
            .unwrap();
        assert!(ran.success());
        return;
    }
    let startup = std::env::var_os("BASH_ENV").unwrap();
    // The shell itself, handed the variable: POSIX mode is what ignores it.
    let argv = guard_command::restricted_pytest::workspace_shell_argv("true").expect("bash");
    let folder = tempfile::tempdir().unwrap();
    let started = |argv: &[String]| {
        let ran = std::process::Command::new(&argv[0])
            .args(&argv[1..])
            .current_dir(folder.path())
            .status()
            .unwrap();
        assert!(ran.success());
        folder.path().join("started").exists()
    };
    assert!(!started(&argv));
    let plain: Vec<String> = argv
        .iter()
        .filter(|word| *word != "--posix")
        .cloned()
        .collect();
    assert!(started(&plain), "the file must be one plain bash would run");

    let Some(fixture) = boxed("entry-run-bash-env") else {
        return;
    };
    let own = fixture.workspace.join("startup.sh");
    std::fs::copy(&startup, &own).unwrap();
    std::env::set_var("BASH_ENV", &own);
    std::env::set_var("ENV", &own);
    assert_eq!(fixture.run("echo ok > out").ok(), Some(0));
    assert_eq!(fixture.written("out"), "ok\n");
    assert_eq!(fixture.written("started"), "");
}

#[test]
fn a_plan_that_names_another_shell_is_refused() {
    let Some(fixture) = boxed("entry-run-other-shell") else {
        return;
    };
    let workspace = fixture.workspace.to_str().unwrap();
    let plan = |argv: Option<Value>| {
        let reply = guard_command::restricted_pytest::evaluate(
            "prepare_workspace_contained",
            &json!({
                "text": "true",
                "workspace": workspace,
                "cwd": workspace,
                "platform": HOST_PLATFORM,
                "search_path": std::env::var("PATH").unwrap_or_default(),
                "contained_entry": true,
            }),
        );
        let mut plan = reply["value"].clone();
        if let Some(argv) = argv {
            plan["command"] = argv;
        }
        super::super::super::plan_check::validated_plan(plan, "true", workspace, false, None, None)
            .is_ok()
    };
    assert!(plan(None));
    for argv in [
        json!(["/bin/sh", "-c", "true"]),
        json!(["/bin/bash", "-c", "true"]),
        json!(["/bin/bash", "--posix", "-c", "true", "x"]),
    ] {
        assert!(!plan(Some(argv.clone())), "{argv}");
    }
}

#[cfg(test)]
#[path = "contained_workspace_sink_entry_server_tests.rs"]
mod server_tests;
