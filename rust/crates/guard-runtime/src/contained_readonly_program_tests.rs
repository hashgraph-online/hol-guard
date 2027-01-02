use super::*;

fn words(command: &[&str]) -> Vec<String> {
    command.iter().map(|word| (*word).to_owned()).collect()
}

fn project(manifest: &str) -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let workspace = directory.path().canonicalize().unwrap();
    std::fs::write(workspace.join("package.json"), manifest).unwrap();
    (directory, workspace)
}

#[test]
fn a_package_managers_own_test_script_is_a_package_run() {
    assert_eq!(
        plain_program("npm test"),
        Some((words(&["npm", "test"]), None, Kind::Package))
    );
    assert_eq!(
        plain_program("timeout 30 pnpm run test"),
        Some((words(&["pnpm", "run", "test"]), Some(30), Kind::Package))
    );
    assert_eq!(plain_program("CI=1 npm test"), None);
}

#[test]
fn a_package_test_runs_as_the_runner_its_script_spells() {
    let (_directory, workspace) = project(r#"{"scripts":{"test":"node --test"}}"#);
    let (argv, kind, _) = package_test(
        &words(&["npm", "test", "--", "a.test.js"]),
        &workspace,
        &workspace,
    )
    .unwrap();
    assert_eq!(argv, words(&["node", "--test", "a.test.js"]));
    assert_eq!(kind, Kind::NodeTest);
    let (_directory, workspace) = project(r#"{"scripts":{"test":"vitest run"}}"#);
    let (argv, kind, _) = package_test(&words(&["npm", "test"]), &workspace, &workspace).unwrap();
    assert_eq!(argv, words(&["vitest", "run"]));
    assert_eq!(kind, Kind::Vitest);
}

#[test]
fn a_package_test_below_the_workspace_reads_its_own_manifest() {
    let (_directory, workspace) = project(r#"{"scripts":{"test":"vitest run"}}"#);
    let (own, bare) = (workspace.join("own"), workspace.join("bare"));
    std::fs::create_dir(&own).unwrap();
    std::fs::create_dir(&bare).unwrap();
    let npm = words(&["npm", "test"]);
    let script = |text: &str| {
        let manifest = json!({ "scripts": { "test": text } }).to_string();
        std::fs::write(own.join("package.json"), manifest).unwrap();
    };
    script("node --test");
    let (argv, kind, from) = package_test(&npm, &workspace, &own).unwrap();
    assert_eq!(from, own);
    assert_eq!((argv, kind), (words(&["node", "--test"]), Kind::NodeTest));
    // With no manifest of its own, the script runs where the manifest is.
    let (argv, _, from) = package_test(&npm, &workspace, &bare).unwrap();
    assert_eq!(from, workspace);
    assert_eq!(argv, words(&["vitest", "run"]));
    // A harmful script below is refused, whatever the workspace's own says.
    script("node --test && rm -rf ../src");
    assert!(package_test(&npm, &workspace, &own).is_err());
}

#[test]
fn a_package_test_the_runner_cannot_read_is_refused() {
    for manifest in [
        r#"{"scripts":{"test":"node --test","pretest":"node setup.js"}}"#,
        r#"{"scripts":{"test":"node --test && rm -rf src"}}"#,
        r#"{"scripts":{"build":"tsc"}}"#,
        "not json",
    ] {
        let (_directory, workspace) = project(manifest);
        // The refusal keeps its own name, as Guard's own sink prints it.
        let failure = package_test(&words(&["npm", "test"]), &workspace, &workspace).unwrap_err();
        assert_eq!(failure.reason, "package_test_invalid_command", "{manifest}");
    }
}

fn pairs(settings: &[(&str, &str)]) -> Vec<(String, String)> {
    settings
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect()
}

#[test]
fn inert_settings_are_carried_into_the_plain_run_behind_them() {
    let (carried, program) = carried_program("CI=1 NODE_ENV=test vitest run").unwrap();
    assert_eq!(
        carried.settings,
        pairs(&[("CI", "1"), ("NODE_ENV", "test")])
    );
    assert_eq!(carried.behind, words(&["vitest", "run"]));
    assert_eq!(program, (words(&["vitest", "run"]), None, Kind::Vitest));
    let (carried, program) = carried_program("CI=true timeout 30 node --test").unwrap();
    assert_eq!(carried.behind, words(&["timeout", "30", "node", "--test"]));
    assert_eq!(
        program,
        (words(&["node", "--test"]), Some(30), Kind::NodeTest)
    );
}

#[test]
fn an_inert_node_options_setting_is_carried_into_the_runner_behind_it() {
    let (carried, program) =
        carried_program("NODE_OPTIONS=--max-old-space-size=4096 npx jest --ci").unwrap();
    assert_eq!(
        carried.settings,
        pairs(&[("NODE_OPTIONS", "--max-old-space-size=4096")])
    );
    assert_eq!(carried.behind, words(&["npx", "jest", "--ci"]));
    assert_eq!(program, plain_program("npx jest --ci").unwrap());
    // A preload is not inert, so the command keeps it and no run is read.
    assert_eq!(
        carried_program("NODE_OPTIONS=--require=./x.js npx jest"),
        None
    );
}

#[test]
fn an_inline_shell_runs_the_script_it_holds() {
    for command in [
        "bash -ec 'pytest -q'",
        "sh -c 'pytest -q'",
        "bash -e -c 'pytest -q'",
    ] {
        let (carried, program) = inline_program(command).unwrap();
        assert!(carried.settings.is_empty(), "{command}");
        assert_eq!(carried.behind, words(&["pytest", "-q"]), "{command}");
        assert_eq!(program, (words(&["pytest", "-q"]), None, Kind::Pytest));
    }
    // A shell that reads more than its script, a chained script, or a command
    // with no shell in front is not an inline run.
    for command in [
        "bash -lc 'pytest -q'",
        "zsh -c 'pytest -q'",
        "bash -ec 'pytest -q && rm -rf x'",
        "bash -c 'CI=1 pytest -q'",
        "pytest -q",
    ] {
        assert_eq!(inline_program(command), None, "{command}");
    }
}

#[test]
fn a_python_heredoc_runs_as_the_inline_program_it_holds() {
    let body = "import json\nprint(json.dumps({'a': \"b\"}))";
    let command = format!("python3 - <<'PY'\n{body}\nPY");
    let (carried, program) = heredoc_program(&command).unwrap();
    assert!(carried.settings.is_empty());
    let argv = words(&["python3", "-c", body]);
    assert_eq!(carried.behind, argv);
    assert_eq!(program, (argv, None, Kind::Eval));
    let (carried, program) = heredoc_program("TZ=UTC python3 - <<'PY'\nprint(1)\nPY").unwrap();
    assert_eq!(carried.behind, words(&["python3", "-c", "print(1)"]));
    assert_eq!(program.2, Kind::Eval);
    // Commands after the delimiter, or a chained heredoc, are not one run.
    for command in [
        "python3 - <<'PY'\nprint(1)\nPY\nrm -rf x",
        "cd src && python3 - <<'PY'\nprint(1)\nPY",
        "python3 tool.py <<'PY'\nx\nPY",
    ] {
        assert_eq!(heredoc_program(command), None, "{command}");
    }
}

#[test]
fn a_plain_data_setting_is_dropped_and_carries_nothing() {
    let (carried, program) = carried_program("REPORT_DIR=/tmp/r npm test").unwrap();
    assert!(carried.settings.is_empty());
    assert_eq!(carried.behind, words(&["npm", "test"]));
    assert_eq!(program.2, Kind::Package);
}

#[test]
fn a_command_with_nothing_to_carry_is_not_a_carried_run() {
    // A plain run has nothing to carry, and settings alone run nothing.
    assert_eq!(carried_program("vitest run"), None);
    assert_eq!(carried_program("CI=1"), None);
}

#[test]
fn a_chain_or_redirection_is_not_one_command() {
    assert!(one_command("python3 -c 'print(1)'"));
    assert!(one_command("timeout 20 pytest -q"));
    for command in [
        "cd x && python3 -c 0",
        "pytest; echo done",
        "pytest -q | tail -5",
        "pytest -q > report.txt",
        "pytest -q 2>&1",
        "pytest -q &",
    ] {
        assert!(!one_command(command), "{command}");
    }
}

#[test]
fn a_system_timeout_budgets_the_program_and_not_the_sandbox_start() {
    // `timeout 2 python -c ...` timed out before the script ran: the
    // sandbox's own start counted against the two seconds.
    assert_eq!(
        plain_program("timeout 2 python3 -c 'print(1)'").map(|program| program.1),
        Some(Some(2))
    );
    assert_eq!(run_deadline(Some(2)), 2 + START_ALLOWANCE_SECONDS);
    assert_eq!(run_deadline(Some(0)), START_ALLOWANCE_SECONDS);
    // No `timeout` keeps Guard's cap, and no request reaches past it.
    assert_eq!(run_deadline(None), RUN_TIMEOUT_SECONDS);
    assert_eq!(run_deadline(Some(RUN_TIMEOUT_SECONDS)), RUN_TIMEOUT_SECONDS);
    assert_eq!(run_deadline(Some(u64::MAX)), RUN_TIMEOUT_SECONDS);
}
