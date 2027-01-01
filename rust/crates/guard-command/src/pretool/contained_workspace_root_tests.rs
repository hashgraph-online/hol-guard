use super::{sink_plans_from, SESSION_ROOTED};
use crate::contained_entry::write;
use crate::pretool::workspace_contained_tests::{controls, host, workspace, CONTAINED};
use guard_contracts::{GuardExecutionEnvironmentV1, PreToolResultV1};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

const NODE_TEST: &str = "native_node_test_readonly_containment_required";

/// A native image named `name` in `directory` below `home`, and that
/// directory as a `PATH` entry ahead of the system ones. It is never run.
fn path_with(home: &Path, directory: &str, name: &str) -> String {
    let directory = home.join(directory);
    std::fs::create_dir_all(&directory).unwrap();
    let program = directory.join(name);
    std::fs::write(&program, b"\x7fELF").unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    format!("{}:/usr/bin:/bin", directory.display())
}

fn environment(home: &Path, path: &str) -> GuardExecutionEnvironmentV1 {
    GuardExecutionEnvironmentV1 {
        path: path.to_owned(),
        environment_digest: "0".repeat(64),
        home: home.to_str().map(str::to_owned),
        git_config_no_system: true,
        environment_names: vec!["GIT_CONFIG_NOSYSTEM".into()],
        ..Default::default()
    }
}

fn plans(reason: &str, command: &str, cwd: &Path, home: &Path, path: &str) -> bool {
    let environment = environment(home, path);
    let _session = crate::pretool::which_on_path::session_scope(Some(&environment));
    sink_plans_from(Some(reason), Some(command), cwd.to_str(), home.to_str())
}

#[test]
fn a_profile_is_chosen_only_for_a_runtime_it_would_start() {
    let ws = workspace("runtime-profile", false);
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let node = path_with(home, ".nvm/versions/node/v20.0.0/bin", "node");
    let other_node = path_with(home, "unlisted/node", "node");
    for (reason, command) in [
        (NODE_TEST, "node --test"),
        ("native_node_tool_readonly_containment_required", "npx tsc"),
        ("native_vitest_readonly_containment_required", "npx vitest"),
    ] {
        assert!(plans(reason, command, &ws, home, &node), "{command}");
        assert!(!plans(reason, command, &ws, home, &other_node), "{command}");
    }
    let bun = path_with(home, ".bun/bin", "bun");
    let other_bun = path_with(home, "unlisted/bun", "bun");
    assert!(plans(NODE_TEST, "bun test", &ws, home, &bun));
    assert!(!plans(NODE_TEST, "bun test", &ws, home, &other_bun));
    let pytest = "native_pytest_readonly_containment_required";
    let python = path_with(home, "unlisted/python", "python3");
    assert!(!plans(pytest, "python3 -m pytest", &ws, home, &python));
    assert!(plans(
        pytest,
        "python3 -m pytest",
        &ws,
        home,
        "/usr/bin:/bin"
    ));
    // Without the session's `PATH` there is nothing to compare.
    assert!(sink_plans_from(
        Some(NODE_TEST),
        Some("node --test"),
        ws.to_str(),
        home.to_str()
    ));
}

#[test]
fn a_package_test_is_judged_by_the_runtime_its_script_starts() {
    let ws = workspace("runtime-script", false);
    std::fs::write(
        ws.join("package.json"),
        r#"{"scripts":{"test":"bun test"}}"#,
    )
    .unwrap();
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let bun = path_with(home, ".bun/bin", "bun");
    let other_node = path_with(home, "unlisted/node", "node");
    let path = format!("{}:{bun}", other_node.split(':').next().unwrap());
    let package = "native_package_test_readonly_containment_required";
    // The script starts Bun, so the unlisted Node beside it starts nothing.
    for command in ["npm test", "bun run test"] {
        assert!(plans(package, command, &ws, home, &path), "{command}");
    }
    // Vitest is launched under Node whichever runner names it.
    let vitest = "native_vitest_readonly_containment_required";
    assert!(!plans(vitest, "bun x vitest run", &ws, home, &path));
}

#[test]
fn a_listed_python_keeps_its_evaluation_route() {
    let ws = workspace("runtime-python", true);
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let system = "/usr/bin:/bin";
    let eval = "native_python_eval_readonly_containment_required";
    // A virtual environment with no pytest in it.
    std::fs::create_dir_all(ws.join(".venv/bin")).unwrap();
    std::fs::write(ws.join(".venv/pyvenv.cfg"), "home = /usr/bin\n").unwrap();
    std::os::unix::fs::symlink("/usr/bin/python3", ws.join(".venv/bin/python")).unwrap();
    for command in [
        "python3 -c 'print(1)'",
        "'python3' '-c' 'print(1)'",
        ".venv/bin/python -c 'print(1)'",
        "'.venv/bin/python' '-c' 'print(1)'",
    ] {
        assert!(plans(eval, command, &ws, home, system), "{command}");
    }
    let path = path_with(home, "unlisted/python", "python3");
    let outside = home.join("unlisted/python/python3");
    std::fs::create_dir_all(ws.join(".untrusted/bin")).unwrap();
    std::os::unix::fs::symlink(&outside, ws.join(".untrusted/bin/python3")).unwrap();
    for command in [
        "'python3' '-c' 'print(1)'".to_owned(),
        "'./.untrusted/bin/python3' '-c' 'print(1)'".to_owned(),
        format!("'{}' '-c' 'print(1)'", outside.display()),
    ] {
        assert!(!plans(eval, &command, &ws, home, &path), "{command}");
    }
    if host() {
        // A program that only prints a constant is proven read-only and runs
        // as issued; one that opens a file is what the evaluation route takes.
        let decided = decide("python3 -c 'print(1)'", &ws, home, system, &[]);
        assert_eq!(decided.reason_code, "native_exact_safe_command");
        let opens = "python3 -c 'print(open(\"package.json\").read())'";
        let decided = decide(opens, &ws, home, system, &[]);
        assert_eq!(decided.reason_code, eval);
    }
}

#[test]
fn a_box_that_can_run_an_unlisted_node_still_takes_the_command() {
    let ws = workspace("runtime-box", true);
    // The box grants a tool directory only below folders no one else writes.
    let home = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let home = home.path();
    let path = path_with(home, "unlisted/bin", "node");
    assert!(!plans(NODE_TEST, "node --test", &ws, home, &path));
    if !host() {
        return;
    }
    let entered = decide("node --test", &ws, home, &path, &["claude-code"]);
    assert_eq!(entered.reason_code, CONTAINED, "{}", entered.minimum_action);
}

fn decide(command: &str, cwd: &Path, home: &Path, path: &str, on: &[&str]) -> PreToolResultV1 {
    let guard_home = tempfile::tempdir().unwrap();
    write(
        guard_home.path(),
        &crate::contained_entry_tests_support::only(on),
    )
    .unwrap();
    let environment = environment(home, path);
    let controls = controls();
    let context = crate::pretool::PathContext {
        guard_home: guard_home.path().to_str(),
        ..crate::pretool::PathContext::for_session(home.to_str(), cwd.to_str(), Some(&environment))
    };
    crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
        "claude-code",
        "PreToolUse",
        &serde_json::json!({"tool_name": "Bash", "tool_input": {"command": command}}),
        Some(&controls),
        None,
        context,
        Some(&environment),
    )
}

#[test]
fn an_unlisted_node_keeps_the_decision_it_would_have_had_without_a_box() {
    let ws = workspace("runtime-unlisted", true);
    std::fs::write(ws.join("tool.js"), "console.log(1)\n").unwrap();
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let listed = path_with(home, ".nvm/versions/node/v20.0.0/bin", "node");
    let unlisted = path_with(home, "unlisted/node", "node");
    if !host() {
        return;
    }
    // The read-only profile, chosen whether or not the sandbox is on.
    let proven = decide("node --test", &ws, home, &listed, &[]);
    assert_eq!(proven.reason_code, NODE_TEST);
    let held = decide("node --test", &ws, home, &unlisted, &[]);
    assert_eq!(held.minimum_action, "review", "{}", held.reason_code);
    // The sandbox, when the user's harness has it on.
    let command = "rg --no-ignore kept; node tool.js";
    // The box grants a tool directory only below folders no one else writes.
    let own = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let own_listed = path_with(own.path(), ".nvm/versions/node/v20.0.0/bin", "node");
    // `rg` stands beside each node, so only the node can decide the answer.
    path_with(own.path(), ".nvm/versions/node/v20.0.0/bin", "rg");
    path_with(home, "unlisted/node", "rg");
    let entered = decide(command, &ws, own.path(), &own_listed, &["claude-code"]);
    assert_eq!(entered.reason_code, CONTAINED);
    let off = decide(command, &ws, home, &unlisted, &[]);
    let on = decide(command, &ws, home, &unlisted, &["claude-code"]);
    assert_eq!(on.minimum_action, off.minimum_action);
    assert_eq!(on.reason_code, off.reason_code);
}

/// A linked package can fail in the read-only sink, but its manifest's
/// link count cannot grant workspace writes, even when contained entry is on.
#[cfg(target_os = "linux")]
#[test]
fn packages_linked_from_a_store_keep_the_read_only_profile() {
    let ws = workspace("linked-packages", true);
    let home = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let home = home.path();
    let path = path_with(home, ".nvm/versions/node/v20.0.0/bin", "node");
    let package = ws.join("node_modules/left");
    std::fs::create_dir_all(&package).unwrap();
    let manifest = package.join("package.json");
    std::fs::write(&manifest, "{}").unwrap();
    // Synthetic external store on the same filesystem, not a user's cache.
    let store = tempfile::tempdir_in(ws.parent().unwrap()).unwrap();
    for linked in [false, true] {
        if linked {
            std::fs::hard_link(&manifest, store.path().join("package.json")).unwrap();
        }
        assert!(plans(NODE_TEST, "node --test", &ws, home, &path));
        if host() {
            for on in [&[][..], &["claude-code"]] {
                let decided = decide("node --test", &ws, home, &path, on);
                assert_eq!(decided.reason_code, NODE_TEST, "linked={linked}, {on:?}");
                assert_eq!(decided.minimum_action, "sandbox-required");
                assert_eq!(decided.policy_action, "sandbox-required");
                assert_ne!(decided.reason_code, CONTAINED);
            }
        }
    }
}

/// The sink takes off a leading `cd` that is spelled in full and asks again
/// from the folder it enters. A plain folder inside the project is no root of
/// its own, so the read-only profile could not be planned there and the run
/// was refused after Guard had let it through.
#[test]
fn an_absolute_cd_into_a_plain_folder_leaves_the_read_only_profile() {
    let ws = workspace("entered-folder", true);
    for folder in ["word-count", "library", "beside tests"] {
        std::fs::create_dir_all(ws.join(folder)).unwrap();
    }
    std::fs::write(ws.join("word-count/words.py"), "LIMIT = 3\n").unwrap();
    std::fs::write(ws.join("library/pyproject.toml"), "[project]\n").unwrap();
    std::fs::write(ws.join("beside tests/test_words.py"), "").unwrap();
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let system = "/usr/bin:/bin";
    let root = ws.display();
    let pytest = "native_pytest_readonly_containment_required";
    let node = "native_node_eval_readonly_containment_required";
    let python = "native_python_eval_readonly_containment_required";
    for reason in [pytest, node, python] {
        for (command, planned) in [
            (format!("cd {root}/word-count && python3 -m pytest"), false),
            (format!("cd '{root}/word-count' ; python3 -m pytest"), false),
            // A folder with a project file or a test module is a root.
            (format!("cd {root}/library && python3 -m pytest"), true),
            (
                format!("cd \"{root}/beside tests\" && python3 -m pytest"),
                true,
            ),
            // The project itself, a folder that is not there, one in no
            // project and a relative folder are judged elsewhere.
            (format!("cd {root} && python3 -m pytest"), true),
            (format!("cd {root}/gone && python3 -m pytest"), true),
            ("cd /usr/share && python3 -m pytest".to_owned(), true),
            ("cd word-count && python3 -m pytest".to_owned(), true),
        ] {
            assert_eq!(
                plans(reason, &command, &ws, home, system),
                planned,
                "{reason}: {command}"
            );
        }
    }
    // A profile the sink does not root at the session folder is not touched.
    let tool = "native_node_tool_readonly_containment_required";
    let command = format!("cd {root}/word-count && npx tsc");
    let listed = path_with(home, ".nvm/versions/node/v20.0.0/bin", "node");
    assert!(plans(tool, &command, &ws, home, &listed));
}

/// Another project of the user's is entered the same way, and its plain
/// folders are refused by the same planner. A folder in no project stays the
/// sink's own to judge.
#[test]
fn an_absolute_cd_into_another_projects_plain_folder_leaves_the_read_only_profile() {
    let ws = workspace("entered-neighbour", true);
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let other = home.join("projects/other");
    for folder in [".git", "word-count", "library"] {
        std::fs::create_dir_all(other.join(folder)).unwrap();
    }
    std::fs::write(other.join("library/pyproject.toml"), "[project]\n").unwrap();
    std::fs::create_dir_all(home.join("notes")).unwrap();
    for reason in SESSION_ROOTED {
        for (folder, planned) in [
            ("projects/other/word-count", false),
            ("projects/other/library", true),
            ("projects/other", true),
            ("notes", true),
        ] {
            for spelled in [
                format!("{}/{folder}", home.display()),
                format!("~/{folder}"),
            ] {
                let command = format!("cd {spelled} && python3 -m pytest");
                assert_eq!(
                    plans(reason, &command, &ws, home, "/usr/bin:/bin"),
                    planned,
                    "{reason}: {command}"
                );
            }
        }
    }
}

/// Folder names only quotes can spell (route folders of a web app) are entered
/// like any other, from the project, beside it and above it.
#[test]
fn a_plain_folder_with_brackets_in_its_name_leaves_the_read_only_profile() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let above = home.join("projects");
    let (ws, other) = (above.join("site"), above.join("other"));
    for folder in ["site/.git", "other/.git"] {
        std::fs::create_dir_all(above.join(folder)).unwrap();
    }
    for name in ["[slug]", "(group)", "it's", "caf\u{e9}"] {
        for project in [&ws, &other] {
            let folder = project.join("app").join(name);
            std::fs::create_dir_all(&folder).unwrap();
            for session in [&ws, &above] {
                for reason in SESSION_ROOTED {
                    let command = format!("cd \"{}\" && python3 -m pytest", folder.display());
                    assert!(
                        !plans(reason, &command, session, home, "/usr/bin:/bin"),
                        "{reason}: {command}, from {}",
                        session.display()
                    );
                }
            }
            // One with a project file of its own keeps the read-only profile.
            std::fs::write(folder.join("package.json"), "{}\n").unwrap();
            let node = "native_node_eval_readonly_containment_required";
            let command = format!("cd \"{}\" && node -e 1", folder.display());
            assert!(plans(node, &command, &ws, home, "/usr/bin:/bin"));
        }
    }
}

/// A session open in a folder that only holds projects: that folder stays the
/// workspace of a read-only run, and the planner refuses it, unless the `cd`
/// enters the root of a repository.
#[test]
fn a_session_above_its_projects_keeps_the_read_only_profile_at_their_roots() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let above = home.join("projects");
    for folder in ["other/.git", "other/word-count", "other/library", "loose"] {
        std::fs::create_dir_all(above.join(folder)).unwrap();
    }
    for project in ["other/library", "loose"] {
        std::fs::write(above.join(project).join("pyproject.toml"), "[project]\n").unwrap();
    }
    let judge = |folder: &str, planned: bool| {
        for reason in SESSION_ROOTED {
            let command = format!("cd {}/{folder} && python3 -m pytest", home.display());
            assert_eq!(
                plans(reason, &command, &above, home, "/usr/bin:/bin"),
                planned,
                "{reason}: {command}"
            );
        }
    };
    judge("projects", false);
    judge("projects/other", true);
    judge("projects/other/library", false);
    judge("projects/other/word-count", false);
    judge("projects/loose", false);
    // A folder with a root test module of its own is one the planner takes.
    std::fs::write(above.join("conftest.py"), "").unwrap();
    judge("projects", true);
    judge("projects/other", true);
    judge("projects/other/library", true);
    judge("projects/other/word-count", false);
    judge("projects/loose", true);
}

/// The general sandbox takes the whole command from the project root, as it
/// does for the same folder named relative to it.
#[test]
fn a_run_in_a_plain_folder_is_boxed_however_the_folder_is_spelled() {
    let ws = workspace("entered-spelling", true);
    for folder in ["word-count", "library"] {
        std::fs::create_dir_all(ws.join(folder)).unwrap();
        std::fs::write(ws.join(folder).join("check_words.py"), "").unwrap();
    }
    std::fs::write(ws.join("library/pyproject.toml"), "[project]\n").unwrap();
    if !host() {
        return;
    }
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let root = ws.display();
    let run = "python3 -m pytest check_words.py";
    for on in [&[][..], &["claude-code"]] {
        for folder in ["word-count".to_owned(), format!("{root}/word-count")] {
            let command = format!("cd {folder} && {run}");
            let decided = decide(&command, &ws, home, "/usr/bin:/bin", on);
            assert_eq!(decided.reason_code, CONTAINED, "{command}, {on:?}");
            assert_eq!(decided.minimum_action, "sandbox-required");
        }
        // Still the read-only profile where the folder is a project.
        let command = format!("cd {root}/library && {run}");
        let decided = decide(&command, &ws, home, "/usr/bin:/bin", on);
        assert_eq!(
            decided.reason_code, "native_pytest_readonly_containment_required",
            "{command}, {on:?}"
        );
        // The rest of the command is judged as before.
        let command = format!("cd {root}/word-count && {run} && git push origin main");
        let decided = decide(&command, &ws, home, "/usr/bin:/bin", on);
        assert_ne!(decided.minimum_action, "allow", "{command}, {on:?}");
        assert_ne!(decided.reason_code, CONTAINED, "{command}, {on:?}");
    }
}

/// The sink asks again from the project a leading `cd` enters. A Python of the
/// session's own project is outside that one, so the profile would refuse it
/// after the call was let through, with nothing for the user to approve.
#[test]
fn a_program_is_judged_from_the_project_the_run_enters() {
    let ws = workspace("entered-program", true);
    let home = tempfile::tempdir().unwrap();
    // macOS reaches its temporary folder through a link.
    let home = home.path().canonicalize().unwrap();
    let home = home.as_path();
    let other = home.join("projects/other");
    std::fs::create_dir_all(other.join(".git")).unwrap();
    std::fs::write(other.join("pyproject.toml"), "[project]\n").unwrap();
    let spaced = ws.join("my tools");
    for project in [&ws, &other, &spaced] {
        path_with(project, ".venv/bin", "python");
    }
    let (root, entered) = (ws.display(), other.display());
    let pytest = "native_pytest_readonly_containment_required";
    let system = "/usr/bin:/bin";
    let session_python = format!("{root}/.venv/bin/python -m pytest");
    for (command, planned) in [
        (session_python.clone(), true),
        (format!("cd {root} && .venv/bin/python -m pytest"), true),
        (format!("cd {entered} && {session_python}"), false),
        (format!("cd ~/projects/other; {session_python}"), false),
        // A space in a quoted path does not hide the program.
        (
            format!("cd {entered} && \"{root}/my tools/.venv/bin/python\" -m pytest"),
            false,
        ),
        (
            format!("cd {entered} && PYTHONPATH=src {session_python}"),
            false,
        ),
        // The entered project's own, and one of the system, still run there.
        (format!("cd {entered} && .venv/bin/python -m pytest"), true),
        (
            format!("cd {entered} && {entered}/.venv/bin/python -m pytest"),
            true,
        ),
        (format!("cd {entered} && python3 -m pytest"), true),
    ] {
        assert_eq!(
            plans(pytest, &command, &ws, home, system),
            planned,
            "{command}"
        );
    }
    if host() {
        let command = format!("cd {entered} && {session_python}");
        for on in [&[][..], &["claude-code"]] {
            let decided = decide(&command, &ws, home, system, on);
            assert_eq!(decided.minimum_action, "review", "{}", decided.reason_code);
        }
    }
}
