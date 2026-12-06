//! `pnpm` and `bun` runs aimed at one workspace project with `--filter`.
use super::super::{split, Action, Program};
use std::fs;
use std::path::{Path, PathBuf};

fn write(path: &Path, text: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

/// A workspace root named `app` under a temporary home.
fn root() -> (tempfile::TempDir, PathBuf) {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap().join("app");
    fs::create_dir_all(root.join(".git")).unwrap();
    (temp, root)
}

/// A pnpm workspace holding `packages/web` and `packages/app`. Vitest is
/// installed under `packages/app`, which declares a `test` script running it.
fn pnpm_workspace() -> (tempfile::TempDir, PathBuf) {
    let (temp, root) = root();
    write(&root.join("package.json"), r#"{"name": "synthetic-root"}"#);
    write(
        &root.join("pnpm-workspace.yaml"),
        "packages:\n  # the projects\n  - 'packages/*'\n",
    );
    write(
        &root.join("packages/web/package.json"),
        r#"{"name": "web", "scripts": {"build": "vite build"}}"#,
    );
    let app = root.join("packages/app");
    write(
        &app.join("package.json"),
        r#"{"name": "app", "scripts": {"test": "vitest run", "lint": "eslint . && rm x", "check": "vitest run", "precheck": "echo hi"}}"#,
    );
    write(
        &app.join("node_modules/vitest/package.json"),
        r#"{"name": "vitest", "bin": {"vitest": "vitest.mjs"}}"#,
    );
    write(
        &app.join("node_modules/vitest/vitest.mjs"),
        "#!/usr/bin/env node\n",
    );
    write(&app.join("node_modules/.bin/vitest"), "shim");
    (temp, root)
}

fn plan(root: &Path, directory: &str, command: &str) -> Option<Vec<Action>> {
    let home = root.parent()?.to_str()?;
    let cwd = root.join(directory);
    let chain = split(command, &cwd, Some(home))?;
    Some(chain.steps.into_iter().map(|step| step.action).collect())
}

fn only_run(actions: Vec<Action>) -> (PathBuf, PathBuf, Vec<String>) {
    match &actions[..] {
        [Action::Run(run)] => match &run.program {
            Program::Node { entry, .. } => (run.cwd.clone(), entry.clone(), run.arguments.clone()),
            other => panic!("not a Node run: {other:?}"),
        },
        other => panic!("not one run: {other:?}"),
    }
}

fn reported(actions: &[Action]) -> Option<&str> {
    match actions {
        [Action::Print { text }] => Some(text),
        _ => None,
    }
}

#[test]
fn a_selector_naming_no_project_runs_nothing_and_says_so() {
    let (_temp, root) = root();
    write(&root.join("src/main.ts"), "export {};\n");
    for command in [
        "pnpm --filter ./packages/web run build",
        "pnpm --filter app exec vitest run",
        "pnpm -F app exec vitest run",
        "pnpm --filter=app run test",
        "bun --filter app test",
        "bun --filter ./packages/web run build",
    ] {
        let actions = plan(&root, "", command).unwrap_or_else(|| panic!("{command}"));
        let text = reported(&actions).unwrap_or_else(|| panic!("{command}: {actions:?}"));
        assert!(
            text.contains("no project of this workspace matches"),
            "{command}"
        );
    }
}

#[test]
fn a_selector_naming_a_declared_project_starts_its_own_tool_in_its_directory() {
    let (_temp, root) = pnpm_workspace();
    let entry = root
        .join("packages/app/node_modules/vitest/vitest.mjs")
        .canonicalize()
        .unwrap();
    for (command, arguments) in [
        ("pnpm --filter app exec vitest run", vec!["run"]),
        (
            "pnpm -F app exec vitest run --reporter=dot",
            vec!["run", "--reporter=dot"],
        ),
        ("pnpm --filter ./packages/app exec vitest run", vec!["run"]),
        // Quotes around a plain name leave the same selector.
        ("pnpm --filter 'app' exec vitest run", vec!["run"]),
        ("pnpm --filter app run test", vec!["run"]),
        (
            "pnpm --filter=app run test src/a.test.ts",
            vec!["run", "src/a.test.ts"],
        ),
    ] {
        let actions = plan(&root, "", command).unwrap_or_else(|| panic!("{command}"));
        let (cwd, found, got) = only_run(actions);
        assert_eq!(found, entry, "{command}");
        assert_eq!(got, arguments, "{command}");
        assert!(cwd.ends_with("app"), "{command}: {cwd:?}");
        assert!(
            cwd.to_string_lossy().contains("packages"),
            "{command}: {cwd:?}"
        );
    }
}

#[test]
fn verbs_that_may_fetch_a_package_are_not_reported_as_a_no_op() {
    let (_temp, root) = root();
    for command in [
        "pnpm --filter app install",
        "pnpm --filter app add left-pad",
        "pnpm --filter nothing dlx left-pad",
        "pnpm --filter app exec",
        "pnpm --filter app",
        "bun --filter app install",
        "bun --filter app add left-pad",
        "bun --filter app x left-pad",
        "bun --filter app build",
    ] {
        assert!(plan(&root, "", command).is_none(), "{command}");
    }
}

#[test]
fn a_selected_project_whose_tool_is_not_installed_keeps_its_review() {
    let (_temp, root) = pnpm_workspace();
    for command in [
        "pnpm --filter web run build",
        "pnpm --filter ./packages/web run build",
        "pnpm --filter app exec not-installed",
        "pnpm --filter app exec tsc --noEmit",
    ] {
        assert!(plan(&root, "", command).is_none(), "{command}");
    }
}

#[test]
fn selectors_and_verbs_this_reading_cannot_answer_for_keep_their_review() {
    let (_temp, root) = pnpm_workspace();
    for command in [
        // Selectors that fan out or filter further.
        "pnpm --filter ...app exec vitest run",
        "pnpm --filter app... exec vitest run",
        "pnpm --filter ^app exec vitest run",
        "pnpm --filter !app exec vitest run",
        "pnpm --filter ap* exec vitest run",
        "pnpm --filter {./packages/app} exec vitest run",
        "pnpm --filter [origin/main] exec vitest run",
        "pnpm --filter app --filter web exec vitest run",
        "pnpm --filter nothing --filter app exec vitest run",
        "pnpm --filter nothing -w exec vitest run",
        "pnpm -r exec vitest run",
        // A directory that leaves the workspace.
        "pnpm --filter ../outside exec vitest run",
        // Verbs that fetch or install, or that this reading does not know.
        "pnpm --filter app install",
        "pnpm --filter app add left-pad",
        "pnpm --filter app dlx vitest run",
        "pnpm --filter app exec",
        "pnpm --filter app",
        "pnpm --filter app test",
        // Scripts that are more than one local tool.
        "pnpm --filter app run lint",
        "pnpm --filter app run check",
        "pnpm --filter app run missing",
        // Shell syntax around the manager.
        "pnpm --filter app exec vitest run > out.txt",
        "pnpm --filter app exec vitest run | tail -5",
    ] {
        assert!(plan(&root, "", command).is_none(), "{command}");
    }
}

#[test]
fn a_name_that_only_matches_once_a_scope_is_added_keeps_its_review() {
    let (_temp, root) = pnpm_workspace();
    write(
        &root.join("packages/scoped/package.json"),
        r#"{"name": "@team/zzz"}"#,
    );
    // Without the scoped project `zzz` names nothing and the step reports that.
    assert!(plan(&root, "", "pnpm --filter other exec vitest run")
        .is_some_and(|actions| reported(&actions).is_some()));
    // With it, pnpm would match `@team/zzz`, so the answer is not certain.
    assert!(plan(&root, "", "pnpm --filter zzz exec vitest run").is_none());
}

#[test]
fn a_workspace_file_this_reading_does_not_understand_keeps_its_review() {
    for packages in [
        "packages:\n  - 'packages/**'\n",
        "packages:\n  - '!packages/web'\n  - 'packages/*'\n",
        "catalog:\n  react: 18\npackages:\n  - 'packages/*'\n",
        "packages: [packages/*]\n",
    ] {
        let (_temp, root) = pnpm_workspace();
        write(&root.join("pnpm-workspace.yaml"), packages);
        assert!(
            plan(&root, "", "pnpm --filter app exec vitest run").is_none(),
            "{packages}"
        );
    }
    let (_temp, root) = pnpm_workspace();
    write(&root.join("packages/web/package.json"), "{not json");
    assert!(plan(&root, "", "pnpm --filter app exec vitest run").is_none());
}

#[test]
fn bun_selects_only_by_a_declared_workspace_and_never_runs_a_selected_project() {
    let (_temp, root) = root();
    write(
        &root.join("package.json"),
        r#"{"name": "synthetic-root", "workspaces": ["packages/*"]}"#,
    );
    write(
        &root.join("packages/web/package.json"),
        r#"{"name": "web"}"#,
    );
    let actions = plan(&root, "", "bun --filter app test").unwrap();
    assert!(reported(&actions).is_some());
    // A selected project would run its script under Bun's own shell.
    assert!(plan(&root, "", "bun --filter web test").is_none());
    // A manifest that declares no workspace is not read for Bun.
    write(&root.join("package.json"), r#"{"name": "app"}"#);
    assert!(plan(&root, "", "bun --filter app test").is_none());
}

#[test]
fn a_selector_naming_a_directory_outside_the_root_is_not_read() {
    let (_temp, root) = root();
    write(&root.join("src/main.ts"), "export {};\n");
    fs::create_dir_all(root.parent().unwrap().join("sibling")).unwrap();
    assert!(plan(&root, "", "pnpm --filter ../sibling exec vitest run").is_none());
    assert!(plan(&root, "", "pnpm --filter ../../x exec vitest run").is_none());
}

#[test]
fn npm_run_with_no_manifest_at_its_prefix_is_planned_as_npm_s_failure() {
    let (_temp, root) = root();
    fs::create_dir_all(root.join("node_modules")).unwrap();
    write(
        &root.join("dashboard/package.json"),
        r#"{"name": "dashboard"}"#,
    );
    write(&root.join(".venv/pyvenv.cfg"), "home = C:\\Python312\n");
    write(&root.join(".venv/bin/pytest"), "launcher");
    let actions = plan(&root, "", "npm run build").unwrap();
    match actions.as_slice() {
        [Action::Fail { text, status }] => {
            assert_eq!(*status, 254);
            assert!(text.contains("no package.json"), "{text}");
        }
        other => panic!("{other:?}"),
    }
    // From a folder below, npm's prefix lies above the chain's root, which
    // the planner does not read.
    fs::create_dir_all(root.join("src")).unwrap();
    assert!(plan(&root, "src", "npm run build").is_none());
    let actions = plan(&root, "", "{ npm run build; .venv/bin/pytest -q; }").unwrap();
    match actions.as_slice() {
        [Action::Fail { .. }, Action::Run(run)] => {
            assert_eq!(
                run.program,
                Program::Pytest {
                    launcher: ".venv/bin/pytest".to_owned(),
                    python_path: None,
                }
            );
            assert_eq!(run.arguments, vec!["-q".to_owned()]);
        }
        other => panic!("{other:?}"),
    }
}

/// Whether a folder above `root` holds what npm takes as its prefix. Hosts
/// normally have none above their temporary directory.
fn prefix_above(root: &Path) -> bool {
    root.ancestors().skip(1).any(|directory| {
        directory.join("package.json").exists() || directory.join("node_modules").exists()
    })
}

#[test]
fn npm_run_with_no_prefix_anywhere_fails_in_the_run_s_directory() {
    // A linked worktree whose dependencies sit in a project below it: npm
    // finds neither `package.json` nor `node_modules` from the root up, uses
    // the root as its prefix, and fails there with no script run.
    let (_temp, root) = root();
    write(
        &root.join("dashboard/package.json"),
        r#"{"name": "dashboard"}"#,
    );
    fs::create_dir_all(root.join("dashboard/node_modules")).unwrap();
    write(&root.join(".venv/pyvenv.cfg"), "home = C:\\Python312\n");
    write(&root.join(".venv/bin/pytest"), "launcher");
    if prefix_above(&root) {
        // A host whose temporary directory sits below an npm prefix: npm
        // would read that manifest, so the run keeps its review instead.
        assert!(!matches!(
            plan(&root, "", "npm run build").as_deref(),
            Some([Action::Fail { .. }])
        ));
        return;
    }
    let actions = plan(&root, "", "{ npm run build; .venv/bin/pytest -q; }").unwrap();
    match actions.as_slice() {
        [Action::Fail { text, status }, Action::Run(run)] => {
            assert_eq!(*status, 254);
            assert!(text.contains("no package.json"), "{text}");
            assert!(matches!(run.program, Program::Pytest { .. }));
        }
        other => panic!("{other:?}"),
    }
    // An `.npmrc` in the run's directory may move the prefix.
    write(&root.join(".npmrc"), "prefix=elsewhere\n");
    assert!(plan(&root, "", "npm run build").is_none());
}

#[test]
fn npm_run_after_a_step_that_can_change_the_root_is_not_planned_as_a_failure() {
    let (_temp, root) = root();
    fs::create_dir_all(root.join("node_modules")).unwrap();
    write(&root.join("test_generate.py"), "print('generate')\n");
    write(&root.join("stale.txt"), "stale");
    // An earlier step could write the manifest npm reads, so npm's failure
    // is not decided before it runs.
    for (earlier, command) in [
        (
            "python3 test_generate.py > generate.log",
            "python3 test_generate.py > generate.log; npm run build",
        ),
        ("rm -f stale.txt", "rm -f stale.txt; npm run build"),
    ] {
        assert!(plan(&root, "", earlier).is_some(), "{earlier}");
        assert!(
            !plan(&root, "", command)
                .unwrap_or_default()
                .iter()
                .any(|action| matches!(action, Action::Fail { .. })),
            "{command}"
        );
    }
    // A print before it changes nothing, so the failure is still planned.
    assert!(matches!(
        plan(&root, "", "echo building; npm run build").as_deref(),
        Some([Action::Print { .. }, Action::Fail { .. }])
    ));
}

#[test]
fn npm_run_npm_could_read_a_script_for_is_not_planned() {
    let (_temp, root) = root();
    // A prefix above the root: npm would read the manifest there.
    fs::create_dir_all(root.parent().unwrap().join("node_modules")).unwrap();
    assert!(plan(&root, "", "npm run build").is_none());
    write(
        &root.parent().unwrap().join("package.json"),
        r#"{"name": "home"}"#,
    );
    assert!(plan(&root, "", "npm run build").is_none());
    fs::create_dir_all(root.join("node_modules")).unwrap();
    // A project below holds the prefix for a run started there.
    write(
        &root.join("dashboard/package.json"),
        r#"{"name": "dashboard"}"#,
    );
    assert!(plan(&root, "dashboard", "npm run build").is_none());
    // Other verbs, options and spellings are not this failure.
    for command in [
        "npm run",
        "npm run build --if-present",
        "npm run -s build",
        "npm test",
        "npm install",
        "npx run build",
    ] {
        assert!(
            !matches!(
                plan(&root, "", command).as_deref(),
                Some([Action::Fail { .. }])
            ),
            "{command}"
        );
    }
    // An `.npmrc` may move the prefix, and a manifest has scripts to run.
    write(&root.join(".npmrc"), "prefix=elsewhere\n");
    assert!(plan(&root, "", "npm run build").is_none());
    fs::remove_file(root.join(".npmrc")).unwrap();
    write(&root.join("package.json"), r#"{"name": "root"}"#);
    assert!(plan(&root, "", "npm run build").is_none());
}

#[test]
fn a_pytest_launcher_outside_a_virtual_environment_is_not_planned() {
    let (_temp, root) = root();
    write(&root.join("tools/pytest"), "launcher");
    write(&root.join(".venv/bin/pytest"), "launcher");
    // No `pyvenv.cfg` beside either folder.
    for command in [
        "tools/pytest -q",
        ".venv/bin/pytest -q",
        "./.venv/bin/pytest -q",
    ] {
        assert!(
            !matches!(plan(&root, "", command).as_deref(), Some([Action::Run(run)]) if matches!(run.program, Program::Pytest { .. })),
            "{command}"
        );
    }
}

fn pytest_run(root: &Path, directory: &str, command: &str) -> Option<(String, Option<String>)> {
    match plan(root, directory, command)?.as_slice() {
        [Action::Run(run)] => match &run.program {
            Program::Pytest {
                launcher,
                python_path,
            } => Some((launcher.clone(), python_path.clone())),
            _ => None,
        },
        _ => None,
    }
}

#[test]
fn a_pytest_launcher_carries_one_workspace_relative_pythonpath() {
    let (_temp, root) = root();
    write(&root.join(".venv/pyvenv.cfg"), "home = C:\\Python312\n");
    write(&root.join(".venv/bin/pytest"), "launcher");
    write(&root.join("src/pkg.py"), "");
    for (command, expected) in [
        ("PYTHONPATH=. .venv/bin/pytest -q", "."),
        ("PYTHONPATH=src .venv/bin/pytest -q", "src"),
        ("PYTHONPATH=./src .venv/bin/pytest -q tests", "./src"),
        ("PYTHONPATH=src/ .venv/bin/pytest", "src/"),
    ] {
        assert_eq!(
            pytest_run(&root, "", command),
            Some((".venv/bin/pytest".to_owned(), Some(expected.to_owned()))),
            "{command}"
        );
    }
    // From a folder below the root the value is read from that folder.
    write(&root.join("sub/lib/x.py"), "");
    assert_eq!(
        pytest_run(&root, "sub", "PYTHONPATH=lib ../.venv/bin/pytest -q"),
        Some(("../.venv/bin/pytest".to_owned(), Some("lib".to_owned())))
    );
}

#[test]
fn a_pytest_launcher_keeps_its_review_behind_any_other_setting() {
    let (_temp, root) = root();
    write(&root.join(".venv/pyvenv.cfg"), "home = C:\\Python312\n");
    write(&root.join(".venv/bin/pytest"), "launcher");
    write(&root.join(".venv/lib/site-packages/x.py"), "");
    for command in [
        // Not a folder of the workspace.
        "PYTHONPATH=/tmp/x .venv/bin/pytest -q",
        "PYTHONPATH=C:/tmp/x .venv/bin/pytest -q",
        "PYTHONPATH=C:\\tmp\\x .venv/bin/pytest -q",
        "PYTHONPATH=.. .venv/bin/pytest -q",
        "PYTHONPATH=src/../.. .venv/bin/pytest -q",
        "PYTHONPATH=~/lib .venv/bin/pytest -q",
        "PYTHONPATH=$HOME/lib .venv/bin/pytest -q",
        "PYTHONPATH=$PYTHONPATH .venv/bin/pytest -q",
        "PYTHONPATH= .venv/bin/pytest -q",
        // More than one entry, or more than one setting.
        "PYTHONPATH=src:/usr/lib .venv/bin/pytest -q",
        "PYTHONPATH=src:lib .venv/bin/pytest -q",
        "PYTHONPATH=src PYTHONPATH=lib .venv/bin/pytest -q",
        // Into the virtual environment's own packages.
        "PYTHONPATH=.venv .venv/bin/pytest -q",
        "PYTHONPATH=.venv/lib/site-packages .venv/bin/pytest -q",
        "PYTHONPATH=./.VENV/lib .venv/bin/pytest -q",
        // Any other setting in front of the launcher.
        "FOO=1 .venv/bin/pytest -q",
        "PYTHONPATH=src FOO=1 .venv/bin/pytest -q",
        "PYTHONSTARTUP=x.py .venv/bin/pytest -q",
        "PYTHONPATH=src PYTHONHOME=x .venv/bin/pytest -q",
        // A setting in front of anything but a virtual environment's pytest.
        "PYTHONPATH=src tools/pytest -q",
    ] {
        assert_eq!(pytest_run(&root, "", command), None, "{command}");
    }
}
