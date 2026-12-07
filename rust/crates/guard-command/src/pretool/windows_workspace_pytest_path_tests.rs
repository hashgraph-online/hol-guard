//! `PYTHONPATH=<folder>` in front of a virtual environment's pytest launcher.
use super::super::{split, Action, Program};
use std::fs;
use std::path::{Path, PathBuf};

fn write(path: &Path, text: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

fn root() -> (tempfile::TempDir, PathBuf) {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap().join("app");
    fs::create_dir_all(root.join(".git")).unwrap();
    (temp, root)
}

fn plan(root: &Path, directory: &str, command: &str) -> Option<Vec<Action>> {
    let home = root.parent()?.to_str()?;
    let cwd = root.join(directory);
    let chain = split(command, &cwd, Some(home))?;
    Some(chain.steps.into_iter().map(|step| step.action).collect())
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
    // From a folder below the root the value is read from that folder, as the
    // run's own directory is the same folder in the copy.
    write(&root.join("sub/.venv/pyvenv.cfg"), "home = C:\\Python312\n");
    write(&root.join("sub/.venv/bin/pytest"), "launcher");
    write(&root.join("sub/lib/x.py"), "");
    assert_eq!(
        pytest_run(&root, "sub", "PYTHONPATH=lib .venv/bin/pytest -q"),
        Some((".venv/bin/pytest".to_owned(), Some("lib".to_owned())))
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

/// Makes `link` a folder link to `target`; false when the machine will not
/// let this account make one.
fn link_folder(target: &Path, link: &Path) -> bool {
    #[cfg(unix)]
    return std::os::unix::fs::symlink(target, link).is_ok();
    #[cfg(windows)]
    return std::os::windows::fs::symlink_dir(target, link).is_ok();
    #[cfg(not(any(unix, windows)))]
    return false;
}

#[test]
fn a_pythonpath_folder_reached_through_a_link_keeps_its_review() {
    let (_temp, root) = root();
    write(&root.join(".venv/pyvenv.cfg"), "home = C:\\Python312\n");
    write(&root.join(".venv/bin/pytest"), "launcher");
    write(&root.join("real/x.py"), "");
    write(&root.join("real/inner/x.py"), "");
    if !link_folder(&root.join("real"), &root.join("linked")) {
        return;
    }
    // The snapshot leaves links out, so the contained run would not find them.
    for command in [
        "PYTHONPATH=linked .venv/bin/pytest -q",
        "PYTHONPATH=linked/inner .venv/bin/pytest -q",
    ] {
        assert_eq!(pytest_run(&root, "", command), None, "{command}");
    }
    assert!(pytest_run(&root, "", "PYTHONPATH=real/inner .venv/bin/pytest -q").is_some());
}

#[test]
fn a_pythonpath_folder_the_snapshot_leaves_out_keeps_its_review() {
    let (_temp, root) = root();
    write(&root.join(".venv/pyvenv.cfg"), "home = C:\\Python312\n");
    write(&root.join(".venv/bin/pytest"), "launcher");
    for folder in [
        "node_modules/python_lib",
        "vendor/.venv/lib",
        "vendor/__pycache__",
        "tools/.git/hooks",
        "vendor/Node_Modules/lib",
        ".aws/lib",
        "tools/.ssh/x",
        "config/.env.d",
        "keys/private_key_store",
    ] {
        write(&root.join(folder).join("x.py"), "");
        let command = format!("PYTHONPATH={folder} .venv/bin/pytest -q");
        assert_eq!(pytest_run(&root, "", &command), None, "{command}");
    }
    // A folder that does not exist is not in the copy either, and a file is
    // not a folder.
    write(&root.join("a_file.py"), "");
    for name in ["missing", "src/missing", "a_file.py"] {
        let command = format!("PYTHONPATH={name} .venv/bin/pytest -q");
        assert_eq!(pytest_run(&root, "", &command), None, "{command}");
    }
}

fn python_run(root: &Path, command: &str) -> Option<(String, Vec<(String, String)>)> {
    match plan(root, "", command)?.as_slice() {
        [Action::Run(run)] => match &run.program {
            Program::Python {
                source,
                environment,
                ..
            } => Some((source.clone(), environment.clone())),
            _ => None,
        },
        _ => None,
    }
}

#[test]
fn an_inline_python_program_carries_one_workspace_relative_pythonpath() {
    let (_temp, root) = root();
    write(&root.join("src/pkg.py"), "");
    write(&root.join("node_modules/pkg.py"), "");
    assert_eq!(
        python_run(&root, "PYTHONPATH=src python3 -c 'print(1)'"),
        Some((
            "print(1)".to_owned(),
            vec![("PYTHONPATH".to_owned(), "src".to_owned())]
        ))
    );
    for command in [
        // Without the setting the read-only route keeps the run.
        "python3 -c 'print(1)'",
        "PYTHONPATH=/tmp python3 -c 'print(1)'",
        "PYTHONPATH=../x python3 -c 'print(1)'",
        "PYTHONPATH=src PYTHONPATH=lib python3 -c 'print(1)'",
        "PYTHONPATH=src python3 -c 'print(1)' extra",
        "PYTHONPATH=src python3 -m pytest",
        // A folder the private copy does not hold: missing, or withheld.
        "PYTHONPATH=missing python3 -c 'print(1)'",
        "PYTHONPATH=node_modules python3 -c 'print(1)'",
        "PYTHONPATH=src/pkg.py python3 -c 'print(1)'",
    ] {
        assert_eq!(python_run(&root, command), None, "{command}");
    }
}

#[test]
fn an_inline_python_program_drops_the_inherited_pythonpath_entry() {
    let (_temp, root) = root();
    write(&root.join("src/pkg.py"), "");
    write(&root.join("node_modules/pkg.py"), "");
    for command in [
        "PYTHONPATH=src:$PYTHONPATH python3 -c 'print(1)'",
        "PYTHONPATH=src:${PYTHONPATH} python -c 'print(1)'",
    ] {
        // The sandbox starts with no `PYTHONPATH`, so only the folder is kept.
        assert_eq!(
            python_run(&root, command),
            Some((
                "print(1)".to_owned(),
                vec![("PYTHONPATH".to_owned(), "src".to_owned())]
            )),
            "{command}"
        );
    }
    for command in [
        // The inherited value alone, or ahead of the folder.
        "PYTHONPATH=$PYTHONPATH python3 -c 'print(1)'",
        "PYTHONPATH=$PYTHONPATH:src python3 -c 'print(1)'",
        // Folders the plain setting refuses.
        "PYTHONPATH=/tmp:$PYTHONPATH python3 -c 'print(1)'",
        "PYTHONPATH=../x:$PYTHONPATH python3 -c 'print(1)'",
        "PYTHONPATH=missing:$PYTHONPATH python3 -c 'print(1)'",
        "PYTHONPATH=node_modules:$PYTHONPATH python3 -c 'print(1)'",
        // More than one folder, or another expansion.
        "PYTHONPATH=src:lib:$PYTHONPATH python3 -c 'print(1)'",
        "PYTHONPATH=$HOME:$PYTHONPATH python3 -c 'print(1)'",
        "PYTHONPATH=src:$HOME python3 -c 'print(1)'",
        // Anything but one inline program after it.
        "PYTHONPATH=src:$PYTHONPATH python3 -c 'print(1)' extra",
        "PYTHONPATH=src:$PYTHONPATH python3 -m pytest",
        "PYTHONPATH=src:$PYTHONPATH python3 -c \"$(cat x)\"",
        "PYTHONPATH=src:$PYTHONPATH node -e 'console.log(1)'",
        // Whitespace inside the folder: the shell reads a different command.
        "PYTHONPATH=src\t:$PYTHONPATH python3 -c 'print(1)'",
    ] {
        assert_eq!(python_run(&root, command), None, "{command}");
    }
}
