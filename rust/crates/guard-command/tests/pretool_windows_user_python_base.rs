#![cfg(windows)]

//! `.venv\Scripts\pytest` over a Python installed for one user. The sandbox
//! starts a private copy of a complete installation, so that run is contained;
//! a base that only looks like one, or a host with no sandbox, keeps the review
//! the command has without a sandbox. Nothing here is ever allowed to run on
//! the host.

use crate::windows_chains::*;
use guard_command::pretool::windows_container::answering;
use std::path::{Path, PathBuf};

const SINKS: [&str; 5] = ["claude-code", "codex", "omp", "oh-my-pi", "pi"];
const NO_SANDBOX: &str = "cursor";
const RUN: &str = ".venv/Scripts/pytest -q";
/// The same run with an import path in front of it is planned for the
/// workspace sandbox instead.
const RUN_WITH_PATH: &str = "PYTHONPATH=. .venv/Scripts/pytest -q";

/// The project's environment records `base` as the folder of its Python.
fn environment_over(work: &Path, base: &Path) {
    for program in ["pytest.exe", "python.exe"] {
        touch(&work.join(".venv/Scripts").join(program));
        touch(
            &work
                .join(".venv/Scripts")
                .join(program.trim_end_matches(".exe")),
        );
    }
    std::fs::write(
        work.join(".venv/pyvenv.cfg"),
        format!("home = {}\nversion = 3.12.10\n", base.display()),
    )
    .unwrap();
    touch(&work.join("test_one.py"));
}

/// What an installation is recognized by, with nothing that could run.
fn installation(root: PathBuf) -> PathBuf {
    for file in [
        "python3.dll",
        "python312.dll",
        "Lib/os.py",
        "Lib/encodings/__init__.py",
    ] {
        touch(&root.join(file));
    }
    std::fs::write(root.join("python.exe"), b"MZ python312.dll").unwrap();
    root
}

#[test]
fn a_complete_user_python_is_contained_only_where_the_sandbox_can_start() {
    let (_fixture, home, work, _other) = project();
    environment_over(&work, &installation(home.join("programs/Python312")));
    let without = weighed(&home, &work, NO_SANDBOX, RUN);
    assert_eq!(without.0, "review", "{without:?}");
    for harness in SINKS {
        {
            let _host = answering(true);
            let verdict = weighed(&home, &work, harness, RUN);
            assert_eq!(
                verdict,
                (
                    "sandbox-required".to_owned(),
                    "native_pytest_readonly_containment_required".to_owned()
                ),
                "{harness}"
            );
        }
        {
            let _host = answering(true);
            let verdict = weighed(&home, &work, harness, RUN_WITH_PATH);
            assert!(contained(&verdict), "{harness}: {verdict:?}");
        }
        let _host = answering(false);
        assert_eq!(weighed(&home, &work, harness, RUN), without, "{harness}");
    }
}

#[test]
fn a_base_that_only_looks_like_an_installation_keeps_its_review() {
    let (_fixture, home, work, _other) = project();
    let no_runtime = installation(home.join("programs/no-runtime"));
    std::fs::remove_file(no_runtime.join("python312.dll")).unwrap();
    let no_library = installation(home.join("programs/no-library"));
    std::fs::remove_file(no_library.join("Lib/os.py")).unwrap();
    let conda = installation(home.join("programs/conda"));
    touch(&conda.join("conda-meta/history"));
    let import_path = installation(home.join("programs/import-path"));
    touch(&import_path.join("python312._pth"));
    let inside = installation(work.join("tools/python"));
    let account = home.with_file_name("other-account");
    let foreign = installation(account.join("programs/Python312"));
    for base in [no_runtime, no_library, conda, import_path, inside, foreign] {
        environment_over(&work, &base);
        for run in [RUN, RUN_WITH_PATH] {
            let without = weighed(&home, &work, NO_SANDBOX, run);
            assert_eq!(without.0, "review", "{base:?}: {without:?}");
            for harness in SINKS {
                for answer in [true, false] {
                    let _host = answering(answer);
                    let verdict = weighed(&home, &work, harness, run);
                    assert_eq!(verdict, without, "{harness}: {base:?}: {run}: {answer}");
                }
            }
        }
    }
}
