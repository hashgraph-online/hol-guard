use super::{distribution_root, interpreter_library};
use crate::runtime_read_paths::strip_verbatim_prefix;
use std::path::{Path, PathBuf};

fn write(path: PathBuf) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, b"").unwrap();
}

/// A home with a workspace and one Python installation in it.
fn home() -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let home = strip_verbatim_prefix(directory.path().canonicalize().unwrap());
    std::fs::create_dir_all(home.join("work")).unwrap();
    install(&home.join("programs/Python312"));
    (directory, home)
}

fn install(root: &Path) {
    write(root.join("python.exe"));
    write(root.join("python312.dll"));
    write(root.join("Lib/os.py"));
}

fn found(home: &Path, python: &str) -> Option<PathBuf> {
    distribution_root(&home.join(python), &home.join("work"), Some(home))
}

#[test]
fn a_complete_installation_is_accepted() {
    let (_directory, home) = home();
    assert_eq!(
        found(&home, "programs/Python312/python.exe"),
        Some(home.join("programs/Python312"))
    );
}

#[test]
fn only_an_interpreter_library_counts() {
    for name in ["python312.dll", "python39.dll", "Python313t.DLL"] {
        assert!(interpreter_library(name), "{name}");
    }
    for name in [
        "python3.dll",
        "python3t.dll",
        "python312.dll.bak",
        "vcruntime140.dll",
    ] {
        assert!(!interpreter_library(name), "{name}");
    }
}

/// A shim, a launcher or a copy of the program alone has no installation
/// around it.
#[test]
fn a_program_without_its_installation_is_refused() {
    for missing in ["python312.dll", "Lib/os.py"] {
        let (_directory, home) = home();
        std::fs::remove_file(home.join("programs/Python312").join(missing)).unwrap();
        assert_eq!(
            found(&home, "programs/Python312/python.exe"),
            None,
            "{missing}"
        );
    }
    let (_directory, home) = home();
    write(home.join("programs/Python312/python3.exe"));
    assert_eq!(found(&home, "programs/Python312/python3.exe"), None);
    assert_eq!(found(&home, "programs/Python312/missing.exe"), None);
}

#[test]
fn an_environment_or_a_conda_installation_is_refused() {
    for marker in [
        "programs/Python312/pyvenv.cfg",
        "programs/pyvenv.cfg",
        "programs/Python312/conda-meta/history",
    ] {
        let (_directory, home) = home();
        write(home.join(marker));
        assert_eq!(
            found(&home, "programs/Python312/python.exe"),
            None,
            "{marker}"
        );
    }
}

/// An installation is a tree of its own: never part of the work, never around
/// it, and never around the home folder.
#[test]
fn an_installation_that_touches_the_workspace_or_holds_the_home_is_refused() {
    let (_directory, home) = home();
    install(&home.join("work/tools/Python312"));
    assert_eq!(found(&home, "work/tools/Python312/python.exe"), None);
    let install = home.join("programs/Python312");
    std::fs::create_dir_all(install.join("work")).unwrap();
    let python = install.join("python.exe");
    assert_eq!(
        distribution_root(&python, &install.join("work"), Some(&home)),
        None
    );
    assert_eq!(
        distribution_root(&python, &home.join("work"), Some(&install.join("work"))),
        None
    );
    assert!(distribution_root(&python, &home.join("work"), None).is_some());
}

/// A library folder that is a link would be left out of the copy.
#[cfg(unix)]
#[test]
fn a_library_that_lives_elsewhere_is_refused() {
    let (_directory, home) = home();
    let install = home.join("programs/Python312");
    std::fs::rename(install.join("Lib"), home.join("elsewhere")).unwrap();
    std::os::unix::fs::symlink(home.join("elsewhere"), install.join("Lib")).unwrap();
    assert_eq!(found(&home, "programs/Python312/python.exe"), None);
}
