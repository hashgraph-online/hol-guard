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
    write(root.join("python312.dll"));
    write(root.join("Lib/os.py"));
    write(root.join("Lib/encodings/__init__.py"));
    std::fs::write(root.join("python.exe"), b"MZ\0Python312.DLL\0").unwrap();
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
    for missing in ["python312.dll", "Lib/os.py", "Lib/encodings/__init__.py"] {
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

/// A half-finished upgrade leaves a library the program does not start.
#[test]
fn a_program_of_another_release_than_its_library_is_refused() {
    let (_directory, home) = home();
    let install = home.join("programs/Python312");
    write(install.join("python313.dll"));
    assert!(found(&home, "programs/Python312/python.exe").is_some());
    std::fs::remove_file(install.join("python312.dll")).unwrap();
    assert_eq!(found(&home, "programs/Python312/python.exe"), None);
}

/// The copy leaves the file out, so the program would import from elsewhere
/// and run the startup code the file turns off.
#[test]
fn an_installation_with_its_own_import_path_is_refused() {
    for file in ["python._pth", "Python312._PTH"] {
        let (_directory, home) = home();
        write(home.join("programs/Python312").join(file));
        assert_eq!(
            found(&home, "programs/Python312/python.exe"),
            None,
            "{file}"
        );
    }
}

/// The project names its base, and its tests read what is copied.
#[test]
fn an_installation_in_another_account_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let machine = strip_verbatim_prefix(directory.path().canonicalize().unwrap());
    let home = machine.join("users/me");
    std::fs::create_dir_all(home.join("work")).unwrap();
    for (folder, accepted) in [
        ("users/me/Python312", true),
        ("tools/Python312", true),
        ("users/other/Python312", false),
        ("users/Python312", false),
    ] {
        install(&machine.join(folder));
        let python = machine.join(folder).join("python.exe");
        let root = distribution_root(&python, &home.join("work"), Some(&home));
        assert_eq!(root.is_some(), accepted, "{folder}");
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

/// The copy follows no link inside the installation either.
#[cfg(unix)]
#[test]
fn a_library_behind_a_link_inside_the_installation_is_refused() {
    for linked in [
        "Lib",
        "Lib/encodings",
        "Lib/encodings/__init__.py",
        "Lib/os.py",
    ] {
        let (_directory, home) = home();
        let install = home.join("programs/Python312");
        assert!(found(&home, "programs/Python312/python.exe").is_some());
        std::fs::rename(install.join(linked), install.join("moved")).unwrap();
        std::os::unix::fs::symlink(install.join("moved"), install.join(linked)).unwrap();
        assert_eq!(
            found(&home, "programs/Python312/python.exe"),
            None,
            "{linked}"
        );
    }
}
