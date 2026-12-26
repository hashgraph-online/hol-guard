use super::{git_bash_root, lists_program, program_operand};
use std::fs;

fn install() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    let bin = root.path().join("usr").join("bin");
    fs::create_dir_all(&bin).unwrap();
    for name in ["ls.exe", "env.exe", "msys-2.0.dll"] {
        fs::write(bin.join(name), "").unwrap();
    }
    fs::create_dir(bin.join("folder")).unwrap();
    root
}

#[test]
fn a_program_under_the_git_bash_folder_is_listed() {
    let root = install();
    for value in [
        "/usr/bin/env",
        "/bin/env",
        "/usr/bin/env.exe",
        "/usr/bin",
        "/bin/",
    ] {
        assert!(lists_program(value, root.path()), "{value}");
    }
}

#[test]
fn anything_but_a_program_file_there_keeps_its_review() {
    let root = install();
    for value in [
        "/usr/bin/missing",
        "/usr/bin/folder",
        "/usr/bin/../../Users",
        "/usr/bin/.hidden",
        "/usr/bin/a/b",
        "/usr/bin/*",
        "/usr/binx",
        "/usr/lib/env",
        "/etc/passwd",
        "usr/bin/env",
        "/usr/bin/env;x",
    ] {
        assert!(!lists_program(value, root.path()), "{value}");
    }
    assert_eq!(program_operand("/usr/bin/env"), Some(Some("env")));
    assert_eq!(program_operand("/usr/bin/../x"), None);
}

#[test]
fn only_an_msys_ls_names_the_install() {
    let root = install();
    let bin = root.path().join("usr").join("bin");
    let path = std::env::join_paths([bin.as_path()]).unwrap();
    assert_eq!(git_bash_root(&path).as_deref(), Some(root.path()));

    // An `ls` beside no MSYS runtime, or in a folder that is not `usr/bin`,
    // reads `/usr/bin` from the drive root instead.
    fs::remove_file(bin.join("msys-2.0.dll")).unwrap();
    assert_eq!(git_bash_root(&path), None);
    let other = tempfile::tempdir().unwrap();
    fs::write(other.path().join("ls.exe"), "").unwrap();
    fs::write(other.path().join("msys-2.0.dll"), "").unwrap();
    let path = std::env::join_paths([other.path()]).unwrap();
    assert_eq!(git_bash_root(&path), None);
}
