use super::*;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::time::Duration;

const DYNLOAD: &str = "usr/lib/python3.12/lib-dynload";

fn mode(path: &Path, bits: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(bits)).unwrap();
}

fn found(real: &Path, top: &Path, owner: u32) -> Vec<PathBuf> {
    let later = Instant::now() + Duration::from_secs(60);
    roots_under(real, top, owner, true, later)
}

/// A pretend system tree, returned with its interpreter and owner.
fn system(base: &Path) -> (PathBuf, PathBuf, u32) {
    let top = base.canonicalize().unwrap();
    let mut folder = top.clone();
    mode(&folder, 0o755);
    for part in ["usr", "lib", "python3.12", "lib-dynload"] {
        folder.push(part);
        fs::create_dir(&folder).unwrap();
        mode(&folder, 0o755);
    }
    fs::write(folder.join("_example.so"), b"module").unwrap();
    mode(&folder.join("_example.so"), 0o644);
    fs::create_dir(top.join("usr/bin")).unwrap();
    mode(&top.join("usr/bin"), 0o755);
    let interpreter = top.join("usr/bin/python3.12");
    fs::write(&interpreter, b"image").unwrap();
    let owner = fs::metadata(&top).unwrap().uid();
    (top, interpreter, owner)
}

#[test]
fn a_sealed_interpreter_gets_its_own_module_folder() {
    let base = tempfile::tempdir().unwrap();
    let (top, interpreter, owner) = system(base.path());
    assert_eq!(found(&interpreter, &top, owner), vec![top.join(DYNLOAD)]);
}

#[test]
fn a_module_others_can_write_refuses_the_folder() {
    for bits in [0o664, 0o646] {
        let base = tempfile::tempdir().unwrap();
        let (top, interpreter, owner) = system(base.path());
        mode(&top.join(DYNLOAD).join("_example.so"), bits);
        assert!(found(&interpreter, &top, owner).is_empty());
    }
}

#[test]
fn a_writable_parent_or_another_owner_refuses_the_folder() {
    let base = tempfile::tempdir().unwrap();
    let (top, interpreter, owner) = system(base.path());
    assert!(found(&interpreter, &top, owner.wrapping_add(1)).is_empty());
    mode(&top.join("usr/lib"), 0o775);
    assert!(found(&interpreter, &top, owner).is_empty());
}

#[test]
fn a_linked_module_folder_is_refused() {
    let base = tempfile::tempdir().unwrap();
    let (top, interpreter, owner) = system(base.path());
    fs::rename(top.join(DYNLOAD), top.join("usr/lib/elsewhere")).unwrap();
    symlink(top.join("usr/lib/elsewhere"), top.join(DYNLOAD)).unwrap();
    assert!(found(&interpreter, &top, owner).is_empty());
}

#[test]
fn an_interpreter_elsewhere_or_by_another_name_gets_nothing() {
    let base = tempfile::tempdir().unwrap();
    let (top, interpreter, owner) = system(base.path());
    // A workspace folder laid out like the system one is never consulted.
    let project = top.join("project/usr/bin");
    fs::create_dir_all(&project).unwrap();
    fs::write(project.join("python3.12"), b"image").unwrap();
    assert!(found(&project.join("python3.12"), &top, owner).is_empty());
    for name in ["python3", "python3.12-config", "pypy3.12", "python2.7"] {
        let other = interpreter.with_file_name(name);
        assert!(found(&other, &top, owner).is_empty(), "{name}");
    }
}

#[test]
fn distribution_packages_need_an_interpreter_that_sees_them() {
    let base = tempfile::tempdir().unwrap();
    let (top, interpreter, owner) = system(base.path());
    let mut folder = top.join("usr/lib");
    for part in ["python3", "dist-packages"] {
        folder.push(part);
        fs::create_dir(&folder).unwrap();
        mode(&folder, 0o755);
    }
    let later = Instant::now() + Duration::from_secs(60);
    assert!(found(&interpreter, &top, owner).contains(&folder));
    assert_eq!(
        roots_under(&interpreter, &top, owner, false, later),
        vec![top.join(DYNLOAD)]
    );

    let venv = top.join("project/.venv");
    fs::create_dir_all(venv.join("bin")).unwrap();
    let launcher = [venv.join("bin/python"), interpreter.clone()];
    assert!(sees_system_packages(&[interpreter]));
    for (setting, wanted) in [("false", false), ("true", true)] {
        let text = format!("home = /usr/bin\ninclude-system-site-packages = {setting}\n");
        fs::write(venv.join("pyvenv.cfg"), text).unwrap();
        assert_eq!(sees_system_packages(&launcher), wanted, "{setting}");
    }
}

#[test]
fn a_spent_deadline_gives_no_folder() {
    let base = tempfile::tempdir().unwrap();
    let (top, interpreter, owner) = system(base.path());
    assert!(roots_under(&interpreter, &top, owner, true, Instant::now()).is_empty());
}
