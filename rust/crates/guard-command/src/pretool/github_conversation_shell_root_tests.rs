//! Which shells keep `/tmp` on a folder the body-file candidates hold.

use super::unknown;
use guard_contracts::GuardExecutionEnvironmentV1;
use std::path::Path;

const GIT_MOUNTS: &str = "# Git for Windows\nnone / cygdrive binary,posix=0,noacl,user 0 0\nnone /tmp usertemp binary,posix=0,noacl 0 0\n";
const MSYS2_MOUNTS: &str = "# MSYS2\nnone / cygdrive binary,posix=0,noacl,user 0 0\n";

fn stamp(names: &[&str], path: &str) -> GuardExecutionEnvironmentV1 {
    let mut stamp = GuardExecutionEnvironmentV1::unavailable();
    stamp.environment_names = names.iter().map(|name| (*name).to_owned()).collect();
    stamp.path = path.to_owned();
    stamp
}

/// An MSYS2-based install: `usr/bin/msys-2.0.dll` plus the mount table.
fn msys_root(base: &Path, name: &str, mounts: Option<&str>) -> String {
    let root = base.join(name);
    std::fs::create_dir_all(root.join("usr").join("bin")).unwrap();
    std::fs::create_dir_all(root.join("etc")).unwrap();
    std::fs::write(root.join("usr").join("bin").join("msys-2.0.dll"), b"").unwrap();
    if let Some(mounts) = mounts {
        std::fs::write(root.join("etc").join("fstab"), mounts).unwrap();
    }
    root.join("usr").join("bin").to_str().unwrap().to_owned()
}

fn cygwin_root(base: &Path) -> String {
    let bin = base.join("cygwin").join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::write(bin.join("cygwin1.dll"), b"").unwrap();
    bin.to_str().unwrap().to_owned()
}

fn joined(entries: &[&str]) -> String {
    entries.join(";")
}

#[test]
fn an_unknown_session_keeps_the_tmp_unnamed() {
    assert!(unknown(None, &[]));
}

#[test]
fn a_session_with_no_msys_or_cygwin_variable_is_not_remapped() {
    let base = tempfile::tempdir().unwrap();
    let path = joined(&[&msys_root(base.path(), "msys64", Some(MSYS2_MOUNTS))]);
    for names in [&["PATH", "TEMP"][..], &[][..]] {
        assert!(!unknown(Some(&stamp(names, &path)), &[]), "{names:?}");
    }
}

#[test]
fn git_for_windows_bash_maps_tmp_to_the_user_temp() {
    let base = tempfile::tempdir().unwrap();
    let path = joined(&[&msys_root(base.path(), "git", Some(GIT_MOUNTS))]);
    assert!(!unknown(Some(&stamp(&["MSYSTEM"], &path)), &[]));
}

#[test]
fn a_git_root_is_found_from_its_cmd_and_mingw_folders() {
    let base = tempfile::tempdir().unwrap();
    msys_root(base.path(), "git", Some(GIT_MOUNTS));
    let cmd = base.path().join("git").join("cmd");
    let mingw = base.path().join("git").join("mingw64").join("bin");
    std::fs::create_dir_all(&cmd).unwrap();
    std::fs::create_dir_all(&mingw).unwrap();
    for entry in [&cmd, &mingw] {
        let path = joined(&[entry.to_str().unwrap()]);
        assert!(!unknown(Some(&stamp(&["MSYSTEM"], &path)), &[]));
    }
}

#[test]
fn a_full_msys2_install_maps_tmp_to_its_own_folder() {
    let base = tempfile::tempdir().unwrap();
    let path = joined(&[&msys_root(base.path(), "msys64", Some(MSYS2_MOUNTS))]);
    assert!(unknown(Some(&stamp(&["MSYSTEM"], &path)), &[]));
}

#[test]
fn an_install_with_no_mount_table_is_not_trusted_to_use_the_user_temp() {
    let base = tempfile::tempdir().unwrap();
    let path = joined(&[&msys_root(base.path(), "msys64", None)]);
    assert!(unknown(Some(&stamp(&["MSYSTEM"], &path)), &[]));
}

#[test]
fn an_msys_variable_with_no_install_on_the_path_is_unknown() {
    let base = tempfile::tempdir().unwrap();
    let other = base.path().join("tools");
    std::fs::create_dir_all(&other).unwrap();
    let path = joined(&[other.to_str().unwrap(), "relative\\bin"]);
    assert!(unknown(Some(&stamp(&["MSYSTEM"], &path)), &[]));
}

#[test]
fn one_install_that_does_not_use_the_user_temp_keeps_the_review() {
    let base = tempfile::tempdir().unwrap();
    let path = joined(&[
        &msys_root(base.path(), "git", Some(GIT_MOUNTS)),
        &msys_root(base.path(), "msys64", Some(MSYS2_MOUNTS)),
    ]);
    assert!(unknown(Some(&stamp(&["MSYSTEM"], &path)), &[]));
}

#[test]
fn cygwin_keeps_the_review_whatever_else_the_path_holds() {
    let base = tempfile::tempdir().unwrap();
    let git = msys_root(base.path(), "git", Some(GIT_MOUNTS));
    let cygwin = cygwin_root(base.path());
    assert!(unknown(Some(&stamp(&["CYGWIN"], &git)), &[]));
    assert!(unknown(
        Some(&stamp(&["MSYSTEM"], &joined(&[&git, &cygwin]))),
        &[]
    ));
}

#[test]
fn a_variable_set_inline_on_the_command_counts_and_names_match_in_any_case() {
    let base = tempfile::tempdir().unwrap();
    let path = joined(&[&msys_root(base.path(), "msys64", Some(MSYS2_MOUNTS))]);
    let session = stamp(&["PATH"], &path);
    assert!(unknown(Some(&session), &["msystem".to_owned()]));
    assert!(!unknown(Some(&session), &["EDITOR".to_owned()]));
    assert!(unknown(Some(&stamp(&["msystem_prefix"], &path)), &[]));
}

#[test]
fn an_oversized_or_foreign_tmp_mount_is_not_the_user_temp() {
    let base = tempfile::tempdir().unwrap();
    let custom = "none /tmp cygdrive binary 0 0\n";
    let path = joined(&[&msys_root(base.path(), "git", Some(custom))]);
    assert!(unknown(Some(&stamp(&["MSYSTEM"], &path)), &[]));
    let big = format!("{}{GIT_MOUNTS}", "# padding\n".repeat(2_000));
    let path = joined(&[&msys_root(base.path(), "bigger", Some(&big))]);
    assert!(unknown(Some(&stamp(&["MSYSTEM"], &path)), &[]));
}
