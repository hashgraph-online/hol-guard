use std::fs::{self, File};
use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, SystemTime};

use super::{
    checked, create, parent, path_for, prune, remove_dropped_in, take_pending, DROPPED_PREFIX,
    MAX_IDLE, PREFIX,
};

fn session(name: &str) -> String {
    format!("{name}-{}", std::process::id())
}

#[test]
fn one_session_gets_one_closed_directory_and_another_session_its_own() {
    let first = create("claude-code", &session("first")).expect("session directory");
    let again = create("claude-code", &session("first")).expect("same directory");
    let other = create("claude-code", &session("other")).expect("other directory");
    let harness = create("codex", &session("first")).expect("other harness");
    assert_eq!(first, again);
    assert_ne!(first, other);
    assert_ne!(first, harness);
    assert_eq!(
        fs::metadata(&first).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert!(first
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .starts_with(PREFIX));
    for path in [first, other, harness] {
        fs::remove_dir_all(path).unwrap();
    }
}

#[test]
fn no_session_names_no_directory() {
    assert_eq!(create("claude-code", ""), None);
    assert_eq!(create("", "abc"), None);
    assert_eq!(create("claude-code", &"s".repeat(257)), None);
}

#[test]
fn a_shared_link_or_foreign_directory_is_never_taken() {
    // Creating one session makes the closed parent the others sit in.
    fs::remove_dir_all(create("claude-code", &session("parent")).unwrap()).unwrap();
    let parent = parent().unwrap();
    let open = path_for(&parent, "claude-code", &session("open"));
    fs::create_dir(&open).unwrap();
    fs::set_permissions(&open, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(checked(&open), None);
    assert_eq!(create("claude-code", &session("open")), None);
    fs::remove_dir(&open).unwrap();

    let target = tempfile::tempdir().unwrap();
    fs::set_permissions(target.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let link = path_for(&parent, "claude-code", &session("link"));
    std::os::unix::fs::symlink(target.path(), &link).unwrap();
    assert_eq!(checked(&link), None);
    assert_eq!(create("claude-code", &session("link")), None);
    fs::remove_file(&link).unwrap();

    let elsewhere = tempfile::tempdir().unwrap();
    let nested = elsewhere.path().join(format!("{PREFIX}{}", "0".repeat(32)));
    fs::create_dir(&nested).unwrap();
    fs::set_permissions(&nested, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(checked(&nested), None);
    let misnamed = parent.join(format!("{PREFIX}not-a-digest-{}", std::process::id()));
    fs::create_dir(&misnamed).unwrap();
    fs::set_permissions(&misnamed, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(checked(&misnamed), None);
    fs::remove_dir(&misnamed).unwrap();
}

#[test]
fn an_idle_session_directory_is_pruned_and_an_active_one_kept() {
    let idle = create("claude-code", &session("idle")).unwrap();
    fs::write(idle.join("left-behind.txt"), b"x").unwrap();
    let past = SystemTime::now() - MAX_IDLE - Duration::from_secs(60);
    File::open(&idle).unwrap().set_modified(past).unwrap();
    let active = create("claude-code", &session("active")).unwrap();
    // A cache clone being made now keeps its source's old modification
    // time, and is still not pruned from under its seeding.
    let staging = idle
        .parent()
        .unwrap()
        .join(format!(".seed-test-{}", std::process::id()));
    fs::create_dir(&staging).unwrap();
    File::open(&staging).unwrap().set_modified(past).unwrap();
    prune(idle.parent().unwrap());
    assert!(!idle.exists());
    assert!(active.exists());
    assert!(staging.exists());
    fs::remove_dir_all(active).unwrap();
    fs::remove_dir_all(staging).unwrap();
}

#[test]
fn an_idle_session_directory_is_moved_aside_and_removed_later() {
    let idle = create("claude-code", &session("aside")).unwrap();
    fs::write(idle.join("left-behind.txt"), b"x").unwrap();
    let past = SystemTime::now() - MAX_IDLE - Duration::from_secs(60);
    File::open(&idle).unwrap().set_modified(past).unwrap();
    let active = create("claude-code", &session("aside-active")).unwrap();
    let name = idle.file_name().unwrap().to_str().unwrap().to_owned();
    let parent = idle.parent().unwrap().to_path_buf();
    prune(&parent);
    assert!(!idle.exists());
    // Moved aside with what it holds, and only then removed.
    let aside: Vec<_> = fs::read_dir(&parent)
        .unwrap()
        .flatten()
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with(&format!("{DROPPED_PREFIX}{name}-"))
        })
        .map(|entry| entry.path())
        .collect();
    assert_eq!(aside.len(), 1);
    assert!(aside[0].join("left-behind.txt").exists());
    // Other test processes share the folder, so only a folder of this test's
    // own is swept.
    let own = tempfile::tempdir().unwrap();
    let moved = own.path().join(aside[0].file_name().unwrap());
    fs::rename(&aside[0], &moved).unwrap();
    remove_dropped_in(own.path());
    assert!(!moved.exists());
    assert!(active.exists());
    // A directory moved aside is never given to a session.
    assert!(checked(&parent.join(format!("{DROPPED_PREFIX}{name}"))).is_none());
    fs::remove_dir_all(active).unwrap();
}

#[test]
fn a_directory_moved_aside_asks_for_a_cleanup() {
    let parent = tempfile::tempdir().unwrap();
    let digest = format!("{:032x}", std::process::id());
    fs::create_dir(
        parent
            .path()
            .join(format!("{DROPPED_PREFIX}{PREFIX}{digest}-1")),
    )
    .unwrap();
    prune(parent.path());
    assert!(take_pending());
}

#[test]
fn a_cleanup_leaves_directories_it_did_not_move_aside() {
    let own = tempfile::tempdir().unwrap();
    let parent = own.path();
    let digest = format!("{:032x}", std::process::id());
    let others = [
        format!("{DROPPED_PREFIX}notes-{digest}"),
        format!("{DROPPED_PREFIX}{PREFIX}{digest}"),
        format!("{DROPPED_PREFIX}{PREFIX}{digest}-"),
        format!("{DROPPED_PREFIX}{PREFIX}{digest}-1-old"),
        format!("{DROPPED_PREFIX}{PREFIX}{}-1", &digest[1..]),
    ]
    .map(|name| parent.join(name));
    for other in &others {
        fs::create_dir(other).unwrap();
    }
    let moved = parent.join(format!("{DROPPED_PREFIX}{PREFIX}{digest}-2"));
    fs::create_dir(&moved).unwrap();
    remove_dropped_in(parent);
    assert!(!moved.exists());
    for other in others {
        assert!(other.exists(), "{}", other.display());
    }
}
