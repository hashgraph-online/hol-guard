use std::os::unix::fs::{symlink, PermissionsExt};
use std::time::SystemTime;

use super::*;

fn fixture() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let base = tempfile::tempdir().unwrap();
    let home = base.path().join(".hol-guard");
    create_private_directory(&home).unwrap();
    let source = base.path().join("unpacked/static");
    fs::create_dir_all(source.join("assets/chunks")).unwrap();
    fs::create_dir_all(source.join("brand")).unwrap();
    for (name, text) in [
        ("index.html", "<head></head>"),
        ("assets/guard-dashboard.js", "page"),
        ("assets/chunks/home.js", "home"),
        ("brand/mark.svg", "<svg/>"),
        ("favicon.ico", "icon"),
    ] {
        fs::write(source.join(name), text).unwrap();
    }
    (base, home, source)
}

fn names(home: &Path) -> Vec<String> {
    fs::read_dir(home.join(PRIVATE_ROOT_NAME))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name != LOCK_NAME)
        .collect()
}

fn age(path: &Path, limit: Duration) {
    let old = SystemTime::now() - limit;
    File::open(path).unwrap().set_modified(old).unwrap();
}

#[test]
fn the_copy_serves_every_file_after_the_launcher_is_gone() {
    let (_base, home, source) = fixture();
    let files = served_dashboard_files(&source).unwrap();
    assert_eq!(files.len(), 5);

    let kept = keep_dashboard(&home, &source).unwrap();
    fs::remove_dir_all(source.parent().unwrap()).unwrap();

    assert!(kept.starts_with(&home));
    assert_eq!(served_dashboard_files(&kept), Some(files));
    assert_eq!(names(&home).len(), 1);
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&home.join(PRIVATE_ROOT_NAME)), 0o700);
    assert_eq!(mode(&kept), 0o700);
    assert_eq!(mode(&kept.join("index.html")), 0o600);
}

#[test]
fn the_same_dashboard_is_written_once() {
    let (_base, home, source) = fixture();
    let kept = keep_dashboard(&home, &source).unwrap();
    let script = kept.join("assets/guard-dashboard.js");
    age(&script, IDLE_LIMIT * 2);
    let written = fs::metadata(&script).unwrap().modified().unwrap();

    assert_eq!(keep_dashboard(&home, &source), Some(kept));

    assert_eq!(fs::metadata(&script).unwrap().modified().unwrap(), written);
}

#[test]
fn launchers_at_once_never_take_each_others_copy() {
    let (_base, home, source) = fixture();
    let files = served_dashboard_files(&source);
    for _ in 0..20 {
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    let kept = keep_dashboard(&home, &source).unwrap();
                    for _ in 0..5 {
                        assert_eq!(served_dashboard_files(&kept), files);
                    }
                });
            }
        });
        assert_eq!(names(&home).len(), 1);
        fs::remove_dir_all(home.join(PRIVATE_ROOT_NAME)).unwrap();
    }
}

#[test]
fn a_file_name_cannot_lead_out_of_the_copy() {
    let (_base, home, source) = fixture();
    fs::write(source.join("assets").join(r"..\..\..\outside"), "x").unwrap();
    assert_eq!(keep_dashboard(&home, &source), None);
    assert!(names(&home).is_empty());
    assert!(!home.join("outside").exists());
}

#[test]
fn a_copy_that_differs_is_replaced() {
    let (base, home, source) = fixture();
    let files = served_dashboard_files(&source);
    let kept = keep_dashboard(&home, &source).unwrap();

    fs::write(kept.join("assets/guard-dashboard.js"), "other").unwrap();
    assert_eq!(keep_dashboard(&home, &source), Some(kept.clone()));
    assert_eq!(served_dashboard_files(&kept), files);

    let elsewhere = base.path().join("elsewhere");
    fs::rename(&kept, &elsewhere).unwrap();
    symlink(&elsewhere, &kept).unwrap();
    assert_eq!(keep_dashboard(&home, &source), Some(kept.clone()));
    assert!(fs::symlink_metadata(&kept).unwrap().is_dir());
    assert_eq!(served_dashboard_files(&elsewhere), files);
}

#[test]
fn a_copy_whose_page_cannot_be_marked_is_replaced() {
    let (base, home, source) = fixture();
    let files = served_dashboard_files(&source);
    let kept = keep_dashboard(&home, &source).unwrap();
    let page = kept.join(LAST_USE);

    fs::set_permissions(&page, fs::Permissions::from_mode(0o400)).unwrap();
    // Root can write to a read-only page, so there it is marked and reused.
    let expected = match OpenOptions::new().write(true).open(&page) {
        Ok(_) => 0o400,
        Err(_) => 0o600,
    };
    assert_eq!(keep_dashboard(&home, &source), Some(kept.clone()));
    let mode = fs::metadata(&page).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, expected);

    let elsewhere = base.path().join("index.html");
    fs::rename(&page, &elsewhere).unwrap();
    symlink(&elsewhere, &page).unwrap();
    assert_eq!(keep_dashboard(&home, &source), Some(kept.clone()));
    assert!(fs::symlink_metadata(&page).unwrap().is_file());
    assert!(elsewhere.is_file());
    assert_eq!(served_dashboard_files(&kept), files);
}

#[test]
fn a_launcher_that_waits_too_long_gets_a_copy_of_its_own() {
    let (_base, home, source) = fixture();
    let files = served_dashboard_files(&source);
    let root = home.join(PRIVATE_ROOT_NAME);
    let shared = keep_dashboard(&home, &source).unwrap();
    let turn = take_turn(&root).unwrap();

    let own = keep_dashboard(&home, &source).unwrap();
    assert_ne!(own, shared);
    // The launcher whose turn it is may replace the shared copy and clean up.
    fs::remove_dir_all(&shared).unwrap();
    remove_idle(&root, "");
    assert_eq!(served_dashboard_files(&own), files);
    drop(turn);

    age(&own.join(LAST_USE), IDLE_LIMIT * 2);
    assert_eq!(keep_dashboard(&home, &source), Some(shared));
    assert!(!own.exists());
}

#[test]
fn a_folder_that_cannot_be_locked_keeps_no_copy() {
    let (_base, home, source) = fixture();
    let root = home.join(PRIVATE_ROOT_NAME);
    create_private_directory(&root).unwrap();
    fs::create_dir(root.join(LOCK_NAME)).unwrap();
    assert_eq!(keep_dashboard(&home, &source), None);
    assert!(names(&home).is_empty());
}

#[test]
fn other_versions_are_removed_once_idle() {
    let (_base, home, source) = fixture();
    let first = keep_dashboard(&home, &source).unwrap();
    age(&first.join(LAST_USE), IDLE_LIMIT * 2);
    // Handing it out again counts as a use.
    assert_eq!(keep_dashboard(&home, &source), Some(first.clone()));
    let stray = home.join(PRIVATE_ROOT_NAME).join("stray");
    fs::write(&stray, "").unwrap();
    age(&stray, IDLE_LIMIT * 2);

    fs::write(source.join("index.html"), "<head>next</head>").unwrap();
    let second = keep_dashboard(&home, &source).unwrap();
    assert!(first.is_dir());
    assert!(!stray.exists());

    age(&first.join(LAST_USE), IDLE_LIMIT * 2);
    age(&second.join(LAST_USE), IDLE_LIMIT * 2);
    assert_eq!(keep_dashboard(&home, &source), Some(second.clone()));
    assert!(!first.exists());
    assert!(second.is_dir());
}

#[test]
fn nothing_is_kept_without_a_whole_page_or_a_private_home() {
    let (_base, home, source) = fixture();
    fs::set_permissions(&home, fs::Permissions::from_mode(0o777)).unwrap();
    assert_eq!(keep_dashboard(&home, &source), None);
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();

    fs::remove_file(source.join("assets/guard-dashboard.js")).unwrap();
    assert_eq!(keep_dashboard(&home, &source), None);
    assert_eq!(keep_dashboard(&home, &source.join("absent")), None);
    assert!(!home.join(PRIVATE_ROOT_NAME).exists());
}
