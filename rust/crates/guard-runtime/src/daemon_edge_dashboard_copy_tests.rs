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
        .collect()
}

fn age(path: &Path, limit: Duration) {
    let old = SystemTime::now() - limit;
    fs::File::open(path).unwrap().set_modified(old).unwrap();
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
    age(&kept.join("index.html"), IDLE_LIMIT * 2);
    let written = fs::metadata(kept.join("index.html")).unwrap().modified();

    assert_eq!(keep_dashboard(&home, &source), Some(kept.clone()));

    let after = fs::metadata(kept.join("index.html")).unwrap().modified();
    assert_eq!(after.unwrap(), written.unwrap());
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
fn other_versions_are_removed_once_idle() {
    let (_base, home, source) = fixture();
    let first = keep_dashboard(&home, &source).unwrap();
    fs::write(source.join("index.html"), "<head>next</head>").unwrap();
    let second = keep_dashboard(&home, &source).unwrap();
    assert!(first.is_dir());

    age(&first, IDLE_LIMIT * 2);
    age(&second, IDLE_LIMIT * 2);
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
