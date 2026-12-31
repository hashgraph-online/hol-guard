use std::fs::{self, File, OpenOptions};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::{symlink, FileExt, PermissionsExt};
use std::path::Path;

use super::{entries, look, Listed};

fn open(path: &Path) -> OwnedFd {
    File::open(path).unwrap().into()
}

/// Each entry says what a look at it says. How many the listing described.
fn assert_same(path: &Path) -> usize {
    let dir = open(path);
    let found = entries(&dir, None).unwrap();
    let mut names: Vec<_> = fs::read_dir(path)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_encoded_bytes())
        .collect();
    names.sort();
    assert_eq!(
        found.iter().map(|entry| &entry.name).collect::<Vec<_>>(),
        names.iter().collect::<Vec<_>>()
    );
    for entry in &found {
        let now = look(dir.as_fd(), &entry.name).unwrap();
        assert_eq!(entry.look(dir.as_fd()).unwrap(), now, "{:?}", entry.name);
    }
    found.iter().filter(|entry| entry.seen.is_some()).count()
}

#[test]
fn a_listing_says_what_a_look_at_each_entry_says() {
    let root = tempfile::tempdir().unwrap();
    let at = |name: &str| root.path().join(name);
    fs::write(at("plain"), "text\n").unwrap();
    fs::write(at("empty"), "").unwrap();
    fs::write(at("private"), "x\n").unwrap();
    fs::set_permissions(at("private"), fs::Permissions::from_mode(0o400)).unwrap();
    fs::write(at("one"), "x\n").unwrap();
    fs::hard_link(at("one"), at("two")).unwrap();
    fs::create_dir(at("folder")).unwrap();
    symlink("plain", at("link")).unwrap();
    symlink("folder", at("folder-link")).unwrap();
    let described = assert_same(root.path());
    // Only regular files, and only where the system can say so in a batch.
    assert_eq!(described, if cfg!(target_os = "macos") { 5 } else { 0 });
    // Reading it once moves nothing for the next reader.
    let dir = open(root.path());
    assert_eq!(entries(&dir, None).unwrap().len(), 8);
    assert_eq!(entries(&dir, None).unwrap().len(), 8);
}

/// A change shows in the listing at once, also while the file is still open:
/// what a run wrote is told from what it left alone by these values.
#[test]
fn a_change_shows_in_the_next_listing() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("file");
    fs::write(&path, "first\n").unwrap();
    for round in 0..50u8 {
        let file = OpenOptions::new().write(true).open(&path).unwrap();
        file.write_all_at(&[round], 0).unwrap();
        assert_same(root.path());
        file.set_len(u64::from(round) + 1).unwrap();
        assert_same(root.path());
        fs::set_permissions(
            &path,
            fs::Permissions::from_mode(0o600 | u32::from(round % 2)),
        )
        .unwrap();
        assert_same(root.path());
        let second = root.path().join("second");
        fs::hard_link(&path, &second).unwrap();
        assert_same(root.path());
        fs::remove_file(&second).unwrap();
        assert_same(root.path());
    }
}

#[test]
fn an_entry_that_is_gone_is_nothing() {
    let root = tempfile::tempdir().unwrap();
    let gone = Listed {
        name: b"gone".to_vec(),
        seen: None,
    };
    assert_eq!(gone.look(open(root.path()).as_fd()).unwrap(), None);
}

#[test]
fn a_listing_stops_when_the_time_is_over() {
    use crate::capture::Capture;
    let home = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("a"), "a").unwrap();
    let journal = crate::store::Journal::open(home.path()).unwrap();
    let mut writer = journal
        .begin("s", root.path(), crate::record::Origin::Run)
        .unwrap();
    let budget = crate::Budget {
        time: std::time::Duration::ZERO,
        ..crate::Budget::default()
    };
    let capture = Capture::new(&mut writer, root.path(), budget).unwrap();
    let dir = crate::at::open_root(&fs::canonicalize(root.path()).unwrap()).unwrap();
    assert!(entries(&dir, None).is_ok());
    assert!(matches!(
        entries(&dir, Some(capture.deadline())),
        Err(crate::JournalError::OverBudget(crate::Limit::Time))
    ));
}
