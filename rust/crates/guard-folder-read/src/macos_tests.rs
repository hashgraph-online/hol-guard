use std::collections::BTreeMap;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, MetadataExt};
use std::path::{Path, PathBuf};

use super::macos::settled;
use super::{Entry, Folder, Identity, Kind, Reader, State};

pub(super) struct Scratch(pub(super) PathBuf);

impl Scratch {
    pub(super) fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("folder-read-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn listed(path: &Path) -> (usize, Vec<Entry>) {
    let folder = Folder::open(path).unwrap();
    let mut reader = Reader::default();
    let (mut batches, mut entries) = (0, Vec::new());
    loop {
        let batch = reader.next_batch(&folder).unwrap();
        if batch.is_empty() {
            return (batches, entries);
        }
        batches += 1;
        entries.extend(batch);
    }
}

/// The same folder, read one entry at a time.
#[allow(clippy::type_complexity)]
fn one_by_one(path: &Path) -> BTreeMap<Vec<u8>, (Kind, Option<Identity>, Option<State>)> {
    fs::read_dir(path)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let metadata = entry.metadata().unwrap();
            let kind = if metadata.is_file() {
                Kind::File
            } else if metadata.is_dir() {
                Kind::Folder
            } else if metadata.is_symlink() {
                Kind::Link
            } else {
                Kind::Other
            };
            let identity = metadata.is_file().then(|| Identity {
                device: metadata.dev(),
                inode: metadata.ino(),
                links: metadata.nlink(),
            });
            let state = metadata.is_file().then(|| State {
                mode: metadata.mode() & 0o7777,
                changed: (metadata.ctime(), metadata.ctime_nsec()),
                bytes: metadata.len(),
            });
            (
                entry.file_name().as_bytes().to_vec(),
                (kind, identity, state),
            )
        })
        .collect()
}

fn assert_same(path: &Path) -> usize {
    let (batches, entries) = listed(path);
    let expected = one_by_one(path);
    assert_eq!(entries.len(), expected.len());
    for entry in entries {
        let (kind, identity, state) = &expected[entry.name.as_bytes()];
        assert_eq!(entry.kind.as_ref(), Some(kind), "{:?}", entry.name);
        assert_eq!(entry.identity, *identity, "{:?}", entry.name);
        assert_eq!(entry.state, *state, "{:?}", entry.name);
    }
    batches
}

#[test]
fn a_batch_says_what_reading_each_entry_says() {
    let scratch = Scratch::new("kinds");
    let root = &scratch.0;
    fs::write(root.join("plain.txt"), "x\n").unwrap();
    fs::write(root.join("empty"), "").unwrap();
    fs::write(root.join("caf\u{e9} \u{1f4c1}.txt"), "x\n").unwrap();
    fs::write(root.join(".hidden"), "x\n").unwrap();
    fs::write(root.join("first"), "x\n").unwrap();
    fs::hard_link(root.join("first"), root.join("second")).unwrap();
    fs::create_dir(root.join("folder")).unwrap();
    symlink("plain.txt", root.join("to-a-file")).unwrap();
    symlink("folder", root.join("to-a-folder")).unwrap();
    symlink("missing", root.join("to-nothing")).unwrap();
    let _socket = std::os::unix::net::UnixListener::bind(root.join("s")).unwrap();
    assert_same(root);
}

#[test]
fn a_file_with_a_name_elsewhere_reports_every_link() {
    let scratch = Scratch::new("links");
    let root = &scratch.0;
    fs::create_dir(root.join("a")).unwrap();
    fs::create_dir(root.join("b")).unwrap();
    fs::write(root.join("a/file"), "x\n").unwrap();
    fs::hard_link(root.join("a/file"), root.join("b/other")).unwrap();
    let (_, entries) = listed(&root.join("a"));
    assert_eq!(entries[0].identity.unwrap().links, 2);
    assert_same(&root.join("a"));
    assert_same(&root.join("b"));
}

#[test]
fn a_folder_larger_than_a_batch_is_read_to_its_end() {
    let scratch = Scratch::new("many");
    for index in 0..4000 {
        fs::write(
            scratch.0.join(format!("{index:05}-{}", "n".repeat(120))),
            "",
        )
        .unwrap();
    }
    assert!(assert_same(&scratch.0) > 1);
}

/// The buffer is used again, so nothing of the folder before may show.
#[test]
fn one_reader_serves_several_folders() {
    let scratch = Scratch::new("reused");
    for (folder, files) in [("a", 40), ("b", 2), ("c", 0)] {
        fs::create_dir(scratch.0.join(folder)).unwrap();
        for index in 0..files {
            fs::write(scratch.0.join(format!("{folder}/{index}")), "").unwrap();
        }
    }
    let mut reader = Reader::default();
    for (name, files) in [("a", 40), ("b", 2), ("c", 0)] {
        let folder = Folder::open(&scratch.0.join(name)).unwrap();
        assert_eq!(reader.next_batch(&folder).unwrap().len(), files, "{name}");
        assert_eq!(reader.next_batch(&folder).unwrap(), Vec::new(), "{name}");
    }
}

#[test]
fn an_empty_folder_has_no_entries() {
    let scratch = Scratch::new("empty");
    assert_eq!(listed(&scratch.0), (0, Vec::new()));
}

#[test]
fn what_is_not_a_folder_does_not_open() {
    let scratch = Scratch::new("refused");
    let root = &scratch.0;
    fs::create_dir(root.join("folder")).unwrap();
    fs::write(root.join("file"), "x\n").unwrap();
    symlink("folder", root.join("link")).unwrap();
    assert!(Folder::open(&root.join("folder")).is_ok());
    for name in ["file", "link", "missing"] {
        assert!(Folder::open(&root.join(name)).is_err(), "{name}");
    }
}

/// A disk that keeps whole seconds cannot tell two changes in one second
/// apart, so a folder just changed there is never taken as unchanged.
#[test]
fn a_folder_changed_this_second_on_a_coarse_clock_is_not_settled() {
    let now = std::time::UNIX_EPOCH + std::time::Duration::from_millis(100_900);
    assert!(!settled((100, 0), now));
    assert!(!settled((99, 0), now), "the clocks may differ a little");
    assert!(!settled((200, 0), now), "a time to come");
    assert!(settled((98, 0), now));
    assert!(settled((100, 1), now), "a finer clock tells them apart");
}
