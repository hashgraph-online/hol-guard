use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::sync::atomic::AtomicUsize;
use std::time::{Duration, Instant};

use crate::ahead::Place;
use crate::macos_tests::Scratch;
use crate::{Ahead, Opened, Reader};

/// Every folder comes back once with the note it was given, however many
/// more there are than may be open at a time.
#[test]
fn every_folder_named_is_handed_out_once() {
    let scratch = Scratch::new("ahead-all");
    let root = &scratch.0;
    let mut expected = BTreeSet::from([root.clone()]);
    for outer in 0..30 {
        for inner in 0..5 {
            let folder = root.join(format!("{outer}/{inner}"));
            fs::create_dir_all(&folder).unwrap();
            fs::write(folder.join("file"), "x").unwrap();
            expected.insert(folder);
        }
        expected.insert(root.join(outer.to_string()));
    }
    let mut reader = Reader::default();
    for _ in 0..20 {
        let ahead = Ahead::start(vec![(root.clone(), 0)]);
        let mut found = BTreeSet::new();
        while let Some((path, depth, opened)) = ahead.next_folder() {
            assert_eq!(path.strip_prefix(root).unwrap().components().count(), depth);
            let opened = opened.or_else(|| Opened::read(&mut reader, &path));
            let (folder, mut batch) = opened.unwrap().unchanged_at(&path).unwrap();
            while !batch.is_empty() {
                for entry in batch {
                    if entry.name != "file" {
                        ahead.push(path.join(entry.name), depth + 1);
                    }
                }
                batch = reader.next_batch(&folder).unwrap();
            }
            assert!(found.insert(path));
        }
        assert_eq!(found, expected);
    }
}

#[test]
fn a_folder_that_cannot_be_opened_still_comes_back() {
    let scratch = Scratch::new("ahead-missing");
    let missing: Vec<(PathBuf, usize)> = (0..50)
        .map(|index| (scratch.0.join(index.to_string()), index))
        .collect();
    let ahead = Ahead::start(missing);
    let mut found = BTreeSet::new();
    while let Some((_, index, opened)) = ahead.next_folder() {
        assert!(opened.is_none());
        found.insert(index);
    }
    assert_eq!(found, (0..50).collect());
}

#[test]
fn a_walk_that_ends_early_leaves_no_helper_waiting() {
    let scratch = Scratch::new("ahead-early");
    let folders = (0..200)
        .map(|index| {
            let folder = scratch.0.join(index.to_string());
            fs::create_dir(&folder).unwrap();
            (folder, ())
        })
        .collect();
    let ahead = Ahead::start(folders);
    assert!(ahead.next_folder().is_some());
    let helpers = ahead.helpers();
    drop(ahead);
    let begun = Instant::now();
    while helpers() > 0 {
        assert!(begun.elapsed() < Duration::from_secs(30), "a helper waits");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The first entries were read before the folder's turn came, so what
/// happened to it since must not be missed.
#[test]
fn a_folder_is_used_only_if_nothing_about_it_changed() {
    let scratch = Scratch::new("ahead-changed");
    let (folder, moved) = (scratch.0.join("folder"), scratch.0.join("moved"));
    fs::create_dir(&folder).unwrap();
    fs::write(folder.join("one"), "x").unwrap();
    let mut reader = Reader::default();
    let mut ahead = || Opened::read(&mut reader, &folder).unwrap();

    let (_, batch) = ahead().unchanged_at(&folder).unwrap();
    assert_eq!(batch.len(), 1);

    let opened = ahead();
    fs::write(folder.join("two"), "x").unwrap();
    assert!(opened.unchanged_at(&folder).is_none(), "a name was added");

    let opened = ahead();
    fs::rename(&folder, &moved).unwrap();
    assert!(opened.unchanged_at(&folder).is_none(), "nothing is there");

    fs::create_dir(&folder).unwrap();
    let opened = ahead();
    fs::rename(&folder, scratch.0.join("aside")).unwrap();
    fs::create_dir(&folder).unwrap();
    assert!(opened.unchanged_at(&folder).is_none(), "another is there");

    let opened = ahead();
    fs::remove_dir(&folder).unwrap();
    symlink(&moved, &folder).unwrap();
    assert!(opened.unchanged_at(&folder).is_none(), "a link is there");
}

/// Helpers that a disk holds keep their places, so later walks start no more.
#[test]
fn a_helper_that_has_not_ended_keeps_its_place() {
    static TAKEN: AtomicUsize = AtomicUsize::new(0);
    let first = Place::take(&TAKEN, 2).unwrap();
    let second = Place::take(&TAKEN, 2).unwrap();
    assert!(Place::take(&TAKEN, 2).is_none());
    drop(first);
    let third = Place::take(&TAKEN, 2).unwrap();
    assert!(Place::take(&TAKEN, 2).is_none());
    drop((second, third));
    assert!(Place::take(&TAKEN, 2).is_some());
}
