use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{symlink, MetadataExt};
use std::path::{Path, PathBuf};

use super::super::super::race::{done, on_entry, workspace};
use super::super::super::tests::found;
use super::{FileId, Kind, Lister};

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("links-listing-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path.canonicalize().unwrap())
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

type Found = BTreeMap<String, (Kind, PathBuf, Option<FileId>)>;

fn listed(lister: &mut Lister, directory: &Path) -> Found {
    lister.open(directory).unwrap();
    let mut found = Found::new();
    while let Some(entry) = lister.next_entry() {
        let entry = entry.unwrap();
        let name = entry.name().into_string().unwrap();
        let read = entry.metadata().unwrap();
        assert_eq!(
            entry.kind().unwrap(),
            Kind::from(read.file_type()),
            "{name}"
        );
        let single = lister.single(&entry);
        if let Some(id) = single {
            assert_eq!(id, (read.dev(), read.ino()), "{name}");
        }
        let value = (entry.kind().unwrap(), entry.path(), single);
        assert!(found.insert(name, value).is_none());
    }
    found
}

#[test]
fn every_entry_is_listed_with_its_kind_and_path() {
    let scratch = Scratch::new("kinds");
    let root = &scratch.0;
    fs::write(root.join("plain.txt"), "x\n").unwrap();
    fs::write(root.join(".hidden"), "x\n").unwrap();
    fs::create_dir(root.join("folder")).unwrap();
    symlink("plain.txt", root.join("link")).unwrap();
    let found = listed(&mut Lister::default(), root);
    let kinds: Vec<_> = found
        .iter()
        .map(|(name, (kind, ..))| (name.as_str(), *kind))
        .collect();
    assert_eq!(
        kinds,
        [
            (".hidden", Kind::File),
            ("folder", Kind::Folder),
            ("link", Kind::Link),
            ("plain.txt", Kind::File),
        ]
    );
    for (name, (_, path, _)) in &found {
        assert_eq!(*path, root.join(name));
    }
}

/// What the search takes on trust from a listing: only a regular file with
/// no other name is ever said to have none.
#[test]
fn only_a_file_with_no_other_name_is_called_single() {
    let scratch = Scratch::new("single");
    let root = &scratch.0;
    fs::create_dir(root.join("inside")).unwrap();
    fs::write(root.join("alone"), "x\n").unwrap();
    fs::write(root.join("shared"), "x\n").unwrap();
    fs::hard_link(root.join("shared"), root.join("inside/second")).unwrap();
    symlink("alone", root.join("link")).unwrap();
    let mut lister = Lister::default();
    let found = listed(&mut lister, root);
    for name in ["shared", "link", "inside"] {
        assert_eq!(found[name].2, None, "{name}");
    }
    assert_eq!(listed(&mut lister, &root.join("inside"))["second"].2, None);
    // Without this the faster reading would be lost and nothing would show it.
    assert_eq!(found["alone"].2.is_some(), cfg!(target_os = "macos"));
}

#[test]
fn one_lister_lists_folder_after_folder() {
    let scratch = Scratch::new("several");
    let root = &scratch.0;
    for (folder, files) in [("a", 30), ("b", 0), ("c", 3)] {
        fs::create_dir(root.join(folder)).unwrap();
        for index in 0..files {
            fs::write(root.join(format!("{folder}/{index}")), "").unwrap();
        }
    }
    let mut lister = Lister::default();
    for (folder, files) in [("a", 30), ("b", 0), ("c", 3)] {
        assert_eq!(
            listed(&mut lister, &root.join(folder)).len(),
            files,
            "{folder}"
        );
    }
    // One left half read says nothing about the next.
    lister.open(&root.join("a")).unwrap();
    assert!(lister.next_entry().is_some());
    assert_eq!(listed(&mut lister, &root.join("c")).len(), 3);
}

#[test]
fn a_missing_folder_is_reported_as_missing() {
    let scratch = Scratch::new("missing");
    let error = Lister::default().open(&scratch.0.join("gone")).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
}

#[test]
fn no_file_is_called_single_once_its_folder_changed() {
    let scratch = Scratch::new("changed");
    let root = &scratch.0;
    for name in ["one", "two", "three"] {
        fs::write(root.join(name), "x\n").unwrap();
    }
    let mut lister = Lister::default();
    lister.open(root).unwrap();
    let first = lister.next_entry().unwrap().unwrap();
    assert_eq!(lister.single(&first).is_some(), cfg!(target_os = "macos"));
    fs::rename(root.join(first.name()), root.join("renamed")).unwrap();
    assert_eq!(lister.single(&first), None);
    while let Some(entry) = lister.next_entry() {
        assert_eq!(lister.single(&entry.unwrap()), None);
    }
    // The next listing begins afresh.
    let found = listed(&mut lister, root);
    assert_eq!(found["renamed"].2.is_some(), cfg!(target_os = "macos"));
}

/// A file with a second name outside the project, renamed inside while its
/// folder is read, has one name there still. Counted as two it would look as
/// if every name of it were in the project.
#[test]
fn a_file_renamed_while_its_folder_is_listed_counts_once() {
    let root = workspace("listing-renamed");
    let away = Scratch::new("renamed-away");
    fs::write(away.0.join("kept.txt"), "x\n").unwrap();
    fs::hard_link(away.0.join("kept.txt"), root.join("notes/a.txt")).unwrap();
    for index in 0..40 {
        fs::write(root.join(format!("notes/other-{index}.txt")), "x\n").unwrap();
    }
    let settled = found(&root).unwrap();
    assert!(settled.contains(&root.join("notes/a.txt")), "{settled:?}");
    let (mut counted, mut renamed) = (false, false);
    on_entry(move |root, relative| {
        if counted && !renamed && relative.starts_with("notes/") {
            renamed = true;
            fs::rename(root.join("notes/a.txt"), root.join("notes/b.txt")).unwrap();
        }
        counted |= relative == "notes/a.txt";
    });
    let result = found(&root);
    done();
    // Met last of all, it was never renamed. Either way it is withheld.
    let names = result.unwrap();
    assert!(
        names
            .iter()
            .any(|name| name.starts_with(root.join("notes"))),
        "{names:?}"
    );
    let _ = fs::remove_dir_all(&root);
}

/// Files that had one name when their folder was read, and by the time the
/// search came to them were second names of a protected file.
#[test]
fn an_ordinary_file_replaced_by_a_protected_one_is_withheld() {
    let root = workspace("listing-replaced");
    fs::write(root.join(".env"), "SYNTHETIC=placeholder\n").unwrap();
    let names = ["notes/a.txt", "notes/b.txt", "notes/c.txt"];
    for name in names {
        fs::write(root.join(name), "x\n").unwrap();
    }
    let mut replaced = Vec::new();
    let aliases = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let kept = aliases.clone();
    on_entry(move |root, relative| {
        if !replaced.is_empty() || !names.contains(&relative) {
            return;
        }
        for name in names.into_iter().filter(|name| *name != relative) {
            fs::remove_file(root.join(name)).unwrap();
            fs::hard_link(root.join(".env"), root.join(name)).unwrap();
            replaced.push(name);
            kept.borrow_mut().push(root.join(name));
        }
    });
    let result = found(&root);
    done();
    let aliases = aliases.borrow();
    assert_eq!(aliases.len(), 2);
    let names = result.unwrap();
    for alias in aliases.iter() {
        assert!(names.contains(alias), "{alias:?}: {names:?}");
    }
    let _ = fs::remove_dir_all(&root);
}

/// A folder that appeared while its parent was read is never passed over.
#[test]
fn a_folder_made_while_its_parent_is_listed_is_searched_or_refused() {
    let root = workspace("listing-new-folder");
    fs::write(root.join(".env"), "SYNTHETIC=placeholder\n").unwrap();
    fs::write(root.join("notes/a.txt"), "x\n").unwrap();
    let mut made = false;
    on_entry(move |root, relative| {
        if relative == "notes/a.txt" && !made {
            made = true;
            fs::create_dir(root.join("notes/new")).unwrap();
            fs::hard_link(root.join(".env"), root.join("notes/new/copy.txt")).unwrap();
        }
    });
    let result = found(&root);
    done();
    // A listing may miss the folder. The link count then refuses.
    if let Ok(names) = result {
        let copy = root.join("notes/new/copy.txt");
        assert!(names.contains(&copy), "{names:?}");
    }
    let _ = fs::remove_dir_all(&root);
}
