#![cfg(target_os = "macos")]

use std::cell::Cell;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::super::super::race::{done, on_entry, workspace};
use super::super::super::tests::found;
use super::super::super::{Bounds, LINK_CHECK_BUDGET_REASON_CODE};
use super::super::walk;

thread_local! {
    static FROM: Cell<Option<usize>> = const { Cell::new(None) };
}

pub(super) fn from() -> Option<usize> {
    FROM.with(Cell::get)
}

/// Runs `search` with helpers from the `from`th entry on.
fn helped<T>(from: usize, search: impl FnOnce() -> T) -> T {
    FROM.with(|slot| slot.set(Some(from)));
    let found = search();
    FROM.with(|slot| slot.set(None));
    found
}

const BOUNDS: Bounds = Bounds {
    entries: 50_000,
    time: Duration::from_secs(60),
};

/// More folders than may be open ahead, some of them inside others.
fn wide(name: &str) -> PathBuf {
    let root = workspace(name);
    for outer in 0..40 {
        for inner in 0..4 {
            let folder = root.join(format!("wide/{outer}/{inner}"));
            fs::create_dir_all(&folder).unwrap();
            fs::write(folder.join("one.txt"), "x\n").unwrap();
            fs::write(folder.join("two.txt"), "x\n").unwrap();
        }
    }
    root
}

/// The files a walk visits, each once, and whether the tree held still.
fn walked(root: &Path) -> (bool, BTreeSet<String>) {
    let mut names = BTreeSet::new();
    let stable = walk(root, BOUNDS, &|_, _| false, |_, relative, _| {
        assert!(names.insert(relative.to_string()), "{relative} came twice");
    })
    .unwrap_or_else(|error| panic!("{}", error.reason_code));
    (stable, names)
}

#[test]
fn helpers_change_nothing_about_what_is_found() {
    let root = wide("ahead-same");
    fs::write(root.join(".env"), "SYNTHETIC=placeholder\n").unwrap();
    fs::hard_link(root.join(".env"), root.join("wide/39/3/alias.txt")).unwrap();
    let alone = walked(&root);
    assert!(alone.0);
    assert!(alone.1.len() > 320);
    let withheld = found(&root).unwrap();
    assert!(withheld.contains(&root.join("wide/39/3/alias.txt")));
    for from in [0, 1, 100] {
        assert_eq!(helped(from, || walked(&root)), alone, "from {from}");
        assert_eq!(helped(from, || found(&root)).as_ref(), Ok(&withheld));
    }
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_search_that_stops_early_does_not_wait_for_its_helpers() {
    let root = wide("ahead-budget");
    let few = Bounds {
        entries: 60,
        ..BOUNDS
    };
    let stopped = helped(0, || walk(&root, few, &|_, _| false, |_, _, _| {}));
    assert_eq!(
        stopped.err().map(|error| error.reason_code),
        Some(LINK_CHECK_BUDGET_REASON_CODE.to_string())
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_folder_removed_before_its_turn_is_noticed() {
    let root = wide("ahead-removed");
    on_entry(|root, relative| {
        if relative == "notes" {
            fs::remove_dir_all(root.join("notes")).unwrap();
        }
    });
    let (stable, names) = helped(0, || walked(&root));
    done();
    assert!(!stable);
    assert!(names.len() >= 320);
    let _ = fs::remove_dir_all(&root);
}
