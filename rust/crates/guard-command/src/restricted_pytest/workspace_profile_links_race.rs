//! The hard-link search while another process changes the tree under it.
//!
//! A test hook runs when the walk has listed an entry and not yet read it,
//! the moment a concurrent rename or removal lands. What the search may skip
//! is only what leaves nothing the box could reach under a name it does not
//! withhold: a file removed while an ordinary name stays ordinary, or a
//! directory that stays gone after one more look. A protected or
//! credential-named file that vanishes, and a tree that keeps changing,
//! refuse the box.

use std::cell::RefCell;
use std::fs;
use std::path::{Path, PathBuf};

use super::tests::{credential_workspace, found};
use super::LINKED_PROTECTED_REASON_CODE;

type Hook = Box<dyn FnMut(&Path, &str)>;

thread_local! {
    static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
}

/// Called by the walk once an entry is listed and typed, before it is read.
pub(super) fn seen(root: &Path, relative: &str) {
    HOOK.with(|hook| {
        if let Some(hook) = hook.borrow_mut().as_mut() {
            hook(root, relative);
        }
    });
}

fn on_entry(hook: impl FnMut(&Path, &str) + 'static) {
    HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
}

fn done() {
    HOOK.with(|slot| *slot.borrow_mut() = None);
}

fn workspace(name: &str) -> PathBuf {
    let root = credential_workspace(name);
    for directory in ["aliases", "notes", "a"] {
        fs::create_dir_all(root.join(directory)).unwrap();
    }
    root
}

/// `.env` unlinked after it was listed, while a second name of it stays
/// where the search has not read: the second name is never withheld, so the
/// box must not run.
#[test]
fn a_protected_file_that_vanishes_before_it_is_read_refuses_the_box() {
    let root = workspace("race-env");
    fs::write(root.join(".env"), "SYNTHETIC=placeholder\n").unwrap();
    fs::hard_link(root.join(".env"), root.join("aliases/linked.txt")).unwrap();
    on_entry(|root, relative| {
        if relative == ".env" {
            let _ = fs::remove_file(root.join(".env"));
        }
    });
    let result = found(&root);
    done();
    assert_eq!(result, Err(LINKED_PROTECTED_REASON_CODE.to_owned()));
    let _ = fs::remove_dir_all(&root);
}

/// A credential-named file the patterns do not cover is withheld by name
/// and under every name it has, so losing it mid-search refuses too.
#[test]
fn a_credential_named_file_that_vanishes_before_it_is_read_refuses_the_box() {
    let root = workspace("race-credential");
    fs::hard_link(
        root.join("config/secrets/app.json"),
        root.join("notes/plain.txt"),
    )
    .unwrap();
    on_entry(|root, relative| {
        if relative == "config/secrets/app.json" {
            let _ = fs::remove_file(root.join(relative));
        }
    });
    let result = found(&root);
    done();
    assert_eq!(result, Err(LINKED_PROTECTED_REASON_CODE.to_owned()));
    let _ = fs::remove_dir_all(&root);
}

/// An ordinary file removed mid-search has no protected name to lose.
#[test]
fn an_ordinary_file_that_vanishes_is_passed_over() {
    let root = workspace("race-ordinary");
    fs::write(root.join("src/plain.ts"), "export const plain = 1;\n").unwrap();
    fs::hard_link(root.join("src/plain.ts"), root.join("notes/copy.ts")).unwrap();
    on_entry(|root, relative| {
        if relative == "src/plain.ts" {
            let _ = fs::remove_file(root.join(relative));
        }
    });
    let result = found(&root);
    done();
    assert!(result.is_ok(), "{result:?}");
    let _ = fs::remove_dir_all(&root);
}

/// The directory holding `.env` is renamed after the root was listed. Its
/// old name is gone and its new one was never listed, so the search runs
/// again from the start and finds the second name of the file under the new
/// directory name.
#[test]
fn a_directory_renamed_mid_search_is_found_by_the_second_look() {
    let root = workspace("race-rename");
    fs::write(root.join("a/.env"), "SYNTHETIC=placeholder\n").unwrap();
    fs::hard_link(root.join("a/.env"), root.join("notes/plain.txt")).unwrap();
    let mut renamed = false;
    on_entry(move |root, relative| {
        if relative == "a" && !renamed {
            renamed = true;
            fs::rename(root.join("a"), root.join("b")).unwrap();
        }
    });
    let result = found(&root);
    done();
    let names = result.unwrap();
    assert!(names.contains(&root.join("notes/plain.txt")), "{names:?}");
    assert!(names.contains(&root.join("b/.env")), "{names:?}");
    let _ = fs::remove_dir_all(&root);
}

/// A tree that is still being renamed on the second look is not one the
/// search can vouch for, so the box does not run.
#[test]
fn a_directory_still_moving_on_the_second_look_refuses_the_box() {
    let root = workspace("race-moving");
    fs::write(root.join("a/.env"), "SYNTHETIC=placeholder\n").unwrap();
    fs::hard_link(root.join("a/.env"), root.join("notes/plain.txt")).unwrap();
    let mut moves = 0;
    on_entry(move |root, relative| {
        let next = match (relative, moves) {
            ("a", 0) => "b",
            ("b", 1) => "c",
            _ => return,
        };
        fs::rename(root.join(relative), root.join(next)).unwrap();
        moves += 1;
    });
    let result = found(&root);
    done();
    assert_eq!(result, Err(LINKED_PROTECTED_REASON_CODE.to_owned()));
    let _ = fs::remove_dir_all(&root);
}

/// A build or cache tree another process clears while the search runs stays
/// gone on the second look, so the box runs.
#[test]
fn a_cache_tree_cleared_mid_search_does_not_refuse_the_box() {
    let root = workspace("race-cache");
    for index in 0..4 {
        fs::create_dir_all(root.join(format!("cache/d{index}"))).unwrap();
        fs::write(root.join(format!("cache/d{index}/entry")), "x\n").unwrap();
    }
    on_entry(|root, relative| {
        if relative == "cache" {
            let _ = fs::remove_dir_all(root.join("cache"));
        }
    });
    let result = found(&root);
    done();
    assert!(result.is_ok(), "{result:?}");
    let _ = fs::remove_dir_all(&root);
}
