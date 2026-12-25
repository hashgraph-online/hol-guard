//! The hard-link search while another process changes the tree under it.
//!
//! A test hook runs when the walk has listed an entry and not yet read it,
//! the moment a concurrent rename or removal lands. What the search may skip
//! is only what leaves nothing the box could reach under a name it does not
//! withhold: a file removed while an ordinary name stays ordinary, or a
//! directory that stays gone after one more look. A protected or
//! credential-named file that vanishes, and a tree that keeps changing,
//! refuse the box.

use std::cell::{Cell, RefCell};
use std::fs;
use std::path::{Path, PathBuf};

use super::tests::{credential_workspace, found};
use super::LINKED_PROTECTED_REASON_CODE;

type Hook = Box<dyn FnMut(&Path, &str)>;

thread_local! {
    static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
    static EACH_READ: Cell<bool> = const { Cell::new(false) };
}

/// Called by the walk once an entry is listed and typed, before it is read.
pub(super) fn seen(root: &Path, relative: &str) {
    HOOK.with(|hook| {
        if let Some(hook) = hook.borrow_mut().as_mut() {
            hook(root, relative);
        }
    });
}

/// Whether a test has the walk read each file, whatever its folder says.
pub(super) fn each_read() -> bool {
    EACH_READ.with(Cell::get)
}

pub(super) fn on_entry(hook: impl FnMut(&Path, &str) + 'static) {
    HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
}

pub(super) fn done() {
    HOOK.with(|slot| *slot.borrow_mut() = None);
}

pub(super) fn workspace(name: &str) -> PathBuf {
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

/// Removes two queued directories once the root's own listing is done. The
/// search is inside at most one of them, so the other is always lost from
/// the queue and the search has to look again.
fn clear_queued(root: &Path) {
    for directory in ["x1", "x2"] {
        let _ = fs::remove_dir_all(root.join(directory));
    }
}

fn queue(root: &Path) {
    for directory in ["x1", "x2"] {
        fs::create_dir_all(root.join(directory)).unwrap();
        fs::write(root.join(directory).join("entry"), "x\n").unwrap();
    }
}

/// The first look reads `.env` and its link count, then `.env` is unlinked
/// and an unrelated directory vanishes. The second look sees only the
/// ordinary name, so what the first one learned must still refuse the box.
#[test]
fn a_protected_file_unlinked_between_two_looks_refuses_the_box() {
    let root = workspace("race-retry-evidence");
    queue(&root);
    fs::write(root.join(".env"), "SYNTHETIC=placeholder\n").unwrap();
    fs::hard_link(root.join(".env"), root.join("notes/plain.txt")).unwrap();
    on_entry(|root, relative| {
        if relative.contains('/') {
            let _ = fs::remove_file(root.join(".env"));
            clear_queued(root);
        }
    });
    let result = found(&root);
    done();
    assert_eq!(result, Err(LINKED_PROTECTED_REASON_CODE.to_owned()));
    let _ = fs::remove_dir_all(&root);
}

/// `.env` vanishes before it is read and an unrelated directory vanishes in
/// the same look. Looking again must not forget the refusal.
#[test]
fn a_refusal_from_the_first_look_survives_the_second() {
    let root = workspace("race-retry-refusal");
    queue(&root);
    fs::write(root.join(".env"), "SYNTHETIC=placeholder\n").unwrap();
    fs::hard_link(root.join(".env"), root.join("notes/plain.txt")).unwrap();
    on_entry(|root, relative| {
        if relative == ".env" {
            let _ = fs::remove_file(root.join(".env"));
        }
        if relative.contains('/') {
            clear_queued(root);
        }
    });
    let result = found(&root);
    done();
    assert_eq!(result, Err(LINKED_PROTECTED_REASON_CODE.to_owned()));
    let _ = fs::remove_dir_all(&root);
}

/// A credential-named file in a package tree whose link count cannot be read
/// may have a second name, and nothing else recorded it.
#[test]
fn a_credential_named_file_that_cannot_be_inspected_refuses_the_box() {
    use std::os::unix::fs::PermissionsExt;
    let root = workspace("race-unreadable");
    let directory = root.join("node_modules/pkg/docs");
    fs::create_dir_all(&directory).unwrap();
    let name = "node_modules/pkg/docs/brand-github-token.txt";
    fs::write(root.join(name), "synthetic\n").unwrap();
    fs::hard_link(root.join(name), root.join("node_modules/pkg/index.js")).unwrap();
    on_entry(move |root, relative| {
        if relative == name {
            let closed = fs::Permissions::from_mode(0o000);
            fs::set_permissions(root.join(name).parent().unwrap(), closed).unwrap();
        }
    });
    let result = found(&root);
    done();
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(result, Err(LINKED_PROTECTED_REASON_CODE.to_owned()));
    let _ = fs::remove_dir_all(&root);
}

/// A directory the box withholds by name may have held files whose second
/// names survive it, so losing it refuses at once.
#[test]
fn a_credential_directory_that_vanishes_unread_refuses_the_box() {
    let root = workspace("race-credential-directory");
    let directory = "notes/brand-github-token.txt";
    fs::create_dir_all(root.join(directory)).unwrap();
    fs::write(root.join(directory).join("entry"), "synthetic\n").unwrap();
    on_entry(move |root, relative| {
        if relative == directory {
            let _ = fs::remove_dir_all(root.join(directory));
        }
    });
    let result = found(&root);
    done();
    assert_eq!(result, Err(LINKED_PROTECTED_REASON_CODE.to_owned()));
    let _ = fs::remove_dir_all(&root);
}

/// Searches a root whose `.env` links to a file outside it that also has an
/// ordinary name inside, in `m0`. The first walk is left alone; from the
/// second on, the directory holding that name is renamed when it is listed,
/// `times` times in all.
fn found_with_alias_moving(name: &str, times: usize) -> (PathBuf, Result<Vec<PathBuf>, String>) {
    let root = workspace(name);
    let outside = root.with_extension("outside");
    fs::write(&outside, "synthetic\n").unwrap();
    fs::create_dir_all(root.join("m0")).unwrap();
    fs::hard_link(&outside, root.join("m0/plain.txt")).unwrap();
    std::os::unix::fs::symlink(&outside, root.join(".env")).unwrap();
    let (mut first_walk, mut moves) = (true, 0);
    on_entry(move |root, relative| {
        if relative != format!("m{moves}") || moves == times {
            return;
        }
        if first_walk {
            first_walk = false;
            return;
        }
        moves += 1;
        fs::rename(root.join(relative), root.join(format!("m{moves}"))).unwrap();
    });
    let result = found(&root);
    done();
    let _ = fs::remove_file(&outside);
    (root, result)
}

/// The other names of a file outside the root cannot be counted, so a name
/// lost while they are collected is looked for again.
#[test]
fn an_alias_moved_while_names_are_collected_is_found_again() {
    let (root, result) = found_with_alias_moving("race-names", 1);
    let names = result.unwrap();
    assert!(names.contains(&root.join("m1/plain.txt")), "{names:?}");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn an_alias_still_moving_while_names_are_collected_refuses_the_box() {
    let (root, result) = found_with_alias_moving("race-names-moving", 2);
    assert_eq!(result, Err(LINKED_PROTECTED_REASON_CODE.to_owned()));
    let _ = fs::remove_dir_all(&root);
}

/// The first look reads a credential-named file whose other name is in a
/// package tree, then a new file takes its place and an unrelated directory
/// vanishes. The second look sees one link, and only the first knows that
/// the old file is still there under the package's name.
#[test]
fn a_credential_named_file_replaced_between_two_looks_refuses_the_box() {
    let root = workspace("race-retry-credential");
    queue(&root);
    let name = "brand-github-token.txt";
    let replacement = root.with_extension("replacement");
    fs::write(&replacement, "synthetic\n").unwrap();
    fs::write(root.join(name), "synthetic\n").unwrap();
    fs::create_dir_all(root.join("node_modules/pkg")).unwrap();
    fs::hard_link(root.join(name), root.join("node_modules/pkg/index.js")).unwrap();
    on_entry(move |root, relative| {
        if relative.contains('/') {
            let _ = fs::rename(&replacement, root.join(name));
            clear_queued(root);
        }
    });
    let result = found(&root);
    done();
    assert_eq!(result, Err(LINKED_PROTECTED_REASON_CODE.to_owned()));
    let _ = fs::remove_dir_all(&root);
}

/// While names are collected, a file that cannot be read may be one more
/// name of a file the box withholds.
#[test]
fn an_entry_that_cannot_be_read_while_names_are_collected_refuses_the_box() {
    use std::os::unix::fs::PermissionsExt;
    let root = workspace("race-names-unreadable");
    let directory = root.join("node_modules/pkg");
    fs::create_dir_all(&directory).unwrap();
    fs::write(directory.join("index.js"), "x\n").unwrap();
    fs::write(root.join(".env"), "SYNTHETIC=placeholder\n").unwrap();
    fs::hard_link(root.join(".env"), root.join("notes/plain.txt")).unwrap();
    // Open each time the folder is met, so it can be listed, and closed
    // before the file in it is read.
    on_entry(|root, relative| {
        let mode = match relative {
            "node_modules/pkg" => 0o755,
            "node_modules/pkg/index.js" => 0o000,
            _ => return,
        };
        let mode = fs::Permissions::from_mode(mode);
        fs::set_permissions(root.join("node_modules/pkg"), mode).unwrap();
    });
    let result = found(&root);
    done();
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(result, Err(LINKED_PROTECTED_REASON_CODE.to_owned()));
    let _ = fs::remove_dir_all(&root);
}

/// Searches a workspace where `name` has one link when it is read, then gets
/// a second name in a package tree and is replaced by a new file.
fn found_with_late_alias(case: &str, name: &'static str) -> (PathBuf, Vec<PathBuf>) {
    let root = workspace(case);
    let replacement = root.with_extension("replacement");
    fs::write(&replacement, "synthetic\n").unwrap();
    fs::write(root.join(name), "synthetic\n").unwrap();
    fs::create_dir_all(root.join("node_modules/pkg")).unwrap();
    on_entry(move |root, relative| {
        if relative.contains('/') && replacement.exists() {
            fs::hard_link(root.join(name), root.join("node_modules/pkg/index.js")).unwrap();
            fs::rename(&replacement, root.join(name)).unwrap();
        }
    });
    let result = found(&root);
    done();
    let _ = fs::remove_dir_all(&root);
    (root, result.unwrap())
}

/// The old file is known from when it was read, so its new name is withheld.
#[test]
fn a_replaced_credential_named_file_is_withheld_under_its_late_alias() {
    let (root, names) = found_with_late_alias("race-late-credential", "brand-github-token.txt");
    assert!(
        names.contains(&root.join("node_modules/pkg/index.js")),
        "{names:?}"
    );
}

#[test]
fn a_replaced_protected_file_is_withheld_under_its_late_alias() {
    let (root, names) = found_with_late_alias("race-late-env", ".env");
    assert!(
        names.contains(&root.join("node_modules/pkg/index.js")),
        "{names:?}"
    );
}

/// An editor that saves by replacing the file leaves nothing to withhold.
#[test]
fn a_protected_file_saved_by_replacement_does_not_refuse_the_box() {
    let root = workspace("race-saved");
    let replacement = root.with_extension("replacement");
    fs::write(&replacement, "SYNTHETIC=new\n").unwrap();
    fs::write(root.join(".env"), "SYNTHETIC=placeholder\n").unwrap();
    on_entry(move |root, relative| {
        if relative.contains('/') {
            let _ = fs::rename(&replacement, root.join(".env"));
        }
    });
    let result = found(&root);
    done();
    assert!(result.is_ok(), "{result:?}");
    let _ = fs::remove_dir_all(&root);
}

/// A credential-named package file that vanishes unread, with a new file in
/// its place by the end: nothing says what the old one was.
#[test]
fn a_package_credential_replaced_before_it_is_read_refuses_the_box() {
    let root = workspace("race-package-replaced");
    let name = "node_modules/pkg/brand-github-token.txt";
    fs::create_dir_all(root.join("node_modules/pkg")).unwrap();
    fs::write(root.join(name), "synthetic\n").unwrap();
    fs::hard_link(root.join(name), root.join("node_modules/pkg/index.js")).unwrap();
    on_entry(move |root, relative| {
        if relative == name {
            let _ = fs::remove_file(root.join(name));
        } else if !root.join(name).exists() {
            fs::write(root.join(name), "synthetic\n").unwrap();
        }
    });
    let result = found(&root);
    done();
    assert_eq!(result, Err(LINKED_PROTECTED_REASON_CODE.to_owned()));
    let _ = fs::remove_dir_all(&root);
}

/// A listing that says a file has one name spares reading it. The same tree
/// searched with every file read has to give the same names.
#[test]
fn what_a_listing_says_changes_no_name_that_is_withheld() {
    let root = workspace("race-listing");
    fs::create_dir_all(root.join("node_modules/pkg")).unwrap();
    for name in [
        ".env",
        "notes/single.txt",
        "node_modules/pkg/server.key",
        "node_modules/pkg/index.js",
    ] {
        fs::write(root.join(name), "synthetic\n").unwrap();
    }
    for (name, other) in [
        (".env", "aliases/env.txt"),
        ("config/secrets/app.json", "a/plain.txt"),
        ("node_modules/pkg/server.key", "node_modules/pkg/plain.js"),
        ("notes/single.txt", "a/ordinary.txt"),
    ] {
        fs::hard_link(root.join(name), root.join(other)).unwrap();
    }
    let listed = found(&root);
    EACH_READ.with(|each| each.set(true));
    let read = found(&root);
    EACH_READ.with(|each| each.set(false));
    assert_eq!(listed, read);
    let names = listed.unwrap();
    for other in [
        "aliases/env.txt",
        "a/plain.txt",
        "node_modules/pkg/plain.js",
    ] {
        assert!(names.contains(&root.join(other)), "{other}: {names:?}");
    }
    assert!(!names.contains(&root.join("a/ordinary.txt")), "{names:?}");
    let _ = fs::remove_dir_all(&root);
}
