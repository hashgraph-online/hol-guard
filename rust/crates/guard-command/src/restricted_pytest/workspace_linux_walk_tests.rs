//! The single walk finds what the two separate walks find.

use super::*;
use crate::restricted_pytest::profiles::workspace_profile::links::{
    linked_protected_aliases, race, BOUNDS,
};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;

type Found = (
    Option<Vec<(PathBuf, bool)>>,
    Result<Vec<PathBuf>, &'static str>,
);

fn tree(name: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("guard-walk-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    root.canonicalize().unwrap()
}

fn put(root: &Path, name: &str) {
    let path = root.join(name);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, "x").unwrap();
}

/// What the two walks find on their own, and what the shared walk finds.
fn both(root: &Path, entries: usize) -> (Found, Found) {
    let separate = (
        credential_masks_within(root, Unreadable::Refuse, entries),
        linked_protected_aliases(&[root]).map_err(|error| error.reason_code),
    );
    let roots = [root];
    let mut collector = Collector::new(&roots, entries).unwrap();
    let aliases = linked_protected_aliases_observed(&roots, BOUNDS, &mut collector)
        .map_err(|error| error.reason_code);
    // A search that refused leaves no masks to compare.
    let masks = match aliases {
        Ok(_) => collector.take(root),
        Err(_) => separate.0.clone(),
    };
    (separate, (masks, aliases))
}

#[test]
fn links_odd_names_and_nested_repositories_give_the_same_result() {
    let root = tree("mixed");
    for name in [
        ".env",
        "app/.ssh/id_rsa",
        "app/.ssh/nested/deeper.txt",
        "secrets/prod.yaml",
        "a folder/brand github token.txt",
        "uni-\u{e9}/api_key.json",
        "line\nbreak/server.pem",
        "vendor/inner/.git/config",
        "vendor/inner/.env",
        "node_modules/pkg/.npmrc",
        "node_modules/pkg/index.js",
        "plain/one.txt",
        "src/main.rs",
    ] {
        put(&root, name);
    }
    put(&root, "target-of-link/data.txt");
    std::os::unix::fs::symlink(root.join("target-of-link"), root.join("credentials")).unwrap();
    std::os::unix::fs::symlink(root.join("plain/one.txt"), root.join("client.key")).unwrap();
    std::os::unix::fs::symlink("/nowhere", root.join("broken.pem")).unwrap();
    std::fs::create_dir_all(root.join("notes")).unwrap();
    std::fs::hard_link(root.join(".env"), root.join("notes/linked.txt")).unwrap();
    std::fs::hard_link(root.join("plain/one.txt"), root.join("notes/again.txt")).unwrap();
    // Not every file system takes a name that is not text.
    let _ = std::fs::write(root.join(OsStr::from_bytes(b"odd-\xff.key")), "x");

    let (separate, shared) = both(&root, MAX_ENTRIES);
    assert_eq!(separate, shared);
    assert!(shared.0.is_some_and(|masks| masks.len() > 8));
    assert!(shared
        .1
        .is_ok_and(|names| names.contains(&root.join("notes/linked.txt"))));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn the_entry_and_mask_limits_trip_at_the_same_counts() {
    let root = tree("limits");
    for index in 0..40 {
        put(&root, &format!("d{}/f{index}.txt", index % 4));
    }
    // 4 directories and 40 files.
    for entries in [43, 44] {
        let (separate, shared) = both(&root, entries);
        assert_eq!(separate.0.is_some(), entries == 44);
        assert_eq!(separate, shared);
    }
    for index in 0..MAX_MASKS {
        put(&root, &format!("keys/k{index}.pem"));
    }
    let (separate, shared) = both(&root, MAX_ENTRIES);
    assert_eq!(separate.0.is_some(), shared.0.is_some());
    put(&root, "keys/one-more.pem");
    let (separate, shared) = both(&root, MAX_ENTRIES);
    assert_eq!(separate.0, None);
    assert_eq!(shared.0, None);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn an_unreadable_folder_refuses_the_shared_walk_too() {
    // A root user lists it anyway.
    if nix::unistd::geteuid().is_root() {
        return;
    }
    let root = tree("closed");
    put(&root, "closed/file.txt");
    let closed = root.join("closed");
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).unwrap();
    let (separate, shared) = both(&root, MAX_ENTRIES);
    assert_eq!(separate, shared);
    assert_eq!(shared.0, None);
    assert!(shared.1.is_err());
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o755)).unwrap();
    let _ = std::fs::remove_dir_all(&root);
}

/// Searches `roots` in one call and checks each root's masks against the walk
/// of that root alone.
fn each_root_matches(roots: &[&Path]) -> Vec<Vec<(PathBuf, bool)>> {
    let mut collector = Collector::new(roots, MAX_ENTRIES).unwrap();
    linked_protected_aliases_observed(roots, BOUNDS, &mut collector).unwrap();
    roots
        .iter()
        .map(|root| {
            let shared = collector.take(root);
            assert_eq!(
                shared,
                credential_masks_within(root, Unreadable::Refuse, MAX_ENTRIES),
                "{}",
                root.display()
            );
            shared.unwrap()
        })
        .collect()
}

#[test]
fn a_linked_worktree_and_its_checkout_each_keep_their_own_masks() {
    let base = tree("worktree");
    for name in [
        "checkout/.git/config",
        "checkout/.git/worktrees/side/HEAD",
        "checkout/.env",
        "checkout/src/main.rs",
        "side/certs/server.pem",
        "side/src/main.rs",
    ] {
        put(&base, name);
    }
    std::fs::write(
        base.join("side/.git"),
        "gitdir: ../checkout/.git/worktrees/side\n",
    )
    .unwrap();
    let (side, checkout) = (base.join("side"), base.join("checkout"));
    let masks = each_root_matches(&[&side, &checkout]);
    assert!(masks[0].contains(&(side.join("certs/server.pem"), false)));
    assert!(masks[1].contains(&(checkout.join(".env"), false)));
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn a_root_inside_another_root_keeps_its_own_masks() {
    let outer = tree("nested");
    for name in [
        ".env",
        "inner/.env",
        "inner/certs/server.pem",
        "secrets/inner/.npmrc",
        "secrets/inner/plain.txt",
    ] {
        put(&outer, name);
    }
    // One root in plain sight of the outer one, one under a folder it hides.
    let (inner, covered) = (outer.join("inner"), outer.join("secrets/inner"));
    let masks = each_root_matches(&[&outer, &inner, &covered]);
    assert!(masks[0].contains(&(inner.join(".env"), false)));
    assert!(masks[1].contains(&(inner.join(".env"), false)));
    assert!(masks[2].contains(&(covered.join(".npmrc"), false)));
    let _ = std::fs::remove_dir_all(&outer);
}

/// A folder removed mid-walk starts the search over. The masks are those of
/// the second walk alone: nothing the first saw and lost, nothing it missed.
#[test]
fn masks_after_a_restart_come_from_the_second_walk() {
    let root = tree("restart");
    for name in [".env", "marker.txt", "x1/entry", "x2/entry"] {
        put(&root, name);
    }
    let looks = std::rc::Rc::new(std::cell::Cell::new(0));
    let counted = looks.clone();
    let mut changed = false;
    race::on_entry(move |root, relative| {
        if relative == "marker.txt" {
            counted.set(counted.get() + 1);
        }
        // The root is listed whole before either folder is entered.
        if relative.contains('/') && !changed {
            changed = true;
            std::fs::remove_file(root.join(".env")).unwrap();
            std::fs::write(root.join("late.pem"), "x").unwrap();
            for folder in ["x1", "x2"] {
                std::fs::remove_dir_all(root.join(folder)).unwrap();
            }
        }
    });
    let roots = [root.as_path()];
    let mut collector = Collector::new(&roots, MAX_ENTRIES).unwrap();
    let searched = linked_protected_aliases_observed(&roots, BOUNDS, &mut collector);
    race::done();
    searched.unwrap();
    assert_eq!(looks.get(), 2);
    assert_eq!(
        collector.take(&root),
        Some(vec![(root.join("late.pem"), false)])
    );
    let _ = std::fs::remove_dir_all(&root);
}
