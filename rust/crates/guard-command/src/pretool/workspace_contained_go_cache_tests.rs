#![cfg(unix)]

use super::{GoCaches, GO_CACHE_README};
use std::path::Path;

fn inside_a_go_build_cache(cwd: &Path, operand: &str) -> bool {
    GoCaches::default().contain(cwd, operand)
}

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

/// The layout `go test` leaves in `GOCACHE`.
fn go_cache(root: &Path) {
    write(&root.join("README"), GO_CACHE_README);
    write(&root.join("trim.txt"), "1765790000");
    write(
        &root.join("ec").join(format!("ec{}-a", "b9".repeat(31))),
        "x",
    );
    write(
        &root.join("ec").join(format!("ec{}-d", "c0".repeat(31))),
        "x",
    );
    write(&root.join("00").join(format!("{}-a", "0".repeat(64))), "x");
}

#[test]
fn a_go_build_cache_is_recognized_by_its_layout() {
    let fixture = tempfile::TempDir::new().unwrap();
    let cwd = fixture.path();
    go_cache(&cwd.join(".gocache"));
    assert!(inside_a_go_build_cache(cwd, ".gocache"));
    assert!(inside_a_go_build_cache(cwd, ".gocache/ec"));
    assert!(inside_a_go_build_cache(cwd, "./.gocache"));
    write(&cwd.join(".gocache/testexpire.txt"), "1");
    assert!(inside_a_go_build_cache(cwd, ".gocache"));
    // Nested one level down, as `GOCACHE=$PWD/tmp/go-build` would put it.
    go_cache(&cwd.join("tmp/go-build"));
    assert!(inside_a_go_build_cache(cwd, "tmp/go-build"));
    assert!(!inside_a_go_build_cache(cwd, "tmp"));
}

/// A labelled edit to an otherwise real cache.
type Change = (&'static str, fn(&Path));

#[test]
fn anything_go_does_not_write_keeps_the_review() {
    let cases: [Change; 7] = [
        ("a note beside the cache", |root| {
            write(&root.join("notes.md"), "draft")
        }),
        ("a note inside a hash folder", |root| {
            write(&root.join("ec/notes.md"), "draft")
        }),
        ("a nested folder", |root| {
            write(
                &root.join("ec/deep").join(format!("{}-a", "1".repeat(64))),
                "x",
            )
        }),
        ("the fuzz cache", |root| write(&root.join("fuzz/x/y"), "x")),
        ("an edited README", |root| {
            write(&root.join("README"), "my notes\n")
        }),
        ("no README", |root| {
            std::fs::remove_file(root.join("README")).unwrap()
        }),
        ("an upper-case hash", |root| {
            write(&root.join("ec").join(format!("{}-a", "A".repeat(64))), "x")
        }),
    ];
    for (label, change) in cases {
        let fixture = tempfile::TempDir::new().unwrap();
        let cwd = fixture.path();
        go_cache(&cwd.join(".gocache"));
        change(&cwd.join(".gocache"));
        assert!(!inside_a_go_build_cache(cwd, ".gocache"), "{label}");
    }
}

#[test]
fn links_repositories_and_escapes_keep_the_review() {
    let fixture = tempfile::TempDir::new().unwrap();
    let cwd = fixture.path().join("repo");
    go_cache(&cwd.join(".gocache"));
    // A link inside a hash folder could lead to work elsewhere.
    write(&fixture.path().join("work.txt"), "draft");
    std::os::unix::fs::symlink(
        fixture.path().join("work.txt"),
        cwd.join(".gocache/ec")
            .join(format!("{}-a", "2".repeat(64))),
    )
    .unwrap();
    assert!(!inside_a_go_build_cache(&cwd, ".gocache"));
    // A link to a real cache is not the cache.
    go_cache(&fixture.path().join("elsewhere"));
    std::os::unix::fs::symlink(fixture.path().join("elsewhere"), cwd.join("linked")).unwrap();
    assert!(!inside_a_go_build_cache(&cwd, "linked"));
    // Steps out of the workspace and absolute operands are not judged.
    assert!(!inside_a_go_build_cache(&cwd, "../elsewhere"));
    let absolute = fixture.path().join("elsewhere");
    assert!(!inside_a_go_build_cache(&cwd, absolute.to_str().unwrap()));
    // A cache-shaped folder holding a repository marker is someone's work.
    go_cache(&cwd.join("vendored"));
    write(&cwd.join("vendored/.git"), "gitdir: ../.git/modules/v\n");
    assert!(!inside_a_go_build_cache(&cwd, "vendored"));
}

/// A path that leaves the cache again is judged where it lands.
#[test]
fn a_path_that_steps_back_out_of_the_cache_keeps_the_review() {
    let fixture = tempfile::TempDir::new().unwrap();
    let cwd = fixture.path();
    go_cache(&cwd.join(".gocache"));
    write(&cwd.join("notes/draft.md"), "draft");
    assert!(!inside_a_go_build_cache(cwd, ".gocache/../notes"));
    assert!(!inside_a_go_build_cache(cwd, ".gocache/ec/../../notes"));
    assert!(!inside_a_go_build_cache(cwd, ".gocache/.."));
    assert!(!inside_a_go_build_cache(cwd, ".gocache/.git"));
}

/// Operands inside one cache share one walk, and the checks for a command
/// share one entry budget: once it is spent, every later check keeps the
/// review.
#[test]
fn one_command_walks_each_cache_once_within_one_budget() {
    let fixture = tempfile::TempDir::new().unwrap();
    let cwd = fixture.path();
    go_cache(&cwd.join(".gocache"));
    go_cache(&cwd.join("other"));
    let mut caches = GoCaches::default();
    assert!(caches.contain(cwd, ".gocache"));
    let (spent, _) = caches.budget.unwrap();
    assert!(caches.contain(cwd, ".gocache/ec"));
    assert!(caches.contain(cwd, "./.gocache/00"));
    assert_eq!(caches.budget.unwrap().0, spent, "no second walk");
    caches.budget = Some((0, std::time::Instant::now() + super::WALK_BUDGET));
    assert!(!caches.contain(cwd, "other"));
    assert!(
        caches.contain(cwd, ".gocache"),
        "answers already found stand"
    );
    // A spent deadline keeps the review just as a spent entry budget does.
    let mut late = GoCaches {
        budget: Some((super::ENTRY_BUDGET, std::time::Instant::now())),
        ..GoCaches::default()
    };
    assert!(!late.contain(cwd, ".gocache"));
}

/// Both texts Go has written into the cache `README` are recognized; any
/// other edit keeps the review.
#[test]
fn either_go_readme_text_is_recognized() {
    let fixture = tempfile::TempDir::new().unwrap();
    let cwd = fixture.path();
    go_cache(&cwd.join(".gocache"));
    write(&cwd.join(".gocache/README"), super::GO_CACHE_README_GO_DEV);
    assert!(inside_a_go_build_cache(cwd, ".gocache"));
    let edited = super::GO_CACHE_README_GO_DEV.replace("go.dev", "example.com");
    write(&cwd.join(".gocache/README"), &edited);
    assert!(!inside_a_go_build_cache(cwd, ".gocache"));
}
