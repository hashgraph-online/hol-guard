#![cfg(unix)]

use super::{inside_a_go_build_cache, GO_CACHE_README};
use std::path::Path;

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
