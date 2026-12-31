use super::contents::github_url;
use super::*;

const COMMIT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OTHER: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn entry(name: &str, url: &str, tag: &str, commit: &str) -> String {
    format!(
        "    LockedDep {{\n      name: \"{name}\"\n      url: \"{url}\"\n      ref: \"refs/tags/{tag}\"\n      commit: \"{commit}\"\n      hash: \"blake3:{}\"\n    }}\n",
        "c".repeat(64)
    )
}

fn project(lock: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(LOCK), lock).unwrap();
    std::fs::write(
        dir.path().join("package.blood"),
        "Package { name: \"own\" }\n",
    )
    .unwrap();
    dir
}

fn contents(dir: &Path) -> Contents {
    Contents::read(dir, &["package.blood".into()], &[LOCK.into()])
}

#[test]
fn only_outside_packages_count_and_every_spelling_is_one_package() {
    let lock = format!(
        "Lock {{\n  deps: [\n{}{}{}    LockedDep {{\n      name: \"folder\"\n      path: \"lib\"\n    }}\n  ]\n}}\n",
        entry("a", "https://github.com/Example-Org/widgets.git", "v1", COMMIT),
        entry("a", "git@github.com:example-org/widgets", "v1", COMMIT),
        entry("regex", "https://github.com/anomalyco/blood.git", "v0.0.20", OTHER),
    );
    let dir = project(&lock);
    let found = contents(dir.path());
    assert!(found.present);
    assert_eq!(found.outside.len(), 1);
    assert_eq!(found.versions.iter().next(), Some(&[0, 0, 20]));
    assert!(found.warnings.is_empty());
}

#[test]
fn a_lock_of_another_tool_is_ignored_and_a_broken_one_is_reported() {
    let dir = project("{\"packages\": {}}\n");
    assert!(is_unrelated(dir.path(), LOCK));
    assert!(contents(dir.path()).warnings.is_empty());
    let dir = project("Lock {\n  deps: [ LockedDep {\n");
    assert!(!is_unrelated(dir.path(), LOCK));
    assert_eq!(contents(dir.path()).warnings.len(), 1);
    assert!(is_unrelated(dir.path(), ".blood/store/a/package.blood"));
}

#[test]
fn addresses_never_keep_a_user_name_or_token() {
    for url in [
        "https://token@github.com/a/b.git",
        "ssh://git@github.com/a/b",
        "git@github.com:a/b.git",
        "https://www.github.com/A/B/",
    ] {
        assert_eq!(github_url(url).as_deref(), Some("https://github.com/a/b"));
    }
    assert_eq!(github_url("https://example.invalid/github.com/a/b"), None);
}

#[test]
fn known_problems_and_moved_tags_are_reported_without_an_account() {
    let problems = json!({"example-org/widgets": {"": [[COMMIT, "v1", 7, 0]]}});
    let raw = json!({
        "payload": {"index": {
            "reasons": [["code", "stop", "Reads the keys of the user."]],
            "problems": problems,
            "compilerNotices": [],
        }}
    });
    let list = ProblemList::for_tests(&raw["payload"]["index"]);
    let lists = Lists {
        index: None,
        list: Some(list),
        notices: None,
        policy: Policy::default(),
        now: 1,
    };
    let url = "https://github.com/example-org/widgets";
    for (commit, code, decision) in [
        (COMMIT, "blood_stop", "block"),
        (OTHER, "blood_commit_differs", "ask"),
    ] {
        let dir = project(&format!(
            "Lock {{\n  deps: [\n{}  ]\n}}\n",
            entry("a", url, "v1", commit)
        ));
        let result = evaluate(&lists, &contents(dir.path()), dir.path(), None);
        assert_eq!(result["evaluation"]["decision"], decision);
        assert_eq!(result["packages"][0]["reasons"][0]["code"], code);
    }
}

#[test]
fn the_manifest_adds_pins_the_lock_does_not_have() {
    let pin = |name: &str, tag: &str| {
        format!("Dep {{ name: \"{name}\", source: .Git {{ url: \"https://github.com/example-org/{name}\", tag: \"{tag}\" }} }}")
    };
    let widgets = "https://github.com/example-org/widgets";
    // Two commits under one tag stay two packages.
    let dir = project(&format!(
        "Lock {{\n  deps: [\n{}{}  ]\n}}\n",
        entry("widgets", widgets, "v1", COMMIT),
        entry("widgets", widgets, "v1", OTHER)
    ));
    let manifest = format!(
        "Package {{\n  // toolchain: \"0.0.1\"\n  toolchain: \"0.0.22\"\n  deps: [{}, {}]\n}}\n",
        pin("widgets", "v1"),
        pin("added", "v2")
    );
    std::fs::write(dir.path().join("package.blood"), manifest).unwrap();
    let found = contents(dir.path());
    assert_eq!(found.outside.len(), 3);
    assert_eq!(found.versions.iter().collect::<Vec<_>>(), [&[0, 0, 22]]);
}

#[test]
fn a_lock_that_is_too_large_is_reported() {
    let dir = project(&format!(
        "Lock {{ deps: [] }}\n{}",
        " ".repeat(4 * 1024 * 1024)
    ));
    assert!(!is_unrelated(dir.path(), LOCK));
    assert_eq!(contents(dir.path()).warnings.len(), 1);
}

#[test]
fn one_line_entries_are_read_in_full() {
    let dir = project(&format!(
        "Lock {{ deps: [LockedDep {{ name: \"a\", url: \"https://github.com/example-org/a\", ref: \"refs/tags/v1\", commit: \"{COMMIT}\" }}] }}\n"
    ));
    let found = contents(dir.path());
    let package = found.outside.values().next().unwrap();
    assert_eq!(package.commit.as_deref(), Some(COMMIT));
}

#[test]
fn a_result_of_another_ecosystem_stays_without_a_blood_finding() {
    let dir = project("Lock { deps: [] }\n");
    let lists = Lists {
        index: None,
        list: None,
        notices: None,
        policy: Policy::default(),
        now: 1,
    };
    let result = evaluate(&lists, &contents(dir.path()), dir.path(), Some("allow"));
    assert_eq!(result["evaluation"], json!({}));
}
