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
    let found = contents(dir.path());
    assert_eq!(found.warnings.len(), 1);
    let lists = Lists {
        index: None,
        list: None,
        notices: None,
        policy: Policy::default(),
        now: 1,
    };
    let result = evaluate(&lists, &found, dir.path(), None);
    let message = result["summary"]["message"].as_str().unwrap();
    assert!(message.contains("incomplete"), "{message}");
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

#[test]
fn a_lock_behind_blanks_or_a_comment_is_still_read() {
    let locked = entry("a", "https://github.com/example-org/a", "v1", COMMIT);
    for start in ["\n".repeat(5000), "// note\n".into(), "\u{feff}".into()] {
        let dir = project(&format!("{start}Lock {{\n  deps: [\n{locked}  ]\n}}\n"));
        assert!(!is_unrelated(dir.path(), LOCK));
        let found = contents(dir.path());
        assert_eq!((found.outside.len(), found.warnings.len()), (1, 0));
    }
}

#[test]
fn an_address_guard_cannot_read_is_reported() {
    let dir = project("Lock { deps: [LockedDep { name: \"a\", url: 123 }] }\n");
    assert_eq!(contents(dir.path()).warnings.len(), 1);
    let dir = project("Lock { deps: [LockedDep { name: \"a\", path: \"lib\" }] }\n");
    assert!(contents(dir.path()).warnings.is_empty());
}

#[test]
fn a_checksum_from_the_manifest_keeps_the_locked_tag() {
    let url = "https://github.com/example-org/a";
    let dir = project(&format!(
        "Lock {{\n  deps: [\n{}  ]\n}}\n",
        entry("a", url, "v1", COMMIT).replace("hash:", "// hash:")
    ));
    let hash = format!("blake3:{}", "a".repeat(64));
    let manifest = format!("Package {{ deps: [Dep {{ name: \"a\", source: .Git {{ url: \"{url}\", rev: \"{COMMIT}\", hash: \"{hash}\" }} }}] }}\n");
    std::fs::write(dir.path().join("package.blood"), manifest).unwrap();
    let found = contents(dir.path());
    let packages: Vec<_> = found.outside.values().collect();
    assert_eq!(packages.len(), 1);
    assert_eq!(packages[0].target["source_revision_kind"], "tag");
    assert_eq!(packages[0].target["requested_specifier"], "v1");
    assert_eq!(packages[0].hash(), Some(hash));
}

/// A repository with one `package.blood` per folder, each with one pin.
fn nested(folders: &[(&str, &str)]) -> (tempfile::TempDir, Vec<String>) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join(".git")).unwrap();
    let mut paths = Vec::new();
    for (folder, hash) in folders {
        std::fs::create_dir(dir.path().join(folder)).unwrap();
        let path = format!("{folder}/package.blood");
        let text = format!("Package {{ deps: [Dep {{ name: \"a\", source: .Git {{ url: \"https://github.com/example-org/a\", tag: \"v1\"{hash} }} }}] }}\n");
        std::fs::write(dir.path().join(&path), text).unwrap();
        paths.push(path);
    }
    (dir, paths)
}

#[test]
fn two_checksums_for_one_version_stay_two_entries() {
    let hash = |letter: &str| format!(", hash: \"blake3:{}\"", letter.repeat(64));
    let (a, b) = (hash("a"), hash("b"));
    for (first, second, expected) in [("", &a, 1), (&*a, &a, 1), (&*a, &b, 2)] {
        let (dir, paths) = nested(&[("one", first), ("two", second)]);
        let found = Contents::read(dir.path(), &paths, &[]);
        assert_eq!(found.outside.len(), expected);
        let hashed = |package: &Outside| package.target["raw_spec"].to_string().contains("blake3");
        assert!(found.outside.values().all(hashed));
    }
}

#[test]
fn an_exception_for_one_project_holds_only_where_it_is_the_only_user() {
    let rule = |id: &str, action: &str, ecosystem: &str| {
        crate::supply_chain_bundle::SupplyChainBundlePolicyRule {
            rule_id: id.into(),
            enabled: Some(true),
            action: action.into(),
            ecosystem_selector: Some(ecosystem.into()),
            package_selector: Some("example-org/a".into()),
            version_range_selector: Some("=v1".into()),
            ..Default::default()
        }
    };
    let mut allowed = rule("exception:1", "allow", "blood-project-v1");
    allowed.harness_selector = Some("app".into());
    allowed.expires_at = Some("2100-01-01T00:00:00Z".into());
    let lists = Lists {
        index: None,
        list: None,
        notices: None,
        policy: blood_releases::policy_for_tests(&[rule("manual", "block", "blood"), allowed]),
        now: 1,
    };
    let decision = |folders: &[(&str, &str)]| {
        let (dir, paths) = nested(folders);
        let found = Contents::read(dir.path(), &paths, &[]);
        evaluate(&lists, &found, dir.path(), None)["evaluation"]["decision"].clone()
    };
    assert_eq!(decision(&[("app", "")]), "monitor");
    assert_eq!(decision(&[("other", "")]), "block");
    assert_eq!(decision(&[("app", ""), ("other", "")]), "block");
}

#[test]
fn a_rule_for_the_commit_a_manifest_pins_holds_beside_the_tag_of_the_lock() {
    let url = "https://github.com/example-org/a";
    let rule = |id: &str, action: &str, version: &str| {
        crate::supply_chain_bundle::SupplyChainBundlePolicyRule {
            rule_id: id.into(),
            enabled: Some(true),
            action: action.into(),
            ecosystem_selector: Some("blood".into()),
            package_selector: Some("example-org/a".into()),
            version_range_selector: Some(version.into()),
            expires_at: (action == "allow").then(|| "2100-01-01T00:00:00Z".into()),
            ..Default::default()
        }
    };
    let lists = Lists {
        index: None,
        list: None,
        notices: None,
        policy: blood_releases::policy_for_tests(&[
            rule("manual", "block", COMMIT),
            rule("exception:1", "allow", "v1"),
        ]),
        now: 1,
    };
    let checksum = format!(", hash: \"blake3:{}\"", "c".repeat(64));
    for (hash, commit, decision) in [
        ("", COMMIT, "block"),
        (checksum.as_str(), COMMIT, "block"),
        ("", OTHER, "monitor"),
    ] {
        let dir = project(&format!(
            "Lock {{\n  deps: [\n{}  ]\n}}\n",
            entry("a", url, "v1", commit)
        ));
        let manifest = format!("Package {{ deps: [Dep {{ name: \"a\", source: .Git {{ url: \"{url}\", rev: \"{commit}\"{hash} }} }}] }}\n");
        std::fs::write(dir.path().join("package.blood"), manifest).unwrap();
        let found = contents(dir.path());
        assert_eq!(found.outside.len(), 1);
        let result = evaluate(&lists, &found, dir.path(), None);
        assert_eq!(
            result["evaluation"]["decision"], decision,
            "{commit} {hash}"
        );
    }
}

#[cfg(unix)]
#[test]
fn a_broken_link_makes_the_check_incomplete() {
    let dir = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink("missing", dir.path().join("package.blood")).unwrap();
    assert_eq!(contents(dir.path()).warnings.len(), 1);
    let dir = project("");
    std::fs::remove_file(dir.path().join(LOCK)).unwrap();
    assert!(contents(dir.path()).warnings.is_empty());
    std::os::unix::fs::symlink("missing", dir.path().join(LOCK)).unwrap();
    assert!(!is_unrelated(dir.path(), LOCK));
    assert_eq!(contents(dir.path()).warnings.len(), 1);
}

#[test]
fn a_current_public_list_comes_before_an_expired_one_of_the_workspace() {
    let pick = |own, public| {
        crate::blood_free_list::current_first(own, || public, 10).map(|(rows, _)| rows)
    };
    assert_eq!(pick(Some(("own", 11)), Some(("public", 11))), Some("own"));
    assert_eq!(pick(Some(("own", 9)), Some(("public", 11))), Some("public"));
    assert_eq!(pick(Some(("own", 9)), Some(("public", 9))), Some("own"));
    assert_eq!(pick(None, Some(("public", 9))), Some("public"));
}
