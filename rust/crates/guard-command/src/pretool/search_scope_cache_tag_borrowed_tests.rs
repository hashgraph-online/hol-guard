//! A `Glob` over a checkout whose dependencies are a link into another one.

use super::*;

/// A second checkout of the service that borrows its `node_modules` through a
/// link. It holds one file with a sensitive name, so the listing is proven
/// from the names its pattern selects rather than from the whole tree.
fn borrowing_checkout(fixture: &Fixture, worktree: bool) -> (PathBuf, PathBuf) {
    fs::write(fixture.service.join("package.json"), "{}\n").unwrap();
    let modules = fixture.build_directory("node_modules", None);
    let feature = fixture.home.join("Code").join("rust-service-feature");
    fs::create_dir_all(feature.join("docs")).unwrap();
    fs::write(feature.join("README.md"), "# feature\n").unwrap();
    fs::write(feature.join("package.json"), "{}\n").unwrap();
    fs::write(feature.join("docs/kubeconfig.synthetic"), "synthetic\n").unwrap();
    if worktree {
        let admin = fixture.service.join(".git/worktrees/rust-service-feature");
        fs::create_dir_all(&admin).unwrap();
        fs::write(admin.join("commondir"), "../..\n").unwrap();
        let marker = feature.join(".git");
        fs::write(admin.join("gitdir"), format!("{}\n", marker.display())).unwrap();
        fs::write(&marker, format!("gitdir: {}\n", admin.display())).unwrap();
    }
    symlink(&modules, feature.join("node_modules")).unwrap();
    (feature, modules)
}

/// A worktree, or a second clone, whose `node_modules` is a link to the main
/// checkout's went to review for every project-wide `Glob`.
#[test]
fn a_glob_passes_over_dependencies_borrowed_from_another_checkout() {
    for worktree in [true, false] {
        let fixture = Fixture::new("borrowed");
        let (feature, _) = borrowing_checkout(&fixture, worktree);
        for harness in ["claude-code", "qoder"] {
            for pattern in ["**/README.md", "*.md", "**/*.rs"] {
                assert_eq!(
                    fixture.glob_from(&feature, harness, pattern, &feature),
                    "allow",
                    "{harness} {pattern} worktree={worktree}"
                );
            }
        }
    }
}

/// A borrowed folder keeps the review an installed one would keep: without
/// the manifest beside it, under another name, or with a link below it that
/// leaves the checkout for a folder.
#[test]
fn borrowed_dependencies_that_prove_nothing_keep_the_review() {
    for worktree in [true, false] {
        let fixture = Fixture::new("borrowed-unproven");
        let (feature, modules) = borrowing_checkout(&fixture, worktree);
        let link = feature.join("node_modules");
        let reviewed = |why: &str| {
            for harness in ["claude-code", "qoder"] {
                assert_ne!(
                    fixture.glob_from(&feature, harness, "**/README.md", &feature),
                    "allow",
                    "{harness} {why} worktree={worktree}"
                );
            }
        };
        let manifest = fixture.service.join("package.json");
        fs::remove_file(&manifest).unwrap();
        reviewed("no manifest");
        fs::write(&manifest, "{}\n").unwrap();

        fs::rename(&link, feature.join("vendor")).unwrap();
        reviewed("another name");
        fs::rename(feature.join("vendor"), &link).unwrap();

        let keys = fixture.home.join(".ssh");
        fs::create_dir_all(&keys).unwrap();
        fs::write(keys.join("id_ed25519"), "not a key\n").unwrap();
        symlink(&keys, modules.join("debug").join("keys")).unwrap();
        reviewed("link out");
    }
}

/// A workspace links its own packages into `node_modules`. The walk of the
/// borrowing checkout never visits those packages, so the scan has to: a link
/// out of one, or a sensitive name in one, keeps the review.
#[test]
fn a_borrowed_workspace_package_is_searched_for_links_out() {
    for worktree in [true, false] {
        let fixture = Fixture::new("borrowed-workspace");
        let (feature, modules) = borrowing_checkout(&fixture, worktree);
        let package = fixture.service.join("packages").join("shared");
        fs::create_dir_all(package.join("lib")).unwrap();
        fs::write(package.join("lib/index.js"), "export {}\n").unwrap();
        symlink(&package, modules.join("shared")).unwrap();
        // A package that links back to its workspace must not loop the scan.
        symlink(&modules, package.join("lib/modules")).unwrap();
        let verdicts = || {
            ["claude-code", "qoder"]
                .map(|harness| fixture.glob_from(&feature, harness, "**/README.md", &feature))
        };
        assert_eq!(verdicts(), ["allow", "allow"], "worktree={worktree}");

        let elsewhere = fixture.home.join("notes");
        fs::create_dir_all(&elsewhere).unwrap();
        let out = package.join("lib/docs");
        symlink(&elsewhere, &out).unwrap();
        assert!(!verdicts().contains(&"allow".into()), "worktree={worktree}");
        fs::remove_file(&out).unwrap();

        fs::write(package.join("lib/id_ed25519"), "not a key\n").unwrap();
        assert!(!verdicts().contains(&"allow".into()), "worktree={worktree}");
    }
}

/// A scan asked for after the walk's stop time reads nothing.
#[test]
fn an_expired_scan_passes_over_nothing() {
    let fixture = Fixture::new("borrowed-expired");
    let (_, modules) = borrowing_checkout(&fixture, true);
    let passes = |stop| {
        super::super::tagged_cache_directory(
            &modules,
            &fixture.service,
            fixture.home.to_str(),
            stop,
        )
    };
    assert!(passes(None));
    assert!(!passes(Some(std::time::Instant::now())));
}

/// The home directory's own `node_modules`, and one outside the home
/// directory, are not a project's dependencies.
#[test]
fn only_a_project_below_home_lends_its_dependencies() {
    use super::super::borrowed_dependencies;
    let fixture = Fixture::new("lenders");
    let home = fixture.home.to_str();
    let link = fixture.workspace.join("node_modules");
    let lend = |project: &Path| {
        fs::create_dir_all(project.join("node_modules")).unwrap();
        fs::write(project.join("package.json"), "{}\n").unwrap();
        borrowed_dependencies(&link, &project.join("node_modules"), home)
    };
    assert!(lend(&fixture.service));
    assert!(!lend(&fixture.home));
    assert!(!lend(&fixture.root));
    assert!(!borrowed_dependencies(
        &link,
        &fixture.service.join("node_modules"),
        None
    ));
}

/// A listing whose time is up before the borrowed folder is searched says so,
/// so the hook asks again with more time. It stays a review, and one that had
/// the time and found something keeps its own reason.
#[test]
fn a_borrowed_listing_out_of_time_reports_the_time_and_not_the_folder() {
    let fixture = Fixture::new("borrowed-late");
    let (feature, _) = borrowing_checkout(&fixture, true);
    for harness in ["claude-code", "qoder"] {
        let decide = |deadline| {
            let result = fixture.decide_from(&feature, harness, "**/README.md", &feature, deadline);
            (result.minimum_action, result.reason_code)
        };
        let late = decide(Some(std::time::Instant::now()));
        assert_eq!(late.0, "review", "{harness}");
        assert_eq!(
            late.1, "native_command_extension_evaluation_timed_out",
            "{harness}"
        );
        let link = feature.join("node_modules");
        fs::rename(&link, feature.join("vendor")).unwrap();
        let unproven = decide(None);
        assert_ne!(unproven.0, "allow", "{harness}");
        assert_eq!(unproven.1, "native_file_read_review", "{harness}");
        fs::rename(feature.join("vendor"), &link).unwrap();
    }
}
