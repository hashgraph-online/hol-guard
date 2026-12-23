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
