use super::*;
use std::fs;
use std::path::PathBuf;

struct Trees {
    workspace: tempfile::TempDir,
    snapshot: tempfile::TempDir,
}

fn trees() -> Trees {
    Trees {
        workspace: tempfile::tempdir().unwrap(),
        snapshot: tempfile::tempdir().unwrap(),
    }
}

fn write(root: &Path, relative: &str, bytes: &str) {
    let path = root.join(relative);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
}

fn publish(trees: &Trees, entries: usize, withhold: &dyn Fn(&Path) -> bool) -> io::Result<()> {
    let live = Directory::open(trees.workspace.path())?;
    publish_bound(trees, &live, entries, withhold)
}

fn publish_bound(
    trees: &Trees,
    live: &Directory,
    entries: usize,
    withhold: &dyn Fn(&Path) -> bool,
) -> io::Result<()> {
    let outputs = [PathBuf::from("dist")];
    let nothing = |_: &Path| false;
    publish_outputs(
        live,
        trees.snapshot.path(),
        &BuildRun {
            dependencies: &[],
            withhold_dependency: &nothing,
            max_dependency_entries: 100,
            max_dependency_bytes: 1024 * 1024,
            outputs: &outputs,
            max_output_entries: entries,
            max_output_bytes: 1024 * 1024,
            workspace_writes: None,
            executable_in_place: false,
            protected: |path| path.ends_with("AGENTS.md"),
        },
        withhold,
    )
}

#[test]
fn a_withheld_file_under_a_dropped_directory_outlives_its_directory() {
    let trees = trees();
    write(trees.workspace.path(), "dist/cache/.env", "TOKEN=kept");
    write(trees.workspace.path(), "dist/cache/stale.js", "old");
    write(trees.workspace.path(), "dist/cache/deep/stale.js", "old");
    write(trees.snapshot.path(), "dist/out.js", "new");
    let withhold = |path: &Path| path.file_name().is_some_and(|name| name == ".env");
    publish(&trees, 100, &withhold).unwrap();
    let dist = trees.workspace.path().join("dist");
    assert_eq!(fs::read_to_string(dist.join("out.js")).unwrap(), "new");
    // The build no longer produces `cache`, but removing it would take the
    // credential file with it, so the directory stays and is emptied.
    assert_eq!(
        fs::read_to_string(dist.join("cache").join(".env")).unwrap(),
        "TOKEN=kept"
    );
    assert!(!dist.join("cache").join("stale.js").exists());
    assert!(!dist.join("cache").join("deep").exists());
}

#[test]
fn a_dropped_directory_holding_nothing_withheld_is_removed() {
    let trees = trees();
    write(trees.workspace.path(), "dist/cache/deep/stale.js", "old");
    write(trees.snapshot.path(), "dist/out.js", "new");
    publish(&trees, 100, &|_: &Path| false).unwrap();
    assert!(!trees.workspace.path().join("dist").join("cache").exists());
}

#[test]
fn an_output_over_the_entry_budget_leaves_the_live_tree_alone() {
    let trees = trees();
    write(trees.workspace.path(), "dist/stale.js", "old");
    for index in 0..8 {
        write(trees.snapshot.path(), &format!("dist/f{index}.js"), "new");
    }
    publish(&trees, 4, &|_: &Path| false).unwrap_err();
    // Nothing was written and nothing was deleted: an output left part old
    // and part new is worse than one left alone.
    let dist = trees.workspace.path().join("dist");
    assert_eq!(fs::read_to_string(dist.join("stale.js")).unwrap(), "old");
    assert!(!dist.join("f0.js").exists());
}

#[test]
fn a_stale_subtree_too_large_to_remove_leaves_the_live_tree_alone() {
    let trees = trees();
    for index in 0..8 {
        write(
            trees.workspace.path(),
            &format!("dist/cache/f{index}.js"),
            "old",
        );
    }
    write(trees.snapshot.path(), "dist/out.js", "new");
    publish(&trees, 4, &|_: &Path| false).unwrap_err();
    let dist = trees.workspace.path().join("dist");
    assert!(dist.join("cache").join("f0.js").exists());
    assert!(!dist.join("out.js").exists());
}

#[test]
fn a_build_that_changes_a_protected_file_publishes_nothing() {
    // What the live output and the build hold at that name, if anything.
    for (live, built) in [
        (None, Some("new")),
        (Some("old"), Some("new")),
        (Some("old"), None),
    ] {
        let trees = trees();
        let name = "dist/deep/AGENTS.md";
        write(trees.workspace.path(), "dist/out.js", "old");
        write(trees.snapshot.path(), "dist/out.js", "new");
        if let Some(text) = live {
            write(trees.workspace.path(), name, text);
        }
        if let Some(text) = built {
            write(trees.snapshot.path(), name, text);
        }
        let error = publish(&trees, 100, &|_: &Path| false).unwrap_err();
        assert_eq!(error.to_string(), crate::PROTECTED_LEFT);
        let root = trees.workspace.path();
        assert_eq!(fs::read_to_string(root.join("dist/out.js")).unwrap(), "old");
        assert_eq!(fs::read_to_string(root.join(name)).ok().as_deref(), live);
    }
}

#[test]
fn a_build_that_leaves_a_protected_file_alone_is_published() {
    let trees = trees();
    for root in [trees.workspace.path(), trees.snapshot.path()] {
        write(root, "dist/AGENTS.md", "same");
    }
    write(trees.snapshot.path(), "dist/out.js", "new");
    publish(&trees, 100, &|_: &Path| false).unwrap();
    let built = trees.workspace.path().join("dist/out.js");
    assert_eq!(fs::read_to_string(built).unwrap(), "new");
}

/// The folder goes away with everything in it, or the file does.
#[test]
fn a_build_that_swaps_a_folder_and_a_file_keeps_a_protected_file() {
    for (live, built) in [
        ("dist/cache/deep/AGENTS.md", "dist/cache"),
        ("dist/AGENTS.md", "dist/AGENTS.md/page.js"),
        ("dist/AGENTS.md/page.js", "dist/AGENTS.md"),
    ] {
        let trees = trees();
        write(trees.workspace.path(), "dist/a.js", "old");
        write(trees.snapshot.path(), "dist/a.js", "new");
        write(trees.workspace.path(), live, "kept");
        write(trees.snapshot.path(), built, "new");
        let error = publish(&trees, 100, &|_: &Path| false).unwrap_err();
        assert_eq!(error.to_string(), crate::PROTECTED_LEFT, "{built}");
        let root = trees.workspace.path();
        assert_eq!(fs::read_to_string(root.join(live)).unwrap(), "kept");
        assert_eq!(fs::read_to_string(root.join("dist/a.js")).unwrap(), "old");
    }
}

#[test]
fn a_folder_without_a_protected_file_gives_way_to_a_file() {
    let trees = trees();
    write(trees.workspace.path(), "dist/cache/stale.js", "old");
    write(trees.snapshot.path(), "dist/cache", "new");
    publish(&trees, 100, &|_: &Path| false).unwrap();
    let built = trees.workspace.path().join("dist/cache");
    assert_eq!(fs::read_to_string(built).unwrap(), "new");
}

/// The survey is over when the live side changes, so only the second step
/// runs here.
#[test]
fn a_protected_file_that_changed_after_the_survey_is_not_touched() {
    for (live, built) in [
        ("dist/AGENTS.md", Some("dist/AGENTS.md")),
        ("dist/AGENTS.md", None),
        ("dist/cache/AGENTS.md", Some("dist/cache")),
        ("dist/other.js", Some("dist/AGENTS.md")),
    ] {
        let trees = trees();
        write(trees.workspace.path(), live, "kept");
        write(trees.snapshot.path(), "dist/z.js", "new");
        if let Some(name) = built {
            write(trees.snapshot.path(), name, "from the build");
        }
        if live == "dist/other.js" {
            write(trees.snapshot.path(), live, "kept");
        }
        let error = Publish {
            live: &Directory::open(trees.workspace.path()).unwrap(),
            staged: &Directory::open(trees.snapshot.path()).unwrap(),
            withhold: &|_| false,
            protected: |path| path.ends_with("AGENTS.md"),
            max_entries: 100,
            max_bytes: 1024,
            budget: Budget {
                entries: 0,
                bytes: 0,
            },
        }
        .apply(Path::new("dist"))
        .unwrap_err();
        assert_eq!(error.to_string(), crate::PROTECTED_LEFT, "{live} {built:?}");
        let root = trees.workspace.path();
        assert_eq!(fs::read_to_string(root.join(live)).unwrap(), "kept");
        assert!(live == "dist/AGENTS.md" || !root.join("dist/AGENTS.md").exists());
    }
}

#[test]
fn a_file_gives_way_to_a_folder() {
    let trees = trees();
    let root = trees.workspace.path();
    write(root, "dist/part", "old");
    write(root, "dist/out.js", "old");
    write(trees.snapshot.path(), "dist/part/deep/a.js", "new");
    write(trees.snapshot.path(), "dist/out.js", "new");
    publish(&trees, 100, &|_| false).unwrap();
    for file in ["dist/part/deep/a.js", "dist/out.js"] {
        assert_eq!(fs::read_to_string(root.join(file)).unwrap(), "new");
    }

    // A protected file in the new folder still refuses the whole output.
    let trees = self::trees();
    let root = trees.workspace.path();
    write(root, "dist/part", "old");
    write(trees.snapshot.path(), "dist/part/deep/AGENTS.md", "new");
    let error = publish(&trees, 100, &|_| false).unwrap_err();
    assert_eq!(error.to_string(), crate::PROTECTED_LEFT);
    assert_eq!(fs::read_to_string(root.join("dist/part")).unwrap(), "old");
}

fn publish_roots(
    trees: &Trees,
    outputs: &[PathBuf],
    protected: fn(&Path) -> bool,
) -> io::Result<()> {
    let nothing = |_: &Path| false;
    let live = Directory::open(trees.workspace.path())?;
    publish_outputs(
        &live,
        trees.snapshot.path(),
        &BuildRun {
            dependencies: &[],
            withhold_dependency: &nothing,
            max_dependency_entries: 100,
            max_dependency_bytes: 1024 * 1024,
            outputs,
            max_output_entries: 100,
            max_output_bytes: 1024 * 1024,
            workspace_writes: None,
            executable_in_place: false,
            protected,
        },
        &nothing,
    )
}

#[test]
fn a_missing_protected_output_root_is_not_created_even_when_empty() {
    let trees = trees();
    write(trees.workspace.path(), "dist/out.js", "old");
    write(trees.snapshot.path(), "dist/out.js", "new");
    fs::create_dir_all(trees.snapshot.path().join("AGENTS.md")).unwrap();
    let outputs = [PathBuf::from("dist"), PathBuf::from("AGENTS.md")];
    let error = publish_roots(&trees, &outputs, |path| path == Path::new("AGENTS.md")).unwrap_err();
    assert_eq!(error.to_string(), crate::PROTECTED_LEFT);
    assert_eq!(
        fs::read_to_string(trees.workspace.path().join("dist/out.js")).unwrap(),
        "old"
    );
    assert!(!trees.workspace.path().join("AGENTS.md").exists());
}

#[test]
fn a_protected_ancestor_of_an_output_root_is_not_created() {
    let trees = trees();
    fs::create_dir_all(trees.snapshot.path().join("AGENTS.md/sub")).unwrap();
    let outputs = [PathBuf::from("AGENTS.md/sub")];
    let error = publish_roots(&trees, &outputs, |path| path == Path::new("AGENTS.md")).unwrap_err();
    assert_eq!(error.to_string(), crate::PROTECTED_LEFT);
    assert!(!trees.workspace.path().join("AGENTS.md").exists());
}

#[test]
fn an_existing_protected_output_root_can_keep_ordinary_children() {
    let trees = trees();
    fs::create_dir_all(trees.workspace.path().join("AGENTS.md")).unwrap();
    write(trees.snapshot.path(), "AGENTS.md/sub/out.js", "new");
    let outputs = [PathBuf::from("AGENTS.md/sub")];
    publish_roots(&trees, &outputs, |path| path == Path::new("AGENTS.md")).unwrap();
    assert_eq!(
        fs::read_to_string(trees.workspace.path().join("AGENTS.md/sub/out.js")).unwrap(),
        "new"
    );
}

#[test]
fn a_protected_output_root_removed_after_the_survey_is_not_recreated() {
    let trees = trees();
    fs::create_dir_all(trees.workspace.path().join("AGENTS.md")).unwrap();
    fs::create_dir_all(trees.snapshot.path().join("AGENTS.md")).unwrap();
    let live = Directory::open(trees.workspace.path()).unwrap();
    let staged = Directory::open(trees.snapshot.path()).unwrap();
    let mut publish = Publish {
        live: &live,
        staged: &staged,
        withhold: &|_| false,
        protected: |path| path == Path::new("AGENTS.md"),
        max_entries: 100,
        max_bytes: 1024,
        budget: Budget {
            entries: 0,
            bytes: 0,
        },
    };
    let output = Path::new("AGENTS.md");
    drop(publish.output_root(output, false).unwrap());
    publish.survey(output).unwrap();
    fs::remove_dir(trees.workspace.path().join(output)).unwrap();
    let error = publish.output_root(output, true).err().unwrap();
    assert_eq!(error.to_string(), crate::PROTECTED_LEFT);
    assert!(!trees.workspace.path().join(output).exists());
}

#[test]
fn protected_output_root_stays_bound_until_apply_finishes() {
    let trees = trees();
    fs::create_dir_all(trees.workspace.path().join("AGENTS.md")).unwrap();
    fs::create_dir_all(trees.snapshot.path().join("AGENTS.md")).unwrap();
    let live = Directory::open(trees.workspace.path()).unwrap();
    let staged = Directory::open(trees.snapshot.path()).unwrap();
    let mut publish = Publish {
        live: &live,
        staged: &staged,
        withhold: &|_| false,
        protected: |path| path == Path::new("AGENTS.md"),
        max_entries: 100,
        max_bytes: 1024,
        budget: Budget {
            entries: 0,
            bytes: 0,
        },
    };
    let output = Path::new("AGENTS.md");
    let live_output = trees.workspace.path().join(output);
    drop(publish.output_root(output, false).unwrap());
    publish.survey(output).unwrap();
    let protected_root = publish.output_root(output, true).unwrap().unwrap();
    assert!(fs::remove_dir(&live_output).is_err());
    assert!(live_output.is_dir());
    publish.apply(output).unwrap();
    assert!(fs::remove_dir(&live_output).is_err());
    drop(protected_root);
    fs::remove_dir(&live_output).unwrap();
    assert!(!live_output.exists());
}

#[test]
fn publish_outputs_keeps_the_original_workspace_bound() {
    let trees = trees();
    let root = trees.workspace.path();
    let renamed = root.with_extension("renamed");
    write(root, "dist/out.js", "old");
    write(trees.snapshot.path(), "dist/out.js", "new");
    let live = Directory::open(root).unwrap();
    assert!(fs::rename(root, &renamed).is_err());
    publish_bound(&trees, &live, 100, &|_| false).unwrap();
    assert_eq!(fs::read_to_string(root.join("dist/out.js")).unwrap(), "new");
    assert!(fs::rename(root, &renamed).is_err());
    drop(live);
    fs::rename(root, &renamed).unwrap();
    fs::rename(renamed, root).unwrap();
}
