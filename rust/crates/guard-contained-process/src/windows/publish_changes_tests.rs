use super::*;
use std::fs;
use std::process::Command;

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

fn read(root: &Path, relative: &str) -> String {
    fs::read_to_string(root.join(relative)).unwrap()
}

fn budget(entries: usize, bytes: usize) -> WorkspaceWrites {
    WorkspaceWrites {
        max_entries: entries,
        max_bytes: bytes,
        refuse_withheld: false,
        protected: |_| false,
    }
}

fn withheld(path: &Path) -> bool {
    path.components().any(|component| {
        let name = component.as_os_str();
        name.eq_ignore_ascii_case(".git")
            || name.eq_ignore_ascii_case(".env")
            || name.eq_ignore_ascii_case("id_rsa")
            || name.eq_ignore_ascii_case("node_modules")
    })
}

/// A workspace and its snapshot, both holding the same starting files, and the
/// manifest of the snapshot as the container is started on it.
fn started(trees: &Trees, files: &[(&str, &str)]) -> Manifest {
    for (relative, bytes) in files {
        write(trees.workspace.path(), relative, bytes);
        write(trees.snapshot.path(), relative, bytes);
    }
    capture(trees.snapshot.path(), &withheld, &budget(1000, 1024 * 1024)).unwrap()
}

fn publish(trees: &Trees, before: &Manifest, writes: &WorkspaceWrites) -> io::Result<()> {
    let live = Directory::open(trees.workspace.path())?;
    publish_changes(&live, trees.snapshot.path(), before, &withheld, writes)
}

fn junction(link: &Path, target: &Path) {
    let status = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .output()
        .expect("cmd runs");
    assert!(
        status.status.success(),
        "mklink: {}",
        String::from_utf8_lossy(&status.stdout)
    );
}

#[test]
fn created_changed_and_removed_files_are_copied_back() {
    let trees = trees();
    let before = started(
        &trees,
        &[
            ("keep.txt", "keep"),
            ("edit.txt", "old"),
            ("gone.txt", "bye"),
            ("dir/inner.txt", "inner"),
        ],
    );
    let snapshot = trees.snapshot.path();
    write(snapshot, "edit.txt", "new");
    write(snapshot, "made/deep/new.txt", "fresh");
    fs::remove_file(snapshot.join("gone.txt")).unwrap();
    fs::remove_file(snapshot.join("dir/inner.txt")).unwrap();
    fs::remove_dir(snapshot.join("dir")).unwrap();
    publish(&trees, &before, &budget(1000, 1024 * 1024)).unwrap();
    let live = trees.workspace.path();
    assert_eq!(read(live, "keep.txt"), "keep");
    assert_eq!(read(live, "edit.txt"), "new");
    assert_eq!(read(live, "made/deep/new.txt"), "fresh");
    assert!(!live.join("gone.txt").exists());
    assert!(!live.join("dir").exists());
}

#[test]
fn a_junction_in_the_snapshot_is_refused_and_nothing_is_published() {
    let trees = trees();
    let outside = tempfile::tempdir().unwrap();
    write(outside.path(), "victim.txt", "outside");
    let before = started(&trees, &[("edit.txt", "old")]);
    write(trees.snapshot.path(), "edit.txt", "changed");
    junction(&trees.snapshot.path().join("out"), outside.path());
    publish(&trees, &before, &budget(1000, 1024 * 1024)).unwrap_err();
    assert_eq!(read(trees.workspace.path(), "edit.txt"), "old");
    assert!(!trees.workspace.path().join("out").exists());
    assert_eq!(read(outside.path(), "victim.txt"), "outside");
}

#[test]
fn a_junction_that_replaced_a_directory_never_deletes_through_it() {
    let trees = trees();
    let outside = tempfile::tempdir().unwrap();
    write(outside.path(), "victim.txt", "outside");
    let before = started(&trees, &[("dir/inner.txt", "inner")]);
    fs::remove_file(trees.snapshot.path().join("dir/inner.txt")).unwrap();
    fs::remove_dir(trees.snapshot.path().join("dir")).unwrap();
    junction(&trees.snapshot.path().join("dir"), outside.path());
    publish(&trees, &before, &budget(1000, 1024 * 1024)).unwrap_err();
    assert_eq!(read(trees.workspace.path(), "dir/inner.txt"), "inner");
    assert_eq!(read(outside.path(), "victim.txt"), "outside");
}

#[test]
fn a_live_junction_is_never_written_or_removed_through() {
    let trees = trees();
    let outside = tempfile::tempdir().unwrap();
    write(outside.path(), "victim.txt", "outside");
    let before = started(&trees, &[("edit.txt", "old")]);
    // The live workspace gained a junction under the name the run now fills.
    junction(&trees.workspace.path().join("made"), outside.path());
    write(trees.snapshot.path(), "made/victim.txt", "overwritten");
    fs::remove_file(trees.snapshot.path().join("edit.txt")).unwrap();
    publish(&trees, &before, &budget(1000, 1024 * 1024)).unwrap_err();
    assert_eq!(read(outside.path(), "victim.txt"), "outside");
    assert_eq!(read(trees.workspace.path(), "edit.txt"), "old");
}

#[test]
fn writes_under_withheld_names_are_never_copied_back() {
    let trees = trees();
    let before = started(&trees, &[("src.txt", "one")]);
    let snapshot = trees.snapshot.path();
    // The run wrote credential material and Git metadata into its copy.
    write(snapshot, ".env", "TOKEN=planted");
    write(snapshot, ".git/config", "[core]");
    write(snapshot, ".git/hooks/pre-commit", "planted");
    write(snapshot, "nested/id_rsa", "planted");
    write(snapshot, "node_modules/pkg/index.js", "planted");
    write(snapshot, "src.txt", "two");
    publish(&trees, &before, &budget(1000, 1024 * 1024)).unwrap();
    let live = trees.workspace.path();
    assert_eq!(read(live, "src.txt"), "two");
    assert!(!live.join(".env").exists());
    assert!(!live.join(".git").exists());
    assert!(!live.join("nested").join("id_rsa").exists());
    assert!(!live.join("node_modules").exists());
}

#[test]
fn a_withheld_live_file_survives_a_run_that_removes_its_directory() {
    let trees = trees();
    let before = started(&trees, &[("cfg/app.txt", "app")]);
    // The live directory also holds a credential file the snapshot never had.
    write(trees.workspace.path(), "cfg/.env", "TOKEN=kept");
    fs::remove_file(trees.snapshot.path().join("cfg/app.txt")).unwrap();
    fs::remove_dir(trees.snapshot.path().join("cfg")).unwrap();
    publish(&trees, &before, &budget(1000, 1024 * 1024)).unwrap();
    assert!(!trees.workspace.path().join("cfg/app.txt").exists());
    assert_eq!(read(trees.workspace.path(), "cfg/.env"), "TOKEN=kept");
}

#[test]
fn a_run_over_the_byte_budget_publishes_nothing() {
    let trees = trees();
    let before = started(&trees, &[("edit.txt", "old"), ("gone.txt", "bye")]);
    let snapshot = trees.snapshot.path();
    write(snapshot, "edit.txt", "new");
    write(snapshot, "a.txt", &"a".repeat(600));
    write(snapshot, "b.txt", &"b".repeat(600));
    fs::remove_file(snapshot.join("gone.txt")).unwrap();
    publish(&trees, &before, &budget(1000, 1000)).unwrap_err();
    let live = trees.workspace.path();
    assert_eq!(read(live, "edit.txt"), "old");
    assert_eq!(read(live, "gone.txt"), "bye");
    assert!(!live.join("a.txt").exists());
    assert!(!live.join("b.txt").exists());
}

#[test]
fn a_run_over_the_entry_budget_publishes_nothing() {
    let trees = trees();
    let before = started(&trees, &[("edit.txt", "old"), ("gone.txt", "bye")]);
    let snapshot = trees.snapshot.path();
    write(snapshot, "edit.txt", "new");
    for index in 0..10 {
        write(snapshot, &format!("f{index}.txt"), "x");
    }
    fs::remove_file(snapshot.join("gone.txt")).unwrap();
    publish(&trees, &before, &budget(8, 1024 * 1024)).unwrap_err();
    let live = trees.workspace.path();
    assert_eq!(read(live, "edit.txt"), "old");
    assert_eq!(read(live, "gone.txt"), "bye");
    assert!(!live.join("f0.txt").exists());
}

#[test]
fn a_manifest_path_that_leaves_the_workspace_removes_nothing() {
    let trees = trees();
    let outside = tempfile::tempdir().unwrap();
    write(outside.path(), "victim.txt", "outside");
    let mut before = started(&trees, &[("keep.txt", "keep")]);
    let escape = Path::new("..").join(outside.path().file_name().unwrap());
    before.nodes.insert(
        escape.join("victim.txt"),
        Node::File {
            size: 7,
            digest: String::new(),
        },
    );
    before.nodes.insert(escape, Node::Directory);
    publish(&trees, &before, &budget(1000, 1024 * 1024)).unwrap_err();
    assert_eq!(read(outside.path(), "victim.txt"), "outside");
    assert_eq!(read(trees.workspace.path(), "keep.txt"), "keep");
}

#[test]
fn a_live_file_edited_during_the_run_is_a_conflict_not_an_overwrite() {
    let trees = trees();
    let before = started(&trees, &[("edit.txt", "old"), ("other.txt", "o")]);
    write(trees.snapshot.path(), "edit.txt", "from the run");
    write(trees.snapshot.path(), "other.txt", "from the run");
    write(trees.workspace.path(), "edit.txt", "edited by the user");
    publish(&trees, &before, &budget(1000, 1024 * 1024)).unwrap_err();
    let live = trees.workspace.path();
    assert_eq!(read(live, "edit.txt"), "edited by the user");
    assert_eq!(read(live, "other.txt"), "o");
}

#[test]
fn names_windows_reads_as_another_file_are_refused() {
    for name in ["GIT~1", "kept.txt:stream", "trailing.", "space ", "a~9b"] {
        assert!(aliased(std::ffi::OsStr::new(name)), "{name}");
    }
    for name in ["kept.txt", ".gitignore", "tilde~name", "a.b"] {
        assert!(!aliased(std::ffi::OsStr::new(name)), "{name}");
    }
    // A short alias the run created would land on `.git` in the live tree.
    let trees = trees();
    let before = started(&trees, &[("keep.txt", "keep")]);
    write(trees.snapshot.path(), "keep.txt", "changed");
    write(trees.snapshot.path(), "GIT~1/config", "planted");
    publish(&trees, &before, &budget(1000, 1024 * 1024)).unwrap_err();
    assert_eq!(read(trees.workspace.path(), "keep.txt"), "keep");
    assert!(!trees.workspace.path().join("GIT~1").exists());
}

#[test]
fn a_file_the_live_tree_gained_with_other_contents_blocks_the_copy_back() {
    let trees = trees();
    let before = started(&trees, &[("keep.txt", "keep")]);
    write(trees.snapshot.path(), "new.txt", "from the run");
    write(trees.workspace.path(), "new.txt", "already there");
    publish(&trees, &before, &budget(1000, 1024 * 1024)).unwrap_err();
    assert_eq!(read(trees.workspace.path(), "new.txt"), "already there");
}

#[test]
fn a_file_replaced_by_a_directory_and_the_other_way_round_are_published() {
    let trees = trees();
    let before = started(
        &trees,
        &[
            ("swap-a", "was a file"),
            ("swap-b/inner.txt", "was a directory"),
        ],
    );
    let snapshot = trees.snapshot.path();
    fs::remove_file(snapshot.join("swap-a")).unwrap();
    write(snapshot, "swap-a/now.txt", "now a directory");
    fs::remove_file(snapshot.join("swap-b/inner.txt")).unwrap();
    fs::remove_dir(snapshot.join("swap-b")).unwrap();
    write(snapshot, "swap-b", "now a file");
    publish(&trees, &before, &budget(1000, 1024 * 1024)).unwrap();
    let live = trees.workspace.path();
    assert_eq!(read(live, "swap-a/now.txt"), "now a directory");
    assert_eq!(read(live, "swap-b"), "now a file");
}

#[test]
fn a_directory_replaced_by_a_file_keeps_its_name_when_the_live_one_still_holds_files() {
    let trees = trees();
    let before = started(&trees, &[("swap/inner.txt", "inner")]);
    let snapshot = trees.snapshot.path();
    fs::remove_file(snapshot.join("swap/inner.txt")).unwrap();
    fs::remove_dir(snapshot.join("swap")).unwrap();
    write(snapshot, "swap", "now a file");
    write(trees.workspace.path(), "swap/extra.txt", "added meanwhile");
    publish(&trees, &before, &budget(1000, 1024 * 1024)).unwrap_err();
    assert_eq!(
        read(trees.workspace.path(), "swap/extra.txt"),
        "added meanwhile"
    );
}

/// A live file deep inside a removed subdirectory, which the run never
/// removed, refuses the whole publish before anything changes: the nested
/// file and the name stay as they were.
#[test]
fn a_directory_replaced_by_a_file_refuses_a_live_file_in_a_removed_subdirectory() {
    let trees = trees();
    let before = started(
        &trees,
        &[("swap/sub/a.js", "inner"), ("other.txt", "before")],
    );
    let snapshot = trees.snapshot.path();
    fs::remove_file(snapshot.join("swap/sub/a.js")).unwrap();
    fs::remove_dir(snapshot.join("swap/sub")).unwrap();
    fs::remove_dir(snapshot.join("swap")).unwrap();
    write(snapshot, "swap", "now a file");
    write(snapshot, "other.txt", "after");
    write(
        trees.workspace.path(),
        "swap/sub/late.txt",
        "added meanwhile",
    );
    publish(&trees, &before, &budget(1000, 1024 * 1024)).unwrap_err();
    let live = trees.workspace.path();
    assert_eq!(read(live, "swap/sub/a.js"), "inner");
    assert_eq!(read(live, "swap/sub/late.txt"), "added meanwhile");
    assert_eq!(read(live, "other.txt"), "before");
}

#[test]
fn a_protected_name_may_be_read_but_not_changed() {
    let protected = |path: &Path| path.ends_with("AGENTS.md");
    let writes = || WorkspaceWrites {
        protected,
        ..budget(1000, 1024 * 1024)
    };
    let files = [("docs/AGENTS.md", "rules"), ("other.txt", "before")];
    let changes: [fn(&Path); 4] = [
        |snapshot| write(snapshot, "docs/AGENTS.md", "changed"),
        |snapshot| write(snapshot, "AGENTS.md", "made"),
        |snapshot| fs::remove_file(snapshot.join("docs/AGENTS.md")).unwrap(),
        |snapshot| fs::remove_dir_all(snapshot.join("docs")).unwrap(),
    ];
    for (index, change) in changes.iter().enumerate() {
        let trees = trees();
        let before = started(&trees, &files);
        write(trees.snapshot.path(), "other.txt", "after");
        change(trees.snapshot.path());
        let error = publish(&trees, &before, &writes()).unwrap_err();
        assert_eq!(error.to_string(), crate::PROTECTED_LEFT, "{index}");
        let live = trees.workspace.path();
        assert_eq!(read(live, "docs/AGENTS.md"), "rules", "{index}");
        assert_eq!(read(live, "other.txt"), "before", "{index}");
        assert!(!live.join("AGENTS.md").exists(), "{index}");
    }
    let trees = trees();
    let before = started(&trees, &files);
    write(trees.snapshot.path(), "other.txt", "after");
    publish(&trees, &before, &writes()).unwrap();
    assert_eq!(read(trees.workspace.path(), "other.txt"), "after");
}

#[test]
fn publish_changes_keeps_the_original_workspace_bound() {
    let trees = trees();
    let root = trees.workspace.path();
    let renamed = root.with_extension("renamed");
    let before = started(&trees, &[("edit.txt", "old")]);
    write(trees.snapshot.path(), "edit.txt", "new");
    let live = Directory::open(root).unwrap();
    assert!(fs::rename(root, &renamed).is_err());
    publish_changes(
        &live,
        trees.snapshot.path(),
        &before,
        &withheld,
        &budget(1000, 1024 * 1024),
    )
    .unwrap();
    assert_eq!(read(root, "edit.txt"), "new");
    assert!(fs::rename(root, &renamed).is_err());
    drop(live);
    fs::rename(root, &renamed).unwrap();
    fs::rename(renamed, root).unwrap();
}
