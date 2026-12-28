use super::copy_back::Moment;
use super::restore::restore_watched;
use super::*;
use guard_undo_journal::write_ahead::{calls, Kept};
use guard_undo_journal::Budget;
use std::fs;
use std::path::Path;
use std::process::Command;

#[path = "test_bench.rs"]
mod bench;
#[path = "folder_tests.rs"]
mod folders;
#[path = "root_tests.rs"]
mod roots;
#[path = "safety_tests.rs"]
mod safety;

use bench::*;

const FILES: &[(&str, &str)] = &[
    ("edit.txt", "old"),
    ("gone.txt", "bye"),
    ("keep.txt", "keep"),
    ("dir/inner.txt", "inner"),
];

/// An edit, a removed file, a removed directory and a new directory.
fn edit(copy: &Path) {
    write(copy, "edit.txt", "new");
    write(copy, "made/deep/fresh.txt", "fresh");
    fs::remove_file(copy.join("gone.txt")).unwrap();
    fs::remove_dir_all(copy.join("dir")).unwrap();
}

#[test]
fn a_run_writes_its_copy_and_the_live_root_follows_only_on_copy_back() {
    let bench = Bench::new(FILES);
    let before = tree(bench.live.path());
    let (layer, copy) = bench.stage();
    edit(&copy);
    assert_eq!(tree(bench.live.path()), before);
    let result = bench.copy_back(&layer).unwrap();
    assert_eq!(tree(bench.live.path()), tree(&copy));
    let kept = Kept::load(bench.journal.path(), &result.call.unwrap()).unwrap();
    assert!(kept.ended && kept.applied.iter().all(|applied| *applied));
    assert_eq!(kept.applied.len(), result.applied);
    drop(layer);
    assert!(tree(bench.scratch.path()).is_empty());
}

#[test]
fn a_run_that_changes_nothing_leaves_no_record() {
    let bench = Bench::new(FILES);
    let (layer, _) = bench.stage();
    assert!(bench.copy_back(&layer).unwrap().call.is_none());
    assert!(calls(bench.journal.path()).unwrap().is_empty());
}

#[test]
fn withheld_names_stay_out_of_the_copy() {
    let bench = Bench::new(&[
        ("a.txt", "a"),
        (".env", "private"),
        ("sub/.ENV", "private"),
        (".git/config", "private"),
    ]);
    let (_layer, copy) = bench.stage();
    let names: Vec<String> = tree(&copy).into_iter().map(|(name, _)| name).collect();
    assert_eq!(names, ["a.txt", "sub"]);
}

#[test]
fn a_root_inside_another_is_part_of_its_copy() {
    let bench = Bench::new(FILES);
    let live = bench.live.path();
    let roots = [live.join("dir"), live.to_path_buf()];
    let budget = Budget::default();
    let layer = Layer::stage(bench.scratch.path(), &roots, &withheld, budget).unwrap();
    assert_eq!(layer.roots.len(), 1);
    let inside = layer.inside(&live.join("dir")).unwrap();
    assert_eq!(
        fs::read_to_string(inside.join("inner.txt")).unwrap(),
        "inner"
    );
    assert!(layer.inside(bench.scratch.path()).is_none());
}

/// A workspace with `dir/Link`, which leads to a folder or a file outside it.
fn linked_bench(verb: &str) -> (Bench, tempfile::TempDir) {
    let outside = tempfile::tempdir().unwrap();
    write(outside.path(), "secret.txt", "outside");
    let bench = Bench::new(FILES);
    let target = match verb {
        "/J" => outside.path().to_path_buf(),
        _ => outside.path().join("secret.txt"),
    };
    let link = bench.live.path().join("dir").join("Link");
    command(&[verb], &link, &target);
    (bench, outside)
}

#[test]
fn a_link_or_a_second_name_is_left_out_of_the_copy() {
    for verb in ["/J", "/H"] {
        let (bench, outside) = linked_bench(verb);
        let (layer, copy) = bench.stage();
        assert_eq!(layer.left_out(), 1, "{verb}");
        let held: Vec<String> = tree(&copy).into_iter().map(|(name, _)| name).collect();
        assert_eq!(
            held,
            ["dir", "dir/inner.txt", "edit.txt", "gone.txt", "keep.txt"]
        );

        // The rest of the workspace still comes back.
        write(&copy, "made.txt", "made");
        assert_eq!(bench.copy_back(&layer).unwrap().applied, 1, "{verb}");
        let live = bench.live.path();
        assert_eq!(fs::read_to_string(live.join("made.txt")).unwrap(), "made");
        assert!(fs::symlink_metadata(live.join("dir").join("Link")).is_ok());
        let kept = [("secret.txt".to_owned(), Some("outside".to_owned()))];
        assert_eq!(tree(outside.path()), kept);
    }
}

/// Only a folder the copy held, or one that is nowhere, is known to be gone.
#[test]
fn a_folder_is_gone_only_when_that_is_known() {
    let (bench, _outside) = linked_bench("/J");
    let (layer, copy) = bench.stage();
    let live = bench.live.path();
    let folder = |name: &str| layer.folder(&live.join(name));
    assert_eq!(folder("dir"), Folder::There);
    assert_eq!(folder("DIR"), Folder::There);
    assert_eq!(folder("dir/Link"), Folder::Unsure);
    assert_eq!(folder("edit.txt"), Folder::Unsure);
    assert_eq!(folder("never"), Folder::Gone);
    assert_eq!(layer.folder(bench.scratch.path()), Folder::Unsure);
    fs::remove_dir_all(copy.join("dir")).unwrap();
    assert_eq!(folder("Dir"), Folder::Gone);
    assert_eq!(folder("dir/Link"), Folder::Unsure);
    write(&copy, "dir", "a file now");
    assert_eq!(folder("dir"), Folder::Unsure);
}

#[test]
fn a_second_name_that_is_left_out_costs_no_bytes() {
    let (bench, outside) = linked_bench("/H");
    // Written in place, so both names still hold one file.
    write(outside.path(), "secret.txt", &"x".repeat(4096));
    let small = || Budget {
        bytes: 1024,
        ..Budget::default()
    };
    assert_eq!(bench.try_stage(small()).unwrap().left_out(), 1);

    // The same bytes under one name still count.
    write(bench.live.path(), "large.txt", &"x".repeat(4096));
    let held = bench.try_stage(small());
    assert!(matches!(held, Err(Hold::OverBudget(_))));
}

#[test]
fn a_name_that_was_left_out_is_never_written() {
    for verb in ["/J", "/H"] {
        for name in ["dir/Link", "dir/LINK", "dir/link/secret.txt"] {
            let (bench, outside) = linked_bench(verb);
            let hold = bench.refused(|copy| write(copy, name, "changed"));
            assert!(matches!(hold, Hold::WithheldName(_)), "{verb} {name}");
            let kept = [("secret.txt".to_owned(), Some("outside".to_owned()))];
            assert_eq!(tree(outside.path()), kept);
        }
    }
}

#[test]
fn a_removed_folder_that_holds_a_left_out_name_is_kept() {
    for verb in ["/J", "/H"] {
        let (bench, outside) = linked_bench(verb);
        let (layer, copy) = bench.stage();
        fs::remove_dir_all(copy.join("dir")).unwrap();
        let copied = bench.copy_back(&layer).unwrap();
        assert_eq!(copied.kept_directories.len(), 1, "{verb}");
        let folder = bench.live.path().join("dir");
        assert!(fs::symlink_metadata(folder.join("Link")).is_ok());
        assert!(!folder.join("inner.txt").exists());
        assert!(outside.path().join("secret.txt").exists());
    }
}

#[test]
fn a_root_over_budget_is_held_and_leaves_no_copy() {
    let small = [
        Budget {
            entries: 3,
            ..Budget::default()
        },
        Budget {
            bytes: 8,
            ..Budget::default()
        },
    ];
    for budget in small {
        let bench = Bench::new(FILES);
        assert!(matches!(bench.try_stage(budget), Err(Hold::OverBudget(_))));
        assert!(tree(bench.scratch.path()).is_empty());
    }
}

#[test]
fn a_link_out_of_the_layer_refuses_the_whole_change() {
    let outside = tempfile::tempdir().unwrap();
    write(outside.path(), "secret.txt", "outside");
    let bench = Bench::new(FILES);
    let junction = bench.refused(|copy| command(&["/J"], &copy.join("out"), outside.path()));
    assert!(matches!(junction, Hold::UnsafeEntry(_)));
    let hard = bench.refused(|copy| {
        command(
            &["/H"],
            &copy.join("out"),
            &outside.path().join("secret.txt"),
        );
    });
    assert!(matches!(hard, Hold::UnsafeEntry(_)));
    // The directory a removed one is replaced by.
    let swapped = bench.refused(|copy| {
        fs::remove_dir_all(copy.join("dir")).unwrap();
        command(&["/J"], &copy.join("dir"), outside.path());
    });
    assert!(matches!(swapped, Hold::UnsafeEntry(_)));
    assert_eq!(tree(outside.path()).len(), 1);
}

#[test]
fn a_withheld_name_refuses_the_whole_change() {
    let bench = Bench::new(FILES);
    for name in [
        ".git/config",
        ".git/hooks/pre-commit",
        ".GIT/config",
        "dir/.git/config",
        ".env",
        "dir/.Env",
    ] {
        let hold = bench.refused(|copy| write(copy, name, "planted"));
        assert!(matches!(hold, Hold::WithheldName(_)), "{name}: {hold:?}");
    }
}

#[test]
fn a_file_changed_in_the_live_root_since_the_copy_refuses_the_whole_change() {
    type Interfere = fn(&Path);
    let interferences: [Interfere; 4] = [
        |live| write(live, "edit.txt", "someone else"),
        |live| write(live, "gone.txt", "someone else"),
        |live| fs::remove_file(live.join("edit.txt")).unwrap(),
        |live| write(live, "made", "someone else"),
    ];
    for interfere in interferences {
        let bench = Bench::new(FILES);
        let (layer, copy) = bench.stage();
        edit(&copy);
        interfere(bench.live.path());
        let before = tree(bench.live.path());
        let stopped = bench.copy_back(&layer).unwrap_err();
        assert!(matches!(stopped.hold, Hold::LiveChanged(_)));
        assert!(stopped.call.is_none());
        assert_eq!(tree(bench.live.path()), before);
    }
}

#[test]
fn a_live_path_swapped_for_a_link_is_not_written_through() {
    let outside = tempfile::tempdir().unwrap();
    write(outside.path(), "inner.txt", "inner");
    let bench = Bench::new(FILES);
    let (layer, copy) = bench.stage();
    write(&copy, "dir/inner.txt", "changed");
    fs::remove_dir_all(bench.live.path().join("dir")).unwrap();
    command(&["/J"], &bench.live.path().join("dir"), outside.path());
    assert!(bench.copy_back(&layer).is_err());
    assert_eq!(
        fs::read_to_string(outside.path().join("inner.txt")).unwrap(),
        "inner"
    );
}

#[test]
fn a_file_changed_during_the_copy_back_stops_it_and_the_rest_can_be_restored() {
    let bench = Bench::new(FILES);
    let before = tree(bench.live.path());
    let (layer, copy) = bench.stage();
    edit(&copy);
    let live = bench.live.path();
    let stopped = layer
        .copy_back_watched(bench.journal.path(), &withheld, &mut |moment| {
            if moment == Moment::Before(1) {
                write(live, "edit.txt", "someone else");
            }
            Ok(())
        })
        .unwrap_err();
    assert!(matches!(stopped.hold, Hold::LiveChanged(_)));
    assert!(stopped.applied > 1);
    let restored = bench.restore(&stopped.call.unwrap());
    assert_eq!(restored.left_alone, [live.join("edit.txt")]);
    let mut expected = before;
    for (name, content) in &mut expected {
        if name == "edit.txt" {
            *content = Some("someone else".to_owned());
        }
    }
    assert_eq!(tree(live), expected);
}

#[test]
fn a_crash_at_any_step_can_be_taken_back() {
    let steps = {
        let bench = Bench::new(FILES);
        let (layer, copy) = bench.stage();
        edit(&copy);
        bench.copy_back(&layer).unwrap().applied
    };
    for index in 0..steps {
        for at in [Moment::Before(index), Moment::Landed(index)] {
            let bench = Bench::new(FILES);
            let before = tree(bench.live.path());
            let (layer, copy) = bench.stage();
            edit(&copy);
            let stopped = layer
                .copy_back_watched(bench.journal.path(), &withheld, &mut |moment| {
                    if moment == at {
                        return Err(crash());
                    }
                    Ok(())
                })
                .unwrap_err();
            let call = stopped.call.unwrap();
            let kept = Kept::load(bench.journal.path(), &call).unwrap();
            assert!(!kept.ended);
            let marked = kept.applied.iter().filter(|applied| **applied).count();
            assert_eq!(marked, index);
            let restored = bench.restore(&call);
            assert!(restored.left_alone.is_empty(), "{at:?}: {restored:?}");
            assert_eq!(tree(bench.live.path()), before, "{at:?}");
        }
    }
}

#[test]
fn a_journal_that_cannot_keep_the_change_stops_it_before_the_first_write() {
    let bench = Bench::new(FILES);
    let before = tree(bench.live.path());
    let (layer, copy) = bench.stage();
    edit(&copy);
    let missing = bench.journal.path().join("missing");
    let stopped = layer.copy_back(&missing, &withheld).unwrap_err();
    assert!(stopped.call.is_none());
    assert_eq!(tree(bench.live.path()), before);
}

#[test]
fn a_restore_leaves_a_changed_file_alone_and_can_itself_be_restored() {
    let bench = Bench::new(FILES);
    let (layer, copy) = bench.stage();
    edit(&copy);
    let call = bench.copy_back(&layer).unwrap().call.unwrap();
    let live = bench.live.path();
    write(live, "edit.txt", "edited later");
    write(live, "made/deep/mine.txt", "mine");
    let after = tree(live);
    let restored = bench.restore(&call);
    let mut left = restored.left_alone;
    left.sort();
    assert_eq!(
        left,
        [
            live.join("edit.txt"),
            live.join("made"),
            live.join("made").join("deep"),
        ]
    );
    assert_eq!(
        fs::read_to_string(live.join("edit.txt")).unwrap(),
        "edited later"
    );
    assert_eq!(fs::read_to_string(live.join("gone.txt")).unwrap(), "bye");
    assert_eq!(
        fs::read_to_string(live.join("dir/inner.txt")).unwrap(),
        "inner"
    );
    assert!(live.join("made/deep/mine.txt").exists());
    assert!(!live.join("made/deep/fresh.txt").exists());

    let again = bench.restore(&restored.call.unwrap());
    assert!(again.left_alone.is_empty());
    assert_eq!(tree(live), after);
}

#[test]
fn a_file_changed_during_a_restore_is_left_alone() {
    let bench = Bench::new(&[("a.txt", "old")]);
    let (layer, copy) = bench.stage();
    write(&copy, "a.txt", "new");
    let call = bench.copy_back(&layer).unwrap().call.unwrap();
    let live = bench.live.path();
    let roots = [bench.live.path().to_path_buf()];
    let stopped = restore_watched(
        bench.journal.path(),
        &call,
        &roots,
        &Budget::default(),
        &mut |at| {
            if at == Moment::Before(0) {
                write(live, "a.txt", "someone else");
            }
            Ok(())
        },
    )
    .unwrap_err();
    assert!(matches!(stopped.hold, Hold::LiveChanged(_)));
    assert_eq!(
        fs::read_to_string(live.join("a.txt")).unwrap(),
        "someone else"
    );
}

#[test]
fn a_removed_directory_that_holds_a_withheld_file_stays() {
    let bench = Bench::new(&[("dir/a.txt", "a"), ("dir/.env", "private")]);
    let (layer, copy) = bench.stage();
    fs::remove_dir_all(copy.join("dir")).unwrap();
    let result = bench.copy_back(&layer).unwrap();
    let live = bench.live.path();
    assert_eq!(result.kept_directories, [live.join("dir")]);
    assert_eq!(
        tree(live),
        [
            ("dir".to_owned(), None),
            ("dir/.env".to_owned(), Some("private".to_owned())),
        ]
    );
}

#[test]
fn a_path_can_change_kind_and_letter_case() {
    let bench = Bench::new(&[("kind", "file"), ("other/a.txt", "a"), ("Name.txt", "n")]);
    let before = tree(bench.live.path());
    let (layer, copy) = bench.stage();
    fs::remove_file(copy.join("kind")).unwrap();
    write(&copy, "kind/b.txt", "b");
    fs::remove_dir_all(copy.join("other")).unwrap();
    write(&copy, "other", "file");
    fs::rename(copy.join("Name.txt"), copy.join("name.txt")).unwrap();
    let call = bench.copy_back(&layer).unwrap().call.unwrap();
    assert_eq!(tree(bench.live.path()), tree(&copy));
    assert!(bench.restore(&call).left_alone.is_empty());
    assert_eq!(tree(bench.live.path()), before);
}

#[test]
fn a_rebuildable_path_is_copied_back_and_named_but_not_kept() {
    let bench = Bench::new(&[("package.json", "{}"), ("node_modules/a/index.js", "old")]);
    let (layer, copy) = bench.stage();
    write(&copy, "node_modules/a/index.js", "new");
    let call = bench.copy_back(&layer).unwrap().call.unwrap();
    let restored = bench.restore(&call);
    let file = bench.live.path().join("node_modules/a/index.js");
    assert_eq!(restored.rebuildable, [file.as_path()]);
    assert!(restored.restored.is_empty() && restored.left_alone.is_empty());
    assert_eq!(fs::read_to_string(file).unwrap(), "new");
}

#[test]
fn a_live_root_that_was_replaced_is_not_written() {
    let bench = Bench::new(&[]);
    let root = bench.live.path().join("root");
    write(&root, "a.txt", "a");
    let layer = Layer::stage(
        bench.scratch.path(),
        std::slice::from_ref(&root),
        &withheld,
        Budget::default(),
    )
    .unwrap();
    write(&layer.inside(&root).unwrap(), "a.txt", "changed");
    fs::rename(&root, bench.live.path().join("moved")).unwrap();
    write(&root, "a.txt", "a");
    let stopped = bench.copy_back(&layer).unwrap_err();
    assert!(matches!(stopped.hold, Hold::LiveChanged(_)));
    assert_eq!(fs::read_to_string(root.join("a.txt")).unwrap(), "a");
}
