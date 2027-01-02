//! What a copy-back and an undo must never do to files that are not theirs.
use super::*;
use std::fs::OpenOptions;
use std::os::windows::fs::{FileTimesExt, OpenOptionsExt};
use std::time::{Duration, SystemTime};

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap()
}

/// `path` with a named stream after it.
fn stream(path: &Path) -> PathBuf {
    let mut named = path.as_os_str().to_os_string();
    named.push(":note");
    PathBuf::from(named)
}

#[test]
fn a_file_added_to_a_folder_the_run_moved_refuses_the_whole_change() {
    for (folder, added) in [("dir", "dir/later.txt"), ("top", "top/sub/later.txt")] {
        let bench = Bench::new(&[("dir/inner.txt", "inner"), ("top/sub/a.txt", "a")]);
        let (layer, copy) = bench.stage();
        fs::rename(copy.join(folder), copy.join("moved")).unwrap();
        write(bench.live.path(), added, "someone else");
        let before = tree(bench.live.path());
        let stopped = bench.copy_back(&layer).unwrap_err();
        assert!(matches!(stopped.hold, Hold::LiveChanged(_)), "{stopped:?}");
        assert!(stopped.call.is_none());
        assert_eq!(tree(bench.live.path()), before);
    }
}

#[test]
fn a_moved_folder_leaves_only_its_withheld_names_behind() {
    let bench = Bench::new(&[("top/a.txt", "a"), ("top/sub/.env", "private")]);
    let (layer, copy) = bench.stage();
    fs::rename(copy.join("top"), copy.join("moved")).unwrap();
    let result = bench.copy_back(&layer).unwrap();
    let live = bench.live.path();
    assert_eq!(
        result.kept_directories,
        [live.join("top").join("sub"), live.join("top")]
    );
    assert_eq!(read(&live.join("top/sub/.env")), "private");
    assert_eq!(read(&live.join("moved/a.txt")), "a");
    assert!(!live.join("top/a.txt").exists());
}

#[test]
fn a_change_that_would_drop_a_named_stream_is_refused_whole() {
    for holder in ["edit.txt", "gone.txt", "dir"] {
        let bench = Bench::new(FILES);
        let live = bench.live.path();
        fs::write(stream(&live.join(holder)), "more").unwrap();
        let before = tree(live);
        let (layer, copy) = bench.stage();
        edit(&copy);
        let stopped = bench.copy_back(&layer).unwrap_err();
        assert!(stopped.call.is_none(), "{holder}: {stopped:?}");
        assert_eq!(tree(live), before, "{holder}");
        assert_eq!(read(&stream(&live.join(holder))), "more", "{holder}");
    }
    // One the run does not touch is no reason to refuse.
    let bench = Bench::new(FILES);
    let live = bench.live.path();
    fs::write(stream(&live.join("keep.txt")), "more").unwrap();
    let (layer, copy) = bench.stage();
    edit(&copy);
    bench.copy_back(&layer).unwrap();
    assert_eq!(read(&stream(&live.join("keep.txt"))), "more");
    assert_eq!(tree(live), tree(&copy));
}

/// A workspace with enough files that several threads read it.
fn crowd() -> Bench {
    let bench = Bench::new(&[("keep.txt", "keep")]);
    for index in 0..300 {
        let path = format!("part{}/file{index}.txt", index % 7);
        write(bench.live.path(), &path, &format!("text {index}"));
    }
    bench
}

#[test]
fn a_change_among_many_files_comes_back_and_nothing_else_does() {
    let bench = crowd();
    let (live, other) = (bench.live.path(), tempfile::tempdir().unwrap());
    write(other.path(), "named.txt", "twice");
    fs::hard_link(other.path().join("named.txt"), live.join("part3/twice.txt")).unwrap();
    let (layer, copy) = bench.stage();
    assert!(!copy.join("part3/twice.txt").exists());
    write(&copy, "part1/file8.txt", "edited");
    fs::remove_file(copy.join("part2/file9.txt")).unwrap();
    write(&copy, "part6/new.txt", "new");
    let mut expected = tree(&copy);
    expected.push(("part3/twice.txt".to_owned(), Some("twice".to_owned())));
    expected.sort();
    bench.copy_back(&layer).unwrap();
    assert_eq!(tree(live), expected);
}

#[test]
fn a_second_name_made_among_many_files_refuses_the_whole_change() {
    let (layer, bench, copy) = {
        let bench = crowd();
        let (layer, copy) = bench.stage();
        (layer, bench, copy)
    };
    let before = tree(bench.live.path());
    write(&copy, "ordinary.txt", "ordinary");
    fs::hard_link(copy.join("part0/file0.txt"), copy.join("part4/second.txt")).unwrap();
    let stopped = bench.copy_back(&layer).unwrap_err();
    assert!(matches!(stopped.hold, Hold::UnsafeEntry(_)), "{stopped:?}");
    assert_eq!(tree(bench.live.path()), before);
}

#[test]
fn many_files_share_one_byte_limit() {
    let bench = crowd();
    let held: u64 = tree(bench.live.path())
        .iter()
        .filter_map(|(_, text)| text.as_ref())
        .map(|text| text.len() as u64)
        .sum();
    let budget = |bytes| Budget {
        bytes,
        ..Budget::default()
    };
    bench.try_stage(budget(held)).unwrap();
    let hold = bench.try_stage(budget(held - 1)).err().unwrap();
    assert!(matches!(hold, Hold::OverBudget(Limit::Bytes)), "{hold:?}");
}

/// Runs the system's own tool for access rules on `path`.
fn icacls(path: &Path, change: &[&str]) {
    let tool = Path::new(&std::env::var_os("SystemRoot").unwrap()).join("System32/icacls.exe");
    let done = std::process::Command::new(tool)
        .arg(path)
        .args(change)
        .output()
        .unwrap();
    assert!(done.status.success(), "{done:?}");
}

/// What replaces a file takes the access rules of its folder, so a file with
/// narrower ones would be opened to more people.
#[test]
fn a_change_that_would_drop_access_rules_is_refused_whole() {
    // Only the owner, apart from the folder's rules, and one rule more.
    let owner = ["/inheritance:r", "/grant:r", "*S-1-3-4:F"];
    let below = ["/inheritance:r", "/grant:r", "*S-1-3-4:(OI)(CI)F"];
    let more = ["/deny", "*S-1-5-7:R"];
    for holder in ["edit.txt", "gone.txt", "dir"] {
        let owner = if holder == "dir" { &below } else { &owner };
        for rules in [&owner[..], &more[..]] {
            let bench = Bench::new(FILES);
            let live = bench.live.path();
            let (layer, copy) = bench.stage();
            icacls(&live.join(holder), rules);
            let before = tree(live);
            edit(&copy);
            let stopped = bench.copy_back(&layer).unwrap_err();
            assert!(
                matches!(stopped.hold, Hold::MoreThanContent(_)),
                "{holder}: {stopped:?}"
            );
            assert!(stopped.call.is_none(), "{holder}");
            assert_eq!(tree(live), before, "{holder}");
        }
    }
    // One the run does not touch is no reason to refuse.
    let bench = Bench::new(FILES);
    let live = bench.live.path();
    icacls(&live.join("keep.txt"), &owner);
    let (layer, copy) = bench.stage();
    edit(&copy);
    bench.copy_back(&layer).unwrap();
    assert_eq!(tree(live), tree(&copy));
}

#[test]
fn an_undo_leaves_a_file_that_gained_a_named_stream_alone() {
    let bench = Bench::new(FILES);
    let (layer, copy) = bench.stage();
    edit(&copy);
    let call = bench.copy_back(&layer).unwrap().call.unwrap();
    let edited = bench.live.path().join("edit.txt");
    fs::write(stream(&edited), "more").unwrap();
    let restored = bench.restore(&call);
    assert_eq!(restored.left_alone, [edited.as_path()]);
    assert_eq!(
        (read(&edited), read(&stream(&edited))),
        ("new".into(), "more".into())
    );
}

#[test]
fn an_undo_does_not_take_back_a_change_the_copy_back_never_reached() {
    let bench = Bench::new(FILES);
    let (layer, copy) = bench.stage();
    edit(&copy);
    let stopped = layer
        .copy_back_watched(
            bench.journal.path(),
            &withheld,
            &mut |moment| match moment {
                Moment::Before(1) => Err(crash()),
                _ => Ok(()),
            },
        )
        .unwrap_err();
    // Someone makes the same edit by hand after the copy-back was cut off.
    let edited = bench.live.path().join("edit.txt");
    fs::write(&edited, "new").unwrap();
    let restored = bench.restore(&stopped.call.unwrap());
    assert_eq!(restored.left_alone, [edited.as_path()]);
    assert_eq!(restored.restored.len(), 1);
    assert_eq!(read(&edited), "new");
}

#[test]
fn an_undo_does_not_touch_another_folder_at_the_recorded_path() {
    let bench = Bench::new(&[]);
    let root = bench.live.path().join("root");
    write(&root, "a.txt", "old");
    let roots = [root.clone()];
    let budget = Budget::default();
    let layer = Layer::stage(bench.scratch.path(), &roots, &withheld, budget).unwrap();
    write(&layer.inside(&root).unwrap(), "a.txt", "new");
    let call = bench.copy_back(&layer).unwrap().call.unwrap();
    let moved = bench.live.path().join("moved");
    fs::rename(&root, &moved).unwrap();
    write(&root, "a.txt", "new");
    let stopped = restore(bench.journal.path(), &call, &roots, &budget).unwrap_err();
    assert!(matches!(stopped.hold, Hold::OtherWorkspace), "{stopped:?}");
    assert_eq!((stopped.applied, stopped.call), (0, None));
    assert_eq!(read(&root.join("a.txt")), "new");

    // The folder itself, back at its path, is still the one recorded.
    fs::remove_dir_all(&root).unwrap();
    fs::rename(&moved, &root).unwrap();
    let restored = restore(bench.journal.path(), &call, &roots, &budget).unwrap();
    assert_eq!(restored.restored, [root.join("a.txt")]);
    assert_eq!(read(&root.join("a.txt")), "old");
}

#[test]
fn a_write_that_fails_after_it_changed_its_path_can_be_taken_back() {
    let mut index = 0;
    loop {
        let bench = Bench::new(FILES);
        let before = tree(bench.live.path());
        let (layer, copy) = bench.stage();
        edit(&copy);
        let result =
            layer.copy_back_watched(bench.journal.path(), &withheld, &mut |moment| match moment
                == Moment::Written(index)
            {
                true => Err(crash()),
                false => Ok(()),
            });
        let Err(stopped) = result else {
            assert!(index > 4);
            return;
        };
        // The step it stopped at had already changed its path.
        assert_eq!(stopped.applied, index + 1, "{stopped:?}");
        let restored = bench.restore(&stopped.call.unwrap());
        assert!(restored.left_alone.is_empty(), "{index}: {restored:?}");
        assert_eq!(tree(bench.live.path()), before, "{index}");
        index += 1;
    }
}

/// Makes `folder` look as if it was created `hours` ago.
fn made_hours_ago(folder: &Path, hours: u64) {
    let made = SystemTime::now() - Duration::from_secs(hours * 3600);
    OpenOptions::new()
        .access_mode(0x0100)
        .custom_flags(0x0200_0000)
        .open(folder)
        .unwrap()
        .set_times(fs::FileTimes::new().set_created(made))
        .unwrap();
}

#[test]
fn a_run_deletes_only_the_copies_an_ended_process_left() {
    let bench = Bench::new(FILES);
    let scratch = bench.scratch.path();
    let outside = tempfile::tempdir().unwrap();
    write(outside.path(), "a.txt", "outside");
    let folder = |digit: &str| scratch.join(format!("hol-guard-box-{}", digit.repeat(24)));
    for digit in ["a", "b", "c"] {
        // As a run makes it: another user's folder is never deleted.
        guard_runtime_windows_process::create_owner_only_directory(&folder(digit)).unwrap();
        write(&folder(digit), "0/a.txt", "copy");
    }
    write(&folder("a"), "held", "");
    let unrelated = scratch.join("hol-guard-box-notes");
    write(&unrelated, "a.txt", "notes");
    command(&["/J"], &folder("d"), outside.path());
    // A run that is still going, however long ago it began.
    let (running, copy) = bench.stage();
    let running_folder = copy.parent().unwrap().to_path_buf();
    for old in [&folder("a"), &folder("b"), &unrelated, &running_folder] {
        made_hours_ago(old, 48);
    }

    let (layer, _) = bench.stage();
    assert!(!folder("a").exists(), "ended, with its file left");
    assert!(!folder("b").exists(), "ended before it made its file");
    assert!(folder("c").exists(), "too young to judge");
    assert!(unrelated.exists() && copy.join("edit.txt").exists());
    assert_eq!(read(&outside.path().join("a.txt")), "outside");
    drop((layer, running));
    assert!(!running_folder.exists());
}
