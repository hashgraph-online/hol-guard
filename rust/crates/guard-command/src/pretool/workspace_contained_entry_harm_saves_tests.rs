//! What a planned save may write over without Git's word for it. The lists
//! that need that word are in `tests/pretool_windows_contained_entry_replaced_files.rs`.

use super::*;
use crate::pretool::windows_workspace::split_boxed;

/// The answer for `command` in a project outside any repository.
fn judged(command: &str) -> Option<BTreeSet<PathBuf>> {
    let fixture = tempfile::tempdir().unwrap();
    let home = fixture.path().canonicalize().unwrap();
    let root = home.join("work");
    std::fs::create_dir_all(root.join("old")).unwrap();
    for (name, text) in [
        ("test_calc.py", "print(1)\n"),
        ("test_other.py", "print(2)\n"),
        ("run.log", "kept"),
        ("empty.log", ""),
        ("old/run.log", "kept"),
    ] {
        std::fs::write(root.join(name), text).unwrap();
    }
    let chain = split_boxed(command, &root, home.to_str()).unwrap_or_else(|| panic!("{command}"));
    replaceable_saves(&chain, PathContext::default(), None)
}

#[test]
fn a_save_over_nothing_loses_nothing() {
    for command in [
        "python3 test_calc.py > new.log; echo done",
        "python3 test_calc.py > empty.log; echo done",
        "mkdir -p out && python3 test_calc.py > out/run.log; echo done",
        "rm run.log && python3 test_calc.py > run.log; echo done",
        "rm -f run.log; python3 test_calc.py > run.log; echo done",
        "rm -rf old && mkdir -p old && python3 test_calc.py > old/run.log; echo done",
    ] {
        assert_eq!(judged(command), Some(BTreeSet::new()), "{command}");
    }
}

#[test]
fn a_save_over_content_needs_git_to_call_it_disposable() {
    for command in [
        "python3 test_calc.py > run.log; echo done",
        "rm empty.log && python3 test_calc.py > run.log; echo done",
        // The removal may not have run, or may have stopped halfway.
        "python3 test_other.py && rm run.log; python3 test_calc.py > run.log",
        "rm -rf old; mkdir -p old; python3 test_calc.py > old/run.log",
    ] {
        assert_eq!(judged(command), None, "{command}");
    }
}

#[test]
fn a_save_over_what_the_list_puts_there_is_not_read() {
    for command in [
        "cp run.log new.log && python3 test_calc.py > new.log; echo done",
        "mv run.log new.log && python3 test_calc.py > new.log; echo done",
    ] {
        assert_eq!(judged(command), None, "{command}");
    }
}

#[test]
fn paths_overlap_whatever_the_case_of_their_letters() {
    let overlap = |one: &str, other: &str| overlap(Path::new(one), Path::new(other));
    assert!(overlap("work/Out", "work/out/run.log"));
    assert!(overlap("work/out/run.log", "work/OUT"));
    assert!(!overlap("work/out", "work/output"));
}

/// The sandbox's copy leaves such a file out, so it could not save there.
#[test]
fn an_empty_file_with_a_second_name_is_not_saved_over() {
    let fixture = tempfile::tempdir().unwrap();
    let home = fixture.path().canonicalize().unwrap();
    let root = home.join("work");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("test_calc.py"), "print(1)\n").unwrap();
    std::fs::write(root.join("empty.log"), "").unwrap();
    let saves = || {
        let command = "python3 test_calc.py > empty.log; echo done";
        let chain = split_boxed(command, &root, home.to_str()).unwrap();
        replaceable_saves(&chain, PathContext::default(), None)
    };
    assert_eq!(saves(), Some(BTreeSet::new()));
    std::fs::hard_link(root.join("empty.log"), root.join("second.log")).unwrap();
    assert_eq!(saves(), None);
}
