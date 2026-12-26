use super::*;
use crate::record::encode;

fn file(content: &str) -> State {
    State::File {
        digest: hex::encode(Sha256::digest(content)),
        len: content.len() as u64,
    }
}

fn step(path: &str, before: State, after: State) -> Step {
    Step {
        root: 0,
        path: encode(path.as_bytes()),
        before,
        after,
        rebuildable: false,
    }
}

fn steps() -> Vec<Step> {
    vec![
        step("gone.txt", file("old"), State::Absent),
        step("made", State::Absent, State::Directory),
        step("made/new.txt", State::Absent, file("new")),
    ]
}

fn begin(calls: &Path, steps: Vec<Step>, budget: &Budget, free: u64) -> Result<WriteAhead> {
    WriteAhead::begin(
        calls,
        Origin::Run,
        vec![encode(b"/work/example")],
        steps,
        budget,
        free,
        &mut |_, _| Ok(b"old".to_vec()),
    )
}

fn started(calls: &Path) -> WriteAhead {
    begin(calls, steps(), &Budget::default(), u64::MAX).unwrap()
}

fn published(directory: &Path) -> usize {
    fs::read_dir(directory).unwrap().count()
}

#[test]
fn every_step_is_pending_before_the_first_mark() {
    let calls = tempfile::tempdir().unwrap();
    let journal = started(calls.path());
    let kept = Kept::load(calls.path(), journal.call()).unwrap();
    assert_eq!(kept.record.steps, steps());
    assert_eq!(kept.applied, [false, false, false]);
    assert!(!kept.ended);
    assert_eq!(kept.prior(0).unwrap(), b"old");
    assert!(kept.prior(1).is_err());
    assert_eq!(super::calls(calls.path()).unwrap(), [journal.call()]);
}

#[test]
fn a_mark_is_readable_as_soon_as_it_is_made() {
    let calls = tempfile::tempdir().unwrap();
    let mut journal = started(calls.path());
    let call = journal.call().to_owned();
    journal.applied(0).unwrap();
    let kept = Kept::load(calls.path(), &call).unwrap();
    assert_eq!(
        (kept.applied, kept.ended),
        (vec![true, false, false], false)
    );
    assert!(journal.applied(3).is_err());
    journal.end().unwrap();
    let kept = Kept::load(calls.path(), &call).unwrap();
    assert_eq!((kept.applied, kept.ended), (vec![true, false, false], true));
}

#[test]
fn a_torn_last_mark_leaves_its_step_pending() {
    for torn in [&b"00000"[..], b"\0\0\0\0\0\0\0\0\0\0\0", b"0000000001"] {
        let calls = tempfile::tempdir().unwrap();
        let mut journal = started(calls.path());
        journal.applied(0).unwrap();
        journal.append(torn).unwrap();
        let kept = Kept::load(calls.path(), journal.call()).unwrap();
        assert_eq!(kept.applied, [true, false, false], "{torn:?}");
        assert!(!kept.ended);
    }
}

#[test]
fn a_damaged_log_is_refused() {
    for damage in [
        &b"zzzzzzzzzz\n0000000001\n"[..],
        b"0000000009\n0000000001\n",
        b"copied-out\n0000000001\n",
    ] {
        let calls = tempfile::tempdir().unwrap();
        let mut journal = started(calls.path());
        journal.append(damage).unwrap();
        assert!(Kept::load(calls.path(), journal.call()).is_err());
    }
}

#[test]
fn a_change_over_budget_publishes_nothing() {
    let cases = [
        (
            Budget {
                entries: 2,
                ..Budget::default()
            },
            u64::MAX,
            Limit::Entries,
        ),
        (
            Budget {
                bytes: 2,
                ..Budget::default()
            },
            u64::MAX,
            Limit::Bytes,
        ),
        (
            Budget {
                time: std::time::Duration::ZERO,
                ..Budget::default()
            },
            u64::MAX,
            Limit::Time,
        ),
        (Budget::default(), FREE_RESERVE + 2, Limit::DiskPressure),
    ];
    for (budget, free, expected) in cases {
        let calls = tempfile::tempdir().unwrap();
        match begin(calls.path(), steps(), &budget, free) {
            Err(JournalError::OverBudget(limit)) => assert_eq!(limit, expected),
            other => panic!("{other:?}"),
        }
        assert_eq!(published(calls.path()), 0);
    }
}

#[test]
fn content_that_is_not_what_the_step_says_publishes_nothing() {
    let calls = tempfile::tempdir().unwrap();
    let changed = vec![step("gone.txt", file("other"), State::Absent)];
    assert!(begin(calls.path(), changed, &Budget::default(), u64::MAX).is_err());
    assert_eq!(published(calls.path()), 0);
}

#[test]
fn a_rebuildable_path_is_recorded_without_its_content() {
    let calls = tempfile::tempdir().unwrap();
    let mut cache = step("node_modules/a.js", file("huge"), State::Absent);
    cache.rebuildable = true;
    let journal = begin(calls.path(), vec![cache], &Budget::default(), u64::MAX).unwrap();
    let kept = Kept::load(calls.path(), journal.call()).unwrap();
    assert!(kept.prior(0).is_err());
    assert_eq!(published(&calls.path().join(journal.call()).join(BLOBS)), 0);
}

/// Whether a record naming `path` can be written, and whether one altered to
/// name it can be read.
fn accepted(path: &str) -> (bool, bool) {
    let calls = tempfile::tempdir().unwrap();
    let named = vec![step(path, State::Absent, State::Directory)];
    let written = begin(calls.path(), named, &Budget::default(), u64::MAX).is_ok();

    let journal = started(calls.path());
    let record = calls.path().join(journal.call()).join(RECORD);
    let text = fs::read_to_string(&record).unwrap();
    let altered = text.replace(&encode(b"gone.txt"), &encode(path.as_bytes()));
    assert_ne!(text, altered);
    fs::write(&record, altered).unwrap();
    (written, Kept::load(calls.path(), journal.call()).is_ok())
}

#[test]
fn a_path_outside_its_root_is_never_recorded_or_read() {
    for path in ["../up", "/abs", "a/../../b", "a//b", "./a", ""] {
        assert_eq!(accepted(path), (false, false), "{path:?}");
    }
}

#[test]
fn a_name_windows_reads_as_another_place_is_never_recorded_or_read() {
    for name in [
        r"a\..\..\x",
        r"..\x",
        r"\x",
        r"\\host\share",
        "C:x",
        "C:",
        "x:stream",
        "x.txt::$DATA",
        "x.",
        "x ",
        "...",
        ".. ",
        "NUL",
        "nul.txt",
        "Con",
        "con .log",
        "PRN",
        "aux.c",
        "COM1",
        "com9.txt",
        "LPT1",
        "COM\u{b9}",
        "CONIN$",
        "conout$",
        "a?b",
        "a*",
        "a<b",
        "a|b",
        "a\"b",
        "a\tb",
    ] {
        for path in [
            name.to_owned(),
            format!("src/{name}"),
            format!("{name}/a.txt"),
        ] {
            assert_eq!(accepted(&path), (false, false), "{path:?}");
        }
    }
}

#[test]
fn an_ordinary_path_is_recorded_and_read() {
    for path in [
        "a",
        "src/app/items/[slug]/page.tsx",
        ".config/.hidden/..data",
        "a b/c (1).txt",
        "console/null.txt",
        "com/example/COM10.txt",
        "com",
        "auxiliary.c",
        "x.nul",
        "caf\u{e9}/\u{65e5}\u{672c}.md",
    ] {
        assert_eq!(accepted(path), (true, true), "{path:?}");
    }
}

#[test]
fn changed_kept_content_is_refused() {
    let calls = tempfile::tempdir().unwrap();
    let journal = started(calls.path());
    let blobs = calls.path().join(journal.call()).join(BLOBS);
    let blob = fs::read_dir(blobs).unwrap().next().unwrap().unwrap().path();
    fs::write(blob, "bad").unwrap();
    let kept = Kept::load(calls.path(), journal.call()).unwrap();
    assert!(kept.prior(0).is_err());
}
