//! A restore writes only below the roots its caller names.
use super::*;
use guard_undo_journal::record::encode;

/// A workspace whose `a.txt` a run changed from "old" to "new", and another
/// directory a restore of that record would also find in its "new" state.
fn changed() -> (Bench, tempfile::TempDir, String) {
    let bench = Bench::new(&[("a.txt", "old")]);
    let (layer, copy) = bench.stage();
    write(&copy, "a.txt", "new");
    let call = bench.copy_back(&layer).unwrap().call.unwrap();
    let other = tempfile::tempdir().unwrap();
    write(other.path(), "a.txt", "new");
    (bench, other, call)
}

fn refused(bench: &Bench, call: &str, roots: &[PathBuf]) {
    let stopped = restore(bench.journal.path(), call, roots, &Budget::default()).unwrap_err();
    assert!(matches!(stopped.hold, Hold::OtherWorkspace), "{stopped:?}");
    assert_eq!((stopped.applied, stopped.call), (0, None));
    assert_eq!(calls(bench.journal.path()).unwrap(), [call]);
}

/// Rewrites the record's list of roots.
fn alter(bench: &Bench, call: &str, roots: &[&Path]) {
    let path = bench.journal.path().join(call).join("record.json");
    let mut record = Kept::load(bench.journal.path(), call).unwrap().record;
    record.roots = roots
        .iter()
        .map(|root| encode(root.to_str().unwrap().as_bytes()))
        .collect();
    fs::write(path, serde_json::to_vec(&record).unwrap()).unwrap();
}

#[test]
fn a_record_whose_root_was_altered_restores_nothing() {
    let (bench, other, call) = changed();
    let live = bench.live.path().to_path_buf();
    let missing = live.join("missing");
    let inside = live.join("inside");
    write(&inside, "a.txt", "new");
    let above = live.parent().unwrap();
    for altered in [
        &[other.path()][..],
        &[&missing],
        &[&inside],
        &[above],
        // One right root does not carry a wrong or a repeated one.
        &[&live, other.path()],
        &[&live, &live],
    ] {
        alter(&bench, &call, altered);
        refused(&bench, &call, std::slice::from_ref(&live));
        for root in [live.as_path(), &inside, other.path()] {
            assert_eq!(fs::read_to_string(root.join("a.txt")).unwrap(), "new");
        }
    }
}

#[test]
fn a_record_restores_only_for_the_workspace_it_changed() {
    let (bench, other, call) = changed();
    refused(&bench, &call, &[other.path().to_path_buf()]);
    refused(&bench, &call, &[]);

    // The same directory in another spelling is the same root.
    let live = bench.live.path().to_str().unwrap().to_uppercase();
    let roots = [other.path().to_path_buf(), PathBuf::from(live)];
    let restored = restore(bench.journal.path(), &call, &roots, &Budget::default()).unwrap();
    assert_eq!(restored.restored, [roots[1].join("a.txt")]);
    let content = |root: &Path| fs::read_to_string(root.join("a.txt")).unwrap();
    assert_eq!(
        (content(bench.live.path()), content(other.path())),
        ("old".into(), "new".into())
    );
}
