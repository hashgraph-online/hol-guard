//! Which daemon answers the native Pi bridge leaves to the runtime's sink.

use super::*;

#[test]
fn contained_entry_leaves_daemon_answers_to_the_runtimes_sink() {
    // The Python launcher refuses a call Guard sends to the sandbox unproven,
    // so with contained entry on only the runtime's sink can run it.
    let guard_home = tempfile::tempdir().unwrap();
    assert_eq!(
        sink_only(guard_home.path(), "omp"),
        guard_command::contained_entry::on_by_default("omp")
    );
    let gate = guard_command::contained_entry::Gate::new(["omp".to_owned()].into()).unwrap();
    guard_command::contained_entry::write(guard_home.path(), &gate).unwrap();
    assert!(sink_only(guard_home.path(), "omp"));
    // Entry on for one harness says nothing about another.
    assert!(!sink_only(guard_home.path(), "pi"));
}
