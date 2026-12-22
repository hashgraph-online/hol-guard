use super::*;

#[test]
fn journal_contention_never_approves_or_denies_project_access() {
    let Fixture { home, envelope, .. } = setup();
    let home = home.path();
    let mut state = load(home);
    state.context_dispatches.clear();
    save(home, &state).unwrap();
    let stale = load(home);
    save(home, &state).unwrap();
    assert!(matches!(
        save(home, &stale).map_err(approval_error),
        Err(RuntimeError::Busy)
    ));

    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(home.join(".agent-network-state.lock"))
        .unwrap();
    crate::resident_state::try_lock_exclusive_briefly(&lock).unwrap();
    let approve = |address| {
        approve_context_envelope_enabled(home, "workspace-1", 4, address, envelope.clone())
            .map_err(approval_error)
    };
    assert!(matches!(approve("uaid:aid:peer"), Err(RuntimeError::Busy)));
    drop(lock);
    assert!(matches!(
        approve("uaid:aid:other"),
        Err(RuntimeError::ScopeDenied)
    ));
    assert!(load(home).context_dispatches.is_empty());
    approve("uaid:aid:peer").unwrap();
    assert_eq!(load(home).context_dispatches.len(), 1);
}

#[test]
fn review_cannot_follow_a_new_address_for_the_same_key() {
    let Fixture { home, envelope, .. } = setup();
    let mut state = load(home.path());
    state.context_dispatches.clear();
    save(home.path(), &state).unwrap();
    assert_eq!(
        approve_context_envelope_enabled(
            home.path(),
            "workspace-1",
            4,
            "uaid:aid:original",
            envelope
        ),
        Err("network_context_approval_stale")
    );
    assert!(load(home.path()).context_dispatches.is_empty());
}
