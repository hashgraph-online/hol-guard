use super::*;
use guard_egress_broker::audit::{event, refusal_event, Event, OPEN};
use guard_egress_broker::{Audit, Destination, FileAudit, PinSource, Refusal, Route};

fn log(home: &Path, events: &[Event]) {
    let audit = FileAudit::open(home).unwrap();
    for event in events {
        audit.record(event);
    }
}

fn served(session: &str, journal: &str, sent: u64) -> Event {
    Event {
        journal: Some(effects_changes::digest(journal)),
        ..pinned(session, sent)
    }
}

fn pinned(session: &str, sent: u64) -> Event {
    let destination = Destination::parse_authority("pinned.example.test:443").unwrap();
    event(
        session,
        &Route::Tunnel(PinSource::RepositoryRemote),
        Some(&destination),
        sent,
        9,
    )
}

#[test]
fn the_summary_counts_each_connection_once_by_session() {
    let home = tempfile::tempdir().unwrap();
    let opening = Event {
        phase: Some(OPEN),
        ..pinned("s1", 0)
    };
    log(
        home.path(),
        &[
            opening,
            pinned("s1", 5),
            refusal_event("s1", Refusal::UnknownHost, None),
            pinned("s2", 7),
        ],
    );
    let report = summary(home.path(), None);
    let sessions = report["sessions"].as_array().unwrap();
    assert_eq!(sessions.len(), 2);
    assert_eq!(sessions[0]["session"], "s1");
    assert_eq!(sessions[0]["crossings"]["tunnel"], 1);
    assert_eq!(sessions[0]["refusals"]["broker_unknown_host"], 1);
    assert_eq!(sessions[0]["hosts"]["pinned.example.test"], 1);
    assert_eq!(sessions[0]["sent"], 5);
    let only = summary(home.path(), Some("s2"));
    assert_eq!(only["sessions"].as_array().unwrap().len(), 1);
    assert_eq!(only["sessions"][0]["sent"], 7);
}

#[test]
fn the_export_names_no_session_or_host_and_no_chain() {
    let home = tempfile::tempdir().unwrap();
    log(home.path(), &[pinned("session-one", 5)]);
    let lines = export(home.path());
    assert_eq!(lines.len(), 1);
    let text = lines[0].to_string();
    assert!(!text.contains("session-one"));
    assert!(!text.contains("pinned.example.test"));
    assert!(lines[0]["host"].as_str().unwrap().starts_with("host:"));
    assert!(lines[0]["session"]
        .as_str()
        .unwrap()
        .starts_with("session:"));
    for dropped in ["mac", "prev", "upstream_port"] {
        assert!(lines[0].get(dropped).is_none(), "{dropped}");
    }
    assert_eq!(lines[0]["seq"], 1);
    assert_eq!(lines[0]["route"], "tunnel");
}

#[test]
fn verify_reports_a_broken_chain() {
    let home = tempfile::tempdir().unwrap();
    log(home.path(), &[pinned("s1", 1), pinned("s1", 2)]);
    let (report, held) = verify(home.path());
    assert!(held);
    assert_eq!(report["records"], 2);
    let path = guard_egress_broker::custody::custody_directory(home.path()).join("audit.jsonl");
    let edited = std::fs::read_to_string(&path)
        .unwrap()
        .replace("\"sent\":2", "\"sent\":3");
    std::fs::write(&path, edited).unwrap();
    let (report, held) = verify(home.path());
    assert!(!held);
    assert_eq!(report["status"], "broken");
    assert_eq!(report["broken"]["reason"], "mac");
}

#[test]
fn an_empty_home_verifies_with_nothing_to_check() {
    let home = tempfile::tempdir().unwrap();
    let (report, held) = verify(home.path());
    assert!(held);
    assert_eq!(report["records"], 0);
}

#[cfg(unix)]
fn journal_change(home: &Path, session: &str) {
    use guard_undo_journal::capture::{keep_named, Depth, Named};
    use guard_undo_journal::record::Origin;
    use guard_undo_journal::store::Journal;
    let workspace = tempfile::tempdir().unwrap();
    let journal = Journal::open(home).unwrap();
    let mut writer = journal
        .begin(session, workspace.path(), Origin::Run)
        .unwrap();
    let named = [Named {
        path: b"CLAUDE.md".to_vec(),
        depth: Depth::Entry,
    }];
    keep_named(&mut writer, &named, guard_undo_journal::Budget::default()).unwrap();
    writer.commit().unwrap();
}

#[cfg(unix)]
#[test]
fn the_summary_carries_what_each_session_changed_on_disk() {
    let home = tempfile::tempdir().unwrap();
    log(home.path(), &[served("s1", "harness-1", 5)]);
    journal_change(home.path(), "harness-1");
    journal_change(home.path(), "offline");

    let report = summary(home.path(), None);
    let sessions = report["sessions"].as_array().unwrap();
    assert_eq!(sessions.len(), 2);
    assert_eq!(sessions[0]["session"], "s1");
    assert_eq!(
        sessions[0]["changes"]["paths"]["harness_configuration"]["created"],
        1
    );
    assert_eq!(sessions[1]["session"], "");
    assert!(sessions[1]["journal"].is_string());

    let only = summary(home.path(), Some("offline"));
    let sessions = only["sessions"].as_array().unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0]["session"], "");
    assert_eq!(sessions[0]["changes"]["created"], 1);
}

#[cfg(unix)]
#[test]
fn a_broker_session_joins_the_journal_session_it_serves_and_a_shown_digest_selects() {
    let home = tempfile::tempdir().unwrap();
    log(home.path(), &[served("b1", "harness-1", 5)]);
    journal_change(home.path(), "harness-1");
    journal_change(home.path(), "offline");

    let report = summary(home.path(), None);
    let sessions = report["sessions"].as_array().unwrap();
    assert_eq!(sessions.len(), 2);
    assert_eq!(sessions[0]["session"], "b1");
    assert_eq!(sessions[0]["changes"]["calls"], 1);
    assert_eq!(sessions[0]["crossings"]["tunnel"], 1);

    let shown = sessions[1]["journal"].as_str().unwrap().to_owned();
    let only = summary(home.path(), Some(&shown));
    let sessions = only["sessions"].as_array().unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0]["journal"], shown);
    assert_eq!(sessions[0]["changes"]["calls"], 1);

    let linked = summary(home.path(), Some("b1"));
    assert_eq!(linked["sessions"].as_array().unwrap().len(), 1);
    assert_eq!(linked["sessions"][0]["changes"]["calls"], 1);
}

#[cfg(unix)]
#[test]
fn a_rebuilt_broker_session_leaves_the_changes_where_a_selection_finds_them() {
    let home = tempfile::tempdir().unwrap();
    // `b2` sorts after `a9` but its records come first: it owns the changes.
    log(
        home.path(),
        &[served("b2", "harness-1", 5), served("a9", "harness-1", 7)],
    );
    journal_change(home.path(), "harness-1");

    let report = summary(home.path(), None);
    let sessions = report["sessions"].as_array().unwrap();
    let owner = |id: &str| {
        sessions
            .iter()
            .find(|session| session["session"] == id)
            .unwrap()["changes"]
            .clone()
    };
    assert_eq!(owner("b2")["calls"], 1);
    assert!(owner("a9").is_null());
    assert_eq!(sessions[0]["journal"], sessions[1]["journal"]);

    // Selecting either session keeps the changes where they were.
    let b2 = summary(home.path(), Some("b2"));
    assert_eq!(b2["sessions"][0]["changes"]["calls"], 1);
    let a9 = summary(home.path(), Some("a9"));
    assert_eq!(a9["sessions"].as_array().unwrap().len(), 1);
    assert!(a9["sessions"][0]["changes"].is_null());
    let both = summary(home.path(), Some("harness-1"));
    assert_eq!(both["sessions"].as_array().unwrap().len(), 2);
}

#[test]
fn the_summary_counts_the_logs_that_went_missing() {
    let home = tempfile::tempdir().unwrap();
    let audit = FileAudit::open(home.path()).unwrap();
    audit.record(&pinned("s1", 5));
    assert!(summary(home.path(), None).get("logs_lost").is_none());
    std::fs::remove_file(audit.path()).unwrap();
    audit.record(&pinned("s1", 6));
    let report = summary(home.path(), None);
    assert_eq!(report["logs_lost"], 1);
    assert_eq!(report["sessions"][0]["sent"], 6);
    assert_eq!(export(home.path())[0]["phase"], LOG_MISSING);
}
