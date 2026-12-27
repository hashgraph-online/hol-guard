use std::path::Path;

use super::*;

fn remote() -> PinnedRemote {
    // Windows needs a drive before a path is absolute.
    let root = if cfg!(windows) { "C:" } else { "" };
    PinnedRemote::local(Path::new(&format!("{root}/srv/example/remote.git"))).unwrap()
}

fn entry(payload: &str, size: usize, state: State) -> Entry {
    Entry::new(
        PushClass::Force,
        "key".to_owned(),
        remote(),
        payload.to_owned(),
        Arc::new(vec![0; size]),
        state,
    )
}

fn done() -> State {
    State::Done(Stored {
        status: 200,
        content_type: None,
        body: Vec::new(),
    })
}

#[test]
fn a_retry_finds_the_same_push_to_the_same_remote() {
    let mut queue = Queue::default();
    assert!(queue.insert("d1".into(), entry("p1", 10, State::Pending(b"r".to_vec()))));
    let (digest, found) = queue.find(&remote().id, "p1").unwrap();
    assert_eq!(digest, "d1");
    assert_eq!(found.state, State::Pending(b"r".to_vec()));
    assert!(queue.find(&remote().id, "p2").is_none());
    assert!(queue.find("other", "p1").is_none());
}

#[test]
fn held_lists_pending_entries_only() {
    let mut queue = Queue::default();
    queue.insert("d1".into(), entry("p1", 1, State::Pending(Vec::new())));
    queue.insert("d2".into(), entry("p2", 1, done()));
    let held = queue.held();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].digest, "d1");
    assert_eq!(held[0].class, "git.push.force");
}

#[test]
fn completing_keeps_the_answer_and_drops_the_body() {
    let mut queue = Queue::default();
    queue.insert("d1".into(), entry("p1", 100, State::Pending(Vec::new())));
    let stored = Stored {
        status: 200,
        content_type: Some("x".into()),
        body: b"ok".to_vec(),
    };
    queue.complete("d1", stored.clone());
    let entry = queue.get("d1").unwrap();
    assert_eq!(entry.state, State::Done(stored));
    assert!(entry.body.is_empty());
    assert!(queue.held().is_empty());
}

#[test]
fn completed_entries_make_room_oldest_first() {
    let mut queue = Queue::default();
    for index in 0..MAX_ENTRIES {
        assert!(queue.insert(format!("d{index}"), entry(&format!("p{index}"), 1, done())));
    }
    assert!(queue.insert("new".into(), entry("pn", 1, State::Pending(Vec::new()))));
    assert!(queue.get("d0").is_none());
    assert!(queue.get("d1").is_some());
    assert!(queue.get("new").is_some());
}

#[test]
fn a_held_push_is_never_evicted_for_another() {
    let mut queue = Queue::default();
    for index in 0..MAX_ENTRIES {
        assert!(queue.insert(
            format!("d{index}"),
            entry(&format!("p{index}"), 1, State::Pending(Vec::new()))
        ));
    }
    assert!(!queue.insert("new".into(), entry("pn", 1, State::Pending(Vec::new()))));
    assert_eq!(queue.held().len(), MAX_ENTRIES);
}

#[test]
fn the_byte_budget_is_kept() {
    let mut queue = Queue::default();
    assert!(!queue.insert(
        "big".into(),
        entry("p", MAX_BYTES + 1, State::Pending(Vec::new()))
    ));
    assert!(queue.insert("half".into(), entry("p1", MAX_BYTES / 2 + 1, done())));
    assert!(queue.insert(
        "other".into(),
        entry("p2", MAX_BYTES / 2 + 1, State::Pending(Vec::new()))
    ));
    assert!(queue.get("half").is_none());
}

#[test]
fn a_claimed_push_holds_its_place_until_settled() {
    let mut queue = Queue::default();
    let id = remote().id;
    assert!(matches!(queue.claim(&id, "p", 10), Claim::Claimed));
    assert!(matches!(queue.claim(&id, "p", 10), Claim::Busy));
    for index in 0..MAX_ENTRIES - 1 {
        assert!(queue.insert(
            format!("d{index}"),
            entry(&format!("p{index}"), 1, State::Pending(Vec::new()))
        ));
    }
    // The claim's place is not given to another push.
    assert!(!queue.insert("late".into(), entry("pl", 1, State::Pending(Vec::new()))));
    assert!(matches!(queue.claim(&id, "q", 10), Claim::Full));
    assert!(queue.settle(&id, "p", Some(("dp".into(), entry("p", 1, done())))));
    match queue.claim(&id, "p", 10) {
        Claim::Found(digest, _, State::Done(_)) => assert_eq!(digest, "dp"),
        other => panic!("{other:?}"),
    }
    assert!(queue.settle(&id, "unclaimed", None));
}

#[test]
fn a_send_that_never_left_holds_the_push_again() {
    let mut queue = Queue::default();
    queue.insert(
        "d1".into(),
        entry("p1", 4, State::Pending(b"held".to_vec())),
    );
    let begun = queue.begin("d1").unwrap();
    assert_eq!(begun.body.len(), 4);
    assert!(queue.begin("d1").is_none());
    assert!(queue.held().is_empty());
    queue.hold_again("d1");
    assert_eq!(
        queue.get("d1").unwrap().state,
        State::Pending(b"held".to_vec())
    );
    assert!(queue.begin("d1").is_some());
    queue.complete(
        "d1",
        Stored {
            status: 200,
            content_type: None,
            body: Vec::new(),
        },
    );
    queue.hold_again("d1");
    assert!(matches!(queue.get("d1").unwrap().state, State::Done(_)));
}
