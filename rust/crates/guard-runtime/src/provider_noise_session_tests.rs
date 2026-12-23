use super::*;

const SHIELD: &str = "provider.exampleshield";

fn session(tag: u32) -> String {
    format!("{tag:032x}")
}

#[test]
fn only_a_relay_minted_id_opens_a_session() {
    assert!(NoiseCall::open(None).is_none());
    let bad = ["", "abc", "A", "g", "00"].map(|seed| match seed.len() {
        1 => seed.repeat(32),
        2 => seed.repeat(17),
        _ => seed.to_owned(),
    });
    for bad in &bad {
        assert!(NoiseCall::open(Some(bad)).is_none(), "{bad}");
    }
    assert!(NoiseCall::open(Some(&session(1))).is_some());
}

#[test]
fn a_call_writes_its_last_pass_once() {
    let id = session(0x5e55_0001);
    let call = NoiseCall::open(Some(&id)).unwrap();
    // Two passes over one call: each starts from the same counts.
    for _ in 0..2 {
        let mut ledger = call.ledger();
        ledger.restore_session(SHIELD, 1, false);
        call.keep(&ledger, [SHIELD]);
    }
    assert_eq!(session_noise(&id, SHIELD), ProviderNoise::default());
    call.commit();
    assert_eq!(
        session_noise(&id, SHIELD),
        ProviderNoise {
            reviews: 1,
            cap_noticed: false
        }
    );
    // The next call starts from what this one wrote.
    let next = NoiseCall::open(Some(&id)).unwrap();
    assert_eq!(next.ledger().caution_reviews(SHIELD), 1);
}

#[test]
fn a_last_pass_that_keeps_nothing_drops_an_earlier_pass() {
    let id = session(0x5e55_0003);
    let call = NoiseCall::open(Some(&id)).unwrap();
    let mut ledger = call.ledger();
    ledger.restore_session(SHIELD, 1, false);
    call.keep(&ledger, [SHIELD]);
    // The next pass returns before the provider floor keeps anything.
    call.reset();
    call.commit();
    assert_eq!(session_noise(&id, SHIELD), ProviderNoise::default());
}

#[test]
fn a_call_never_answered_with_its_review_writes_nothing() {
    // A deferred call, or a claim or spend re-resolve, drops its call without committing it.
    let id = session(0x5e55_0004);
    let call = NoiseCall::open(Some(&id)).unwrap();
    let mut ledger = call.ledger();
    ledger.restore_session(SHIELD, 1, false);
    call.keep(&ledger, [SHIELD]);
    drop(call);
    assert_eq!(session_noise(&id, SHIELD), ProviderNoise::default());
}

#[test]
fn a_call_that_kept_nothing_writes_nothing() {
    let id = session(0x5e55_0002);
    NoiseCall::open(Some(&id)).unwrap().commit();
    let held = SESSIONS
        .lock()
        .unwrap()
        .as_ref()
        .is_some_and(|sessions| sessions.noise.contains_key(&id));
    assert!(!held);
}

#[test]
fn the_least_recently_written_session_is_dropped_first() {
    let mut sessions = Sessions::default();
    let noise = |reviews| {
        SessionNoise::from([(
            SHIELD.to_owned(),
            ProviderNoise {
                reviews,
                cap_noticed: false,
            },
        )])
    };
    for tag in 0..MAX_SESSIONS as u32 {
        sessions.write(&session(tag), noise(1));
    }
    // Writing the oldest again keeps it; the next new session drops the second oldest.
    sessions.write(&session(0), noise(2));
    sessions.write(&session(MAX_SESSIONS as u32), noise(1));
    assert_eq!(sessions.noise.len(), MAX_SESSIONS);
    assert!(sessions.noise.contains_key(&session(0)));
    assert!(!sessions.noise.contains_key(&session(1)));
}
