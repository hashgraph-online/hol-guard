use super::*;

fn reserve(
    home: &Path,
    id: &str,
    key: LaunchKey,
    effect: &str,
    grant: &str,
    handoff: &str,
) -> Result<(), Answer> {
    reserve_checked(home, id, key, effect, grant, handoff, |_, _| true)
}

pub(super) fn proposal(home: &Path, id: &str) -> (LaunchKey, String) {
    let mut state = load(home);
    let work = incoming::pending(
        serde_json::from_value(json!({
            "schema_version":guard_contracts::AGENT_NETWORK_WORK_SCHEMA_V1,
            "work_id":id,"mode":"run","capability_pack_digest":"1".repeat(64),
            "budget_units":12,"deadline_at":"2099-01-01T00:00:00Z",
            "cancellation_digest":"2".repeat(64)
        }))
        .unwrap(),
        Some(
            serde_json::from_value(json!({
                "network_id":"network","sender_key_id":"peer","epoch":1,"package_id":id,
                "scope_id":"scope","source_digest":"a".repeat(64)
            }))
            .unwrap(),
        ),
    );
    let key = serde_json::from_value(json!({
        "request_id":id,"epoch":"local-resident","fingerprint":"e".repeat(64)
    }))
    .unwrap();
    let effect = launch::effect(&work, &key).unwrap();
    state.work.push(work);
    save(home, &state).unwrap();
    (key, effect)
}

#[test]
fn a_definite_refusal_ends_only_its_reservation_without_reopening_approval() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let id = "peer-refused";
    let (key, effect) = proposal(home, id);
    let (other, _) = proposal(home, "peer-other");
    let commit = || {
        reserve(
            home,
            id,
            key.clone(),
            &effect,
            &"a".repeat(64),
            &"b".repeat(64),
        )
    };
    commit().unwrap();
    assert!(refused_before_start(home, id, &other).is_err());
    assert_eq!(load(home).work[0].state, "dispatching");
    let (_, view) = refused_before_start(home, id, &key).unwrap();
    assert_eq!(view["state"], "failed");
    let restored = load(home);
    assert_eq!(binding(&restored.work[0]).unwrap().0, &key);
    assert!(restored.work[0].executor.is_none());
    assert!(commit().is_err());
    assert!(refused_before_start(home, id, &key).is_err());
}

#[test]
fn lost_reply_and_cancellation_survive_reload() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let id = "peer-lost";
    let (key, effect) = proposal(home, id);
    let commit = || {
        reserve(
            home,
            id,
            key.clone(),
            &effect,
            &"a".repeat(64),
            &"b".repeat(64),
        )
    };
    commit().unwrap();
    assert!(recover(home, id, |_| Err((503, json!({})))).is_err());
    assert!(commit().is_err());
    let answer = recover(home, id, |actual| {
        assert_eq!(actual, &key);
        assert_eq!(update_work(home, id, "cancel", &json!({})).0, 202);
        Ok(LaunchReceipt {
            run_digest: "c".repeat(64),
            state: AgentState::Stopped,
        })
    })
    .unwrap();
    assert_eq!(answer.1["state"], "canceled");
    assert_eq!(answer, recover(home, id, |_| panic!()).unwrap());
    assert!(!answer.1.to_string().contains("local-resident"));
}

#[test]
fn canceled_or_reused_reservations_never_dispatch() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let (key, effect) = proposal(home, "peer-one");
    let (other, second) = proposal(home, "peer-two");
    let (grant, ticket) = ("a".repeat(64), "b".repeat(64));
    assert!(reserve(home, "peer-one", key.clone(), &second, &grant, &ticket).is_err());
    reserve(home, "peer-one", key.clone(), &effect, &grant, &ticket).unwrap();
    let second_with_first_key = launch::effect(&load(home).work[1], &key).unwrap();
    assert!(reserve(
        home,
        "peer-two",
        key,
        &second_with_first_key,
        &"d".repeat(64),
        &"f".repeat(64)
    )
    .is_err());
    assert!(reserve(
        home,
        "peer-two",
        other.clone(),
        &second,
        &grant,
        &"f".repeat(64)
    )
    .is_err());
    assert!(reserve(
        home,
        "peer-two",
        other.clone(),
        &second,
        &"d".repeat(64),
        &ticket
    )
    .is_err());
    assert_eq!(update_work(home, "peer-two", "cancel", &json!({})).0, 200);
    assert!(reserve(
        home,
        "peer-two",
        other,
        &second,
        &"d".repeat(64),
        &"f".repeat(64)
    )
    .is_err());
}
