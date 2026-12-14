//! Saved answers the relay reads (`mcp_relay_decide_saved.rs`): saved blocks,
//! the reuse diagnostic on a miss, rejected needs and a second read pass.

use super::*;

#[test]
fn a_saved_block_answers_the_lookups() {
    let (home, connection) = guard_home("block");
    decide(&connection, "artifact", "block", None, "approval-gate");
    let (policy, grant) = read(&home, &binding(), |saved| {
        let saved = saved.expect("saved rows");
        let policy = saved.answer(&policy_need(ARTIFACT, None)).unwrap();
        let grant = saved
            .answer(&json!({"kind": "grant_lookup", "harness": HARNESS, "selector": ARTIFACT}))
            .unwrap();
        (policy, grant)
    })
    .unwrap();
    assert_eq!(policy["decision"]["action"], "block");
    assert_eq!(policy["ignored_local_integrity"], false);
    assert!(policy.get("reuse_diagnostic").is_none());
    assert!(grant
        .as_object()
        .is_some_and(|fields| fields.len() == 1 && fields.contains_key("decision")));
}

#[test]
fn a_miss_carries_the_reuse_diagnostic() {
    let (home, connection) = guard_home("miss");
    decide(&connection, "artifact", "block", None, "approval-gate");
    let policy = read(&home, &binding(), |saved| {
        saved
            .expect("saved rows")
            .answer(&policy_need("codex:project:files:write", None))
            .unwrap()
    })
    .unwrap();
    assert_eq!(policy["decision"], Value::Null);
    assert_eq!(policy["ignored_local_integrity"], false);
    assert!(policy["reuse_diagnostic"]
        .as_object()
        .is_some_and(|diagnostic| diagnostic.contains_key("reason")));
}

#[test]
fn a_need_the_proxy_would_reject_fails() {
    let (home, connection) = guard_home("need");
    decide(&connection, "artifact", "block", None, "approval-gate");
    let mut need = policy_need(ARTIFACT, None);
    need.as_object_mut().unwrap().remove("publisher");
    let answer = read(&home, &binding(), |saved| {
        saved.expect("saved rows").answer(&need)
    });
    assert_eq!(answer.unwrap(), Err(POLICY_NEED));
}

/// An approved package call saves its allow and is decided again before the
/// daemon republishes: the rows were re-signed at the new generation, which
/// the second pass reads instead of the published one.
#[test]
fn a_second_pass_reads_rows_at_its_own_write_generation() {
    let (home, connection) = guard_home("own-write");
    decide(&connection, "artifact", "block", None, "approval-gate");
    let mut state = integrity_state();
    state.generation = Some(0);
    let published = serde_json::to_string(&state).unwrap();
    sync_state(&connection, "policy_integrity", &published);
    let mut stale = binding();
    stale.policy_integrity_state = Some(state);
    let reader = store::open(&home).unwrap().expect("store");
    let mut saved = store::saved(&reader, &stale, home.to_str().unwrap(), HARNESS)
        .unwrap()
        .expect("saved rows");
    let before = saved.answer(&policy_need(ARTIFACT, None));
    assert!(!matches!(&before, Ok(answer) if !answer["decision"].is_null()));
    saved.read_after_own_write(1);
    let after = saved.answer(&policy_need(ARTIFACT, None)).unwrap();
    assert_eq!(after["decision"]["action"], "block");
    // A published generation already past the write is kept.
    saved.read_after_own_write(0);
    assert_eq!(saved.integrity_state["generation"], 1);
}
