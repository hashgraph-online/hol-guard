//! The relay honors a browser call its harness's hook allowed on the user's approval
//! (`relay_approved_call.rs`).

use guard_contracts::McpToolPolicyObservationV1;
use serde_json::Value;

use super::super::*;
use super::hook_approved_call;
use crate::hook_direct::saved_decision::review_request::browser::as_hook_filed;
use crate::mcp_tool_policy_grants::normalized_browser_intent;

fn subject(harness: &str, session: Option<&str>) -> McpToolPolicySubjectV1 {
    let mut subject = super::super::tests::subject();
    subject.harness = harness.to_owned();
    subject.noise_session = session.map(str::to_owned);
    subject
}

/// Records the hook's approval of the fixture's call made through `harness`.
fn approve(home: &Path, harness: &str, subject: &McpToolPolicySubjectV1) {
    crate::relay_approved_call::seed_resident_key(home);
    let intent = normalized_browser_intent(&subject.artifact, &subject.arguments)
        .expect("normalizes")
        .expect("browser intent");
    let hooked = as_hook_filed(&filed_intent(&intent).expect("filed"), harness).expect("hook form");
    let text = |key: &str| hooked[key].as_str().expect("named").to_owned();
    let call = crate::relay_session_handoff::call_digest(
        harness,
        &text("mcp_server_identity_hash"),
        &text("mcp_tool_name"),
        &arguments_map(&subject.arguments),
    )
    .expect("call digest");
    crate::relay_approved_call::Approved {
        guard_home: home.to_path_buf(),
        call_digest: call,
        server_identity_hash: text("mcp_server_identity_hash"),
    }
    .record();
}

/// Whether the relay finds the hook's approval for `subject`, answering each need from `home`.
fn approved(subject: &McpToolPolicySubjectV1, home: &Path) -> bool {
    let intent = normalized_browser_intent(&subject.artifact, &subject.arguments)
        .expect("normalizes")
        .expect("browser intent");
    let mut observed = Vec::new();
    for _ in 0..4 {
        let ctx = Ctx {
            observations: &observed,
            lookup: None,
            memo: None,
            catalog: None,
            provider_store: None,
            page_url: None,
            page_script_hashes: &[],
        };
        match hook_approved_call(&ctx, subject, Some(&intent)) {
            Ok(approved) => return approved,
            Err(Stop::Need(need)) => {
                assert!(crate::relay_approved_call::is_need(&need), "{need}");
                let result = crate::relay_approved_call::answer(Some(home), &need).unwrap();
                observed.push(McpToolPolicyObservationV1 { need, result });
            }
            Err(_) => panic!("expected an answer or the approved-call need"),
        }
    }
    panic!("the flow kept asking");
}

#[test]
fn a_relay_honors_the_call_its_hook_approved_once() {
    let home = tempfile::tempdir().expect("home");
    let owner = subject("codex", Some(&"a".repeat(32)));
    assert!(!approved(&owner, home.path()), "no approval, no allow");
    approve(home.path(), "codex", &owner);
    assert!(approved(&owner, home.path()));
    assert!(
        !approved(&owner, home.path()),
        "a repeat of the call needs a new approval"
    );
    approve(home.path(), "codex", &owner);
    let other = subject("codex", Some(&"b".repeat(32)));
    assert!(
        approved(&other, home.path()),
        "the next relay to ask spends it"
    );
    assert!(
        !approved(&owner, home.path()),
        "a spent approval reaches no other relay"
    );
}

#[test]
fn an_approval_never_reaches_another_call_or_harness_or_an_unrelayed_call() {
    let home = tempfile::tempdir().expect("home");
    let relay = subject("codex", Some(&"a".repeat(32)));
    approve(home.path(), "codex", &relay);
    let mut changed = relay.clone();
    let McpToolArgumentsV1::Mapping { entries } = &mut changed.arguments else {
        panic!("mapping arguments");
    };
    entries.push(("element_note".to_owned(), Value::from("a different button")));
    assert!(!approved(&changed, home.path()), "changed arguments");
    assert!(
        !approved(&subject("cursor", Some(&"c".repeat(32))), home.path()),
        "another harness"
    );
    let unrelayed = subject("codex", None);
    assert!(!approved(&unrelayed, home.path()), "no relay session");
}
