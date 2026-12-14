//! BP-T127: a browser call the hook decides gets the same provider floor as a relayed call.

use super::*;
use crate::mcp_tool_policy_provider::hook::{
    count_shown, held_signals, session_id, with_floor, HookCall,
};
use guard_contracts::{
    PreToolActionTypeV1, PreToolActionV1, PreToolOperationV1, PreToolResultV1,
    PRE_TOOL_ACTION_V1_SCHEMA,
};
use serde_json::{json, Value};

fn result(minimum_action: &str, reason_code: &str) -> PreToolResultV1 {
    PreToolResultV1 {
        schema: "guard-pre-tool-result.v1".into(),
        version: 1,
        authority: "rust".into(),
        action: PreToolActionV1 {
            schema: PRE_TOOL_ACTION_V1_SCHEMA.into(),
            version: 1,
            harness: "claude-code".into(),
            event: "PreToolUse".into(),
            action_type: PreToolActionTypeV1::McpTool,
            operation: PreToolOperationV1::Call,
            bounded: true,
            sensitive_target: false,
        },
        decision: if minimum_action == "allow" {
            "allow"
        } else {
            "deny"
        }
        .into(),
        policy_action: minimum_action.into(),
        minimum_action: minimum_action.into(),
        reason_code: reason_code.into(),
        reason: "Guard's own reason.".into(),
        explicitly_benign: minimum_action == "allow",
        command_extensions: None,
        prompt_risk_classes: Vec::new(),
    }
}

/// The routine browser call the hook lifted to an allow (BP-T163).
fn lifted() -> PreToolResultV1 {
    result("allow", "native_browser_routine")
}

fn hooked(
    connection: &Connection,
    session: Option<&str>,
    managed: Option<&ManagedProviderSettings>,
    result: PreToolResultV1,
) -> PreToolResultV1 {
    hooked_call(connection, session, None, managed, result)
}

fn hooked_call(
    connection: &Connection,
    session: Option<&str>,
    call_id: Option<&str>,
    managed: Option<&ManagedProviderSettings>,
    result: PreToolResultV1,
) -> PreToolResultV1 {
    // A verified provider, whose `caution` reviews (BP-T127).
    let mut shield = provider();
    shield.verified = true;
    let providers = [shield];
    let call = HookCall {
        connection,
        providers: &providers,
        managed,
        origin: SITE,
        session: session.map(str::to_owned),
        call_id: call_id.map(str::to_owned),
        now_ms: NOW,
    };
    with_floor(&call, result)
}

fn on(connection: &Connection, session: Option<&str>, result: PreToolResultV1) -> PreToolResultV1 {
    hooked(
        connection,
        session,
        Some(&ManagedProviderSettings::none()),
        result,
    )
}

#[test]
fn a_flagged_site_reviews_a_lifted_hook_call_and_an_enforced_block_blocks_it() {
    let connection = connected(V::Danger);
    let reviewed = on(&connection, None, lifted());
    assert_eq!(reviewed.minimum_action, "review");
    assert_eq!(reviewed.policy_action, "review");
    assert_eq!(reviewed.decision, "deny");
    assert!(!reviewed.explicitly_benign);
    assert_eq!(reviewed.reason_code, PROVIDER_REVIEW_SOURCE);
    enforce(&connection);
    let blocked = on(&connection, None, lifted());
    assert_eq!(blocked.minimum_action, "block");
    assert_eq!(blocked.policy_action, "block");
    assert_eq!(blocked.reason_code, PROVIDER_BLOCK_SOURCE);
}

#[test]
fn provider_answers_never_loosen_or_rename_what_guard_holds() {
    for verdict in [V::Ok, V::Unknown] {
        let connection = connected(verdict);
        let kept = on(&connection, None, lifted());
        assert_eq!(kept, lifted(), "{verdict:?}");
    }
    let connection = connected(V::Danger);
    // Guard's own review keeps its reason, and a block is not asked about.
    let review = result("review", "native_mcp_tool_review");
    assert_eq!(on(&connection, None, review.clone()), review);
    enforce(&connection);
    let block = result("block", "native_test_block");
    assert_eq!(on(&connection, None, block.clone()), block);
    // A submitted prompt is not a browser call.
    let mut prompt = lifted();
    prompt.action.event = "UserPromptSubmit".into();
    assert_eq!(on(&connection, None, prompt.clone()), prompt);
}

#[test]
fn unreadable_managed_settings_review_a_site_a_provider_could_answer() {
    let connection = connected(V::Ok);
    let reviewed = hooked(&connection, None, None, lifted());
    assert_eq!(reviewed.minimum_action, "review");
    assert_eq!(reviewed.reason_code, PROVIDER_MANAGED_UNKNOWN_SOURCE);
}

#[test]
fn a_hook_session_stops_asking_about_caution_at_the_cap() {
    let connection = connected(V::Caution);
    let payload = json!({"session_id": "c0ffee00-0000-4000-8000-0000000000a1"});
    let session = session_id("claude-code", &payload);
    let cap = guard_contracts::PROVIDER_CAUTION_REVIEWS_PER_SESSION;
    for _ in 0..cap {
        let reviewed = on(&connection, session.as_deref(), lifted());
        assert_eq!(reviewed.reason_code, PROVIDER_REVIEW_SOURCE);
        count_shown(session.as_deref(), None, Some(PROVIDER_REVIEW_SOURCE));
    }
    assert_eq!(on(&connection, session.as_deref(), lifted()), lifted());
    // Another session, and a call that names none, still ask.
    let other = session_id(
        "claude-code",
        &json!({"session_id": "c0ffee00-0000-4000-8000-0000000000a2"}),
    );
    assert_eq!(
        on(&connection, other.as_deref(), lifted()).minimum_action,
        "review"
    );
    assert_eq!(on(&connection, None, lifted()).minimum_action, "review");
}

#[test]
fn a_review_the_hook_never_shows_does_not_use_up_the_cap() {
    let connection = connected(V::Caution);
    let session = session_id(
        "claude-code",
        &json!({"session_id": "c0ffee00-0000-4000-8000-0000000000b1"}),
    );
    let cap = guard_contracts::PROVIDER_CAUTION_REVIEWS_PER_SESSION;
    // Reviews a saved decision answered, or an approval request re-evaluated, are never shown.
    for _ in 0..cap + 2 {
        let reviewed = on(&connection, session.as_deref(), lifted());
        assert_eq!(reviewed.reason_code, PROVIDER_REVIEW_SOURCE);
    }
    // A later evaluation that raises nothing drops the count an earlier one held.
    on(
        &connection,
        session.as_deref(),
        result("block", "native_test_block"),
    );
    shown(&session);
    let next = on(&connection, session.as_deref(), lifted());
    assert_eq!(next.reason_code, PROVIDER_REVIEW_SOURCE);
    // A queued review of another kind commits nothing.
    count_shown(session.as_deref(), None, Some("native_mcp_tool_review"));
    // Each shown review counts once.
    shown(&session);
    shown(&session);
    for _ in 1..cap {
        assert_eq!(
            on(&connection, session.as_deref(), lifted()).minimum_action,
            "review"
        );
        shown(&session);
    }
    assert_eq!(on(&connection, session.as_deref(), lifted()), lifted());
}

fn shown(session: &Option<String>) {
    count_shown(session.as_deref(), None, Some(PROVIDER_REVIEW_SOURCE));
}

#[test]
fn a_review_the_daemon_queues_after_a_direct_defer_counts() {
    let mut connection = connected(V::Caution);
    let session = session_id(
        "claude-code",
        &json!({"session_id": "c0ffee00-0000-4000-8000-0000000000c1"}),
    );
    let other = session_id(
        "claude-code",
        &json!({"session_id": "c0ffee00-0000-4000-8000-0000000000c2"}),
    );
    let cap = guard_contracts::PROVIDER_CAUTION_REVIEWS_PER_SESSION;
    for _ in 0..cap {
        // The daemon evaluates the call on one thread and queues its review on another.
        let evaluated = session.clone();
        let (returned, reviewed) = std::thread::spawn(move || {
            let reviewed = on(&connection, evaluated.as_deref(), lifted());
            (connection, reviewed)
        })
        .join()
        .expect("evaluation thread");
        connection = returned;
        assert_eq!(reviewed.reason_code, PROVIDER_REVIEW_SOURCE);
        // Another session's evaluation in between keeps this session's count.
        on(&connection, other.as_deref(), lifted());
        shown(&session);
    }
    assert_eq!(on(&connection, session.as_deref(), lifted()), lifted());
    assert_eq!(
        on(&connection, other.as_deref(), lifted()).minimum_action,
        "review"
    );
}

#[test]
fn parallel_calls_in_one_session_keep_their_own_counts() {
    let connection = connected(V::Caution);
    let session = session_id(
        "claude-code",
        &json!({"session_id": "c0ffee00-0000-4000-8000-0000000000e1"}),
    );
    let on_call = |call: &str| {
        hooked_call(
            &connection,
            session.as_deref(),
            Some(call),
            Some(&ManagedProviderSettings::none()),
            lifted(),
        )
    };
    let cap = guard_contracts::PROVIDER_CAUTION_REVIEWS_PER_SESSION;
    // Calls overlap: each is evaluated before any review is shown, and each shown review counts.
    let calls: Vec<String> = (0..cap)
        .map(|index| format!("toolu_fixture_{index}"))
        .collect();
    for call in &calls {
        assert_eq!(on_call(call).reason_code, PROVIDER_REVIEW_SOURCE);
    }
    for call in &calls {
        count_shown(session.as_deref(), Some(call), Some(PROVIDER_REVIEW_SOURCE));
    }
    assert_eq!(on_call("toolu_fixture_next"), lifted());
}

#[test]
fn a_held_provider_review_names_its_provider_until_it_is_shown() {
    let connection = connected(V::Caution);
    let session = session_id(
        "claude-code",
        &json!({"session_id": "c0ffee00-0000-4000-8000-0000000000f1"}),
    );
    let call = Some("toolu_fixture_signals");
    assert!(held_signals(session.as_deref(), call).is_empty());
    let reviewed = hooked_call(
        &connection,
        session.as_deref(),
        call,
        Some(&ManagedProviderSettings::none()),
        lifted(),
    );
    assert_eq!(reviewed.reason_code, PROVIDER_REVIEW_SOURCE);
    // The queued row reads the provider that raised the review, as a relayed row names it.
    let expected = vec![format!("{PROVIDER_REVIEW_SOURCE}:{}", provider().id)];
    assert_eq!(held_signals(session.as_deref(), call), expected);
    assert_eq!(held_signals(session.as_deref(), call), expected);
    // Another call in the session holds nothing, and showing the review releases it.
    assert!(held_signals(session.as_deref(), Some("toolu_fixture_other")).is_empty());
    count_shown(session.as_deref(), call, Some(PROVIDER_REVIEW_SOURCE));
    assert!(held_signals(session.as_deref(), call).is_empty());
}

#[test]
fn a_hook_session_never_caps_danger() {
    let connection = connected(V::Danger);
    let session = session_id(
        "codex",
        &json!({"session_id": "c0ffee00-0000-4000-8000-0000000000d1"}),
    );
    for _ in 0..guard_contracts::PROVIDER_CAUTION_REVIEWS_PER_SESSION + 2 {
        assert_eq!(
            on(&connection, session.as_deref(), lifted()).reason_code,
            PROVIDER_REVIEW_SOURCE
        );
    }
}

#[test]
fn the_session_id_is_the_harness_session_hashed() {
    let id = |harness: &str, payload: Value| session_id(harness, &payload);
    let claude = id("claude-code", json!({"session_id": "s-1"})).unwrap();
    assert!(crate::provider_noise_session::valid_session(&claude));
    // Cursor names its session `conversation_id`.
    assert!(id("cursor", json!({"conversation_id": "s-1"})).is_some());
    // The same session id on another harness is another session.
    assert_ne!(id("codex", json!({"session_id": "s-1"})).unwrap(), claude);
    for payload in [
        json!({}),
        json!({"session_id": "  "}),
        json!({"session_id": 7}),
    ] {
        assert_eq!(id("claude-code", payload.clone()), None, "{payload}");
    }
}
