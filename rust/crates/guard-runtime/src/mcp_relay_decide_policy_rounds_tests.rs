//! How many rounds one relayed browser call takes before its pass settles.

use guard_contracts::{
    BrowserMcpArtifactV1, McpToolArgumentsV1, McpToolPolicyObservationV1, McpToolPolicySubjectV1,
};
use serde_json::{json, Map, Value};

use crate::mcp_tool_policy_flow::{evaluate_pass, Ctx, Pass, Phase, Stop};

fn navigate(session: Option<&str>) -> McpToolPolicySubjectV1 {
    let metadata = json!({
        "server_name": "playwright",
        "mcp_server_identity": {"identity_hash": "server-identity-example"},
        "mcp_tool_identity": {"schema_hash": "schema-text-example"},
    });
    let arguments: Map<String, Value> =
        json!({"url": "https://docs.example.test/guide/getting-started"})
            .as_object()
            .cloned()
            .unwrap();
    McpToolPolicySubjectV1 {
        config: Map::new(),
        workspace: None,
        artifact: BrowserMcpArtifactV1 {
            name: "playwright".to_owned(),
            command: Some("browser_navigate".to_owned()),
            metadata: metadata.as_object().cloned().unwrap(),
        },
        artifact_type: "mcp_tool".to_owned(),
        artifact_id: "codex:project:playwright:browser_navigate".to_owned(),
        harness: "codex".to_owned(),
        publisher: None,
        artifact_hash: "exact-hash".to_owned(),
        arguments: McpToolArgumentsV1::Mapping {
            entries: arguments.into_iter().collect(),
        },
        extension: None,
        noise_session: session.map(str::to_owned),
    }
}

/// Rounds until the pass settles when every saved lookup misses and the driver ledger knows the
/// driver, so every site-grant selector is tried.
fn rounds(subject: &McpToolPolicySubjectV1) -> usize {
    let home = tempfile::tempdir().expect("home");
    settle(subject, home.path()).0
}

/// The rounds and the final action of `subject`'s pass, answering every need from `home`.
fn settle(
    subject: &McpToolPolicySubjectV1,
    home: &std::path::Path,
) -> (usize, guard_command::effect_decision::GuardAction) {
    settle_with_deny(subject, home, None)
}

fn settle_with_deny(
    subject: &McpToolPolicySubjectV1,
    home: &std::path::Path,
    deny_selector: Option<&str>,
) -> (usize, guard_command::effect_decision::GuardAction) {
    let mut observations: Vec<McpToolPolicyObservationV1> = Vec::new();
    for round in 1..=2 * super::MAX_POLICY_ROUNDS {
        let ctx = Ctx {
            observations: &observations,
            lookup: None,
            memo: None,
            catalog: None,
            provider_store: None,
            page_url: None,
            page_script_hashes: &[],
        };
        match evaluate_pass(&ctx, subject, Phase::Initial, false) {
            Ok(Pass::Final(decision)) => return (round, decision.action),
            Ok(Pass::Claimed { .. }) => panic!("nothing was claimed"),
            Err(Stop::Fail(code)) => panic!("the pass failed: {code}"),
            Err(Stop::Need(need)) => {
                // No command extension covers the tool, so its decision is empty.
                let none = (need["kind"] == "extension_decision").then_some(Value::Null);
                let deny = (need["kind"] == "grant_lookup"
                    && deny_selector.is_some()
                    && need["selector"].as_str() == deny_selector)
                    .then_some(json!({"decision":{"action":"block","source":"approval-gate"}}));
                let result = deny
                    .or(none)
                    .or_else(|| crate::browser_grant_scope::answer(None, Some(home), &need))
                    .or_else(|| crate::browser_agent_site_grants::answer(None, Some(home), &need))
                    .or_else(|| crate::relay_session_handoff::answer(Some(home), &need))
                    .or_else(|| crate::relay_approved_call::answer(Some(home), &need))
                    .map(Ok)
                    .unwrap_or_else(|| super::empty_store_answer(&need))
                    .unwrap_or_else(|_| panic!("no answer for {need}"));
                observations.push(McpToolPolicyObservationV1 { need, result });
            }
        }
    }
    panic!("the pass never settled");
}

#[test]
fn a_browser_call_in_a_session_settles_within_the_round_bound() {
    let without = rounds(&navigate(None));
    let within = rounds(&navigate(Some(&"a".repeat(32))));
    eprintln!("rounds without a session {without}, within one {within}");
    // The session-site grants to read and to act are two more lookups, the hook identity's are two
    // more again, the hook's session handoff is one more, and the hook's approval of the call is
    // one more; the call still settles within the bound.
    assert_eq!(within, without + 6);
    assert!(within <= super::MAX_POLICY_ROUNDS);
}

#[test]
fn a_relayed_call_the_hook_approved_is_allowed_once() {
    use guard_command::effect_decision::GuardAction;
    let home = tempfile::tempdir().expect("home");
    let subject = navigate(Some(&"a".repeat(32)));
    let (_, reviewed) = settle(&subject, home.path());
    assert!(
        matches!(
            reviewed,
            GuardAction::Review | GuardAction::RequireReapproval
        ),
        "{reviewed:?}"
    );
    let hooked = crate::hook_direct::saved_decision::review_request::browser::as_hook_filed_from(
        &crate::browser_grant_scope::filed_intent(
            &crate::mcp_tool_policy_grants::normalized_browser_intent(
                &subject.artifact,
                &subject.arguments,
            )
            .expect("normalizes")
            .expect("browser intent"),
        )
        .expect("filed"),
        &subject.harness,
        &subject.artifact,
    )
    .expect("hook form");
    let text = |key: &str| hooked[key].as_str().expect("named").to_owned();
    let arguments = crate::browser_grant_scope::arguments_map(&subject.arguments);
    let server = text("mcp_server_identity_hash");
    crate::relay_approved_call::seed_resident_key(home.path());
    crate::relay_approved_call::Approved {
        guard_home: home.path().to_path_buf(),
        call_digest: crate::relay_session_handoff::call_digest(
            &subject.harness,
            &server,
            &text("mcp_tool_name"),
            &arguments,
        )
        .expect("call digest"),
        server_identity_hash: server,
    }
    .record();
    assert_eq!(GuardAction::Allow, settle(&subject, home.path()).1);
    assert_eq!(
        reviewed,
        settle(&subject, home.path()).1,
        "a repeat of the call"
    );
    let other = navigate(Some(&"b".repeat(32)));
    assert_eq!(reviewed, settle(&other, home.path()).1, "another relay");
}

#[test]
fn a_site_opened_in_this_session_opens_again_without_a_review() {
    use guard_command::effect_decision::GuardAction;
    let home = tempfile::tempdir().expect("home");
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("random session");
    let subject = navigate(Some(&hex::encode(bytes)));
    let reviewed = settle(&subject, home.path()).1;
    assert_eq!(reviewed, GuardAction::Review);
    let intent = crate::mcp_tool_policy_grants::browser_intent(&subject).expect("normalizes");
    crate::browser_read_sites::OpenedSite::of(&subject, intent.as_ref())
        .expect("a navigation opens a site")
        .remember();
    assert_eq!(GuardAction::Allow, settle(&subject, home.path()).1);
    let other = navigate(Some(&"b".repeat(32)));
    assert_eq!(reviewed, settle(&other, home.path()).1, "another session");
}

/// The longest batch, every step to a site of its own, still reaches a decision.
#[test]
fn a_full_batch_to_as_many_sites_settles_within_the_round_bound() {
    let steps: Vec<Value> = (0..guard_command::browser_batch::MAX_PARTS)
        .map(|at| {
            let url = format!("https://docs.site-{at}.test/start");
            json!({"name": "navigate", "input": {"url": url}})
        })
        .collect();
    let mut subject = navigate(Some(&"a".repeat(32)));
    subject.artifact.name = "claude-in-chrome:browser_batch".to_owned();
    subject.artifact.command = Some("browser_batch".to_owned());
    subject.artifact_id = "codex:project:claude-in-chrome:browser_batch".to_owned();
    subject
        .artifact
        .metadata
        .insert("server_name".into(), json!("claude-in-chrome"));
    subject.arguments = McpToolArgumentsV1::Mapping {
        entries: [("actions".to_owned(), json!(steps))].into_iter().collect(),
    };
    let needed = rounds(&subject);
    assert!(needed > guard_command::browser_batch::MAX_PARTS, "{needed}");
    assert!(needed <= super::MAX_POLICY_ROUNDS, "{needed}");
}

#[test]
fn a_product_named_relay_still_obeys_a_saved_site_denial() {
    use guard_command::effect_decision::GuardAction;

    let home = tempfile::tempdir().expect("home");
    for server in ["claude-in-chrome", "claude_browser"] {
        let mut subject = navigate(None);
        subject.artifact.name = format!("{server}:navigate");
        subject.artifact.command = Some("navigate".to_owned());
        subject.artifact_id = format!("codex:project:{server}:navigate");
        subject
            .artifact
            .metadata
            .insert("server_name".into(), json!(server));
        subject.config = json!({
            "mode": "prompt", "security_level": "balanced", "default_action": "allow"
        })
        .as_object()
        .unwrap()
        .clone();
        assert_eq!(settle(&subject, home.path()).1, GuardAction::Review);
        let denies = crate::browser_site_deny::call_deny_selectors(
            None,
            Some("https://docs.example.test/guide/getting-started"),
        );
        assert!(!denies.is_empty());
        for selector in &denies {
            assert_eq!(
                settle_with_deny(&subject, home.path(), Some(selector)).1,
                GuardAction::Block,
            );
        }

        // Even a deliberate risk-policy allow cannot override a saved
        // denial of this destination, in the actual resident decision pass.
        subject
            .config
            .insert("risk_actions".into(), json!({"mcp_dangerous_tool":"allow"}));
        assert_eq!(settle(&subject, home.path()).1, GuardAction::Allow);
        for selector in &denies {
            assert_eq!(
                settle_with_deny(&subject, home.path(), Some(selector)).1,
                GuardAction::Block,
            );
        }
    }
}
