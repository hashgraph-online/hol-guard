//! The tool policy pass of one relay decision, with its saved lookups read
//! from the store as the proxy reads them.

use super::provider;
use super::store;
use super::POLICY_NEED;
use crate::browser_live::grant_uses::Use;
use crate::mcp_tool_policy_decision::Decision;
use crate::mcp_tool_policy_flow::{evaluate_pass, Ctx, Pass, PassMemo, Phase, Stop};
use crate::provider_noise_session::NoiseCall;
use guard_command::effect_decision::GuardAction;
use guard_contracts::McpToolPolicyObservationV1;
use rusqlite::Connection;
use serde_json::{json, Value};

/// Saved lookups one decision may name before it is left to the proxy. Each round answers one
/// lookup, and a browser call alone can name one per site-deny selector, the driver scope, one per
/// site-grant target (the session-site target comes first, BP-T065), the three MCP grant
/// selectors, and then the policy, provider and claim lookups. A batch names the site-deny
/// selectors of every site its parts open. The bound leaves room for all of them, so it only stops
/// a pass that never settles.
const MAX_POLICY_ROUNDS: usize =
    32 + guard_command::browser_batch::MAX_PARTS * crate::browser_site_deny::DENY_TARGETS.len();
const POLICY_FAILED: &str = "mcp_relay_policy_failed";

/// What the relay knows of the browser one call drives.
#[derive(Clone, Copy, Default)]
pub(super) struct Browser<'a> {
    /// How the call stands when it types saved secrets.
    pub(super) fill: Option<&'a crate::browser_fill::Fill>,
    /// Guard's protocol relay covers the browser.
    pub(super) relayed: bool,
    /// An ordinary step in a throw-away browser, on a confirmed page.
    pub(super) clean: bool,
}

/// Run the tool policy, answering each saved lookup it names from the store:
/// the saved rows when there are any, the empty store's answer otherwise.
/// Each round replays the pass over the same subject, so the parts no
/// observation steers are evaluated once for the call.
///
/// A provider lookup is read from the connection rather than from the saved
/// rows: a store that holds no saved policy at all can still hold the
/// provider grants and the catalogue hash a reviewed provider action is
/// steered by.
///
/// The decision comes back with the call's provider noise session holding
/// what its last pass kept (`provider_noise_session.rs`). Nothing is written
/// here: only the decide path writes it, once the call is answered with a
/// review.
/// A session handoff the hook recorded for the call is the one exception:
/// asking for it claims it for this relay (`relay_session_handoff.rs`), and so does allowing the
/// call.
///
/// Guard's own approval center is looked for on the ports of the call's Guard
/// home. The resident is started without one, so it would otherwise read the
/// default home of the user it runs as.
pub(super) fn run_policy(
    subject: &guard_contracts::McpToolPolicySubjectV1,
    saved: Option<&store::Saved<'_>>,
    connection: Option<&Connection>,
    catalog: &crate::contributed_mcp_decision_op::Catalog<'_>,
    page_url: Option<&str>,
    page_script_hashes: &[String],
    browser: Browser<'_>,
) -> Result<(Decision, Option<NoiseCall>, Option<Use>), &'static str> {
    let _guard_home =
        guard_command::browser_guard_origin::scope_call_guard_home(Some(catalog.guard_home));
    let mut observations: Vec<McpToolPolicyObservationV1> = Vec::new();
    let call =
        crate::browser_leak::relay::Relayed::of_subject(catalog.guard_home, subject, page_url);
    let clean = browser.clean && call.as_ref().is_some_and(|call| call.in_a_clean_session());
    let requested = call
        .as_ref()
        .is_some_and(|call| call.is_on_a_requested_site());
    let memo = PassMemo::with_catalog(subject, catalog)
        .with_fill(browser.fill)
        .with_relayed(browser.relayed)
        .with_clean(clean)
        .with_leaving(call.and_then(|call| {
            call.reason(|key| saved.is_some_and(|saved| saved.lets_leave(&subject.harness, key)))
        }));
    for _ in 0..MAX_POLICY_ROUNDS {
        memo.reset_noise();
        let ctx = Ctx {
            observations: &observations,
            lookup: None,
            memo: Some(&memo),
            catalog: Some(catalog),
            provider_store: connection,
            page_url,
            page_script_hashes,
        };
        let pass = evaluate_pass(&ctx, subject, Phase::Initial, false);
        match pass {
            // Another call of the session may have read something private since the first look.
            Ok(Pass::Final(decision))
                if memo.clean_for(subject)
                    && decision.summary == crate::mcp_tool_policy_flow::CLEAN
                    && !still_clean(catalog.guard_home, subject, page_url) =>
            {
                memo.end_clean();
            }
            Ok(Pass::Final(mut decision)) => {
                // Said on a card, never a reason to skip one (SBP D6). A leak's own reason stays as
                // it is: its approval is found by those words.
                if requested
                    && decision.action == GuardAction::Review
                    && decision.source != crate::browser_leak::REASON_CODE
                {
                    decision
                        .summary
                        .push_str(crate::browser_leak_key::REQUESTED_SITE);
                }
                let used = used_grants(catalog.guard_home, &decision, &observations);
                let home = std::path::Path::new(catalog.guard_home);
                if matches!(decision.action, GuardAction::Allow | GuardAction::Warn)
                    && !catalog.guard_home.is_empty()
                {
                    crate::browser_grant_scope::pair_allowed(home, subject);
                }
                return Ok((*decision, memo.into_noise(), used));
            }
            Ok(Pass::Claimed { .. }) | Err(Stop::Fail(_)) => return Err(POLICY_FAILED),
            Err(Stop::Need(need)) => {
                let scope =
                    crate::browser_grant_scope::answer(connection, None, &need).or_else(|| {
                        let home = Some(std::path::Path::new(catalog.guard_home))
                            .filter(|home| !home.as_os_str().is_empty());
                        crate::browser_agent_site_grants::answer(connection, home, &need)
                            .or_else(|| crate::relay_session_handoff::answer(home, &need))
                            .or_else(|| crate::relay_approved_call::answer(home, &need))
                    });
                let result = match scope
                    .map(Ok)
                    .or_else(|| provider::answer(connection, &need))
                {
                    Some(answer) => answer?,
                    None => match saved {
                        Some(saved) => saved.answer(&need)?,
                        None => empty_store_answer(&need)?,
                    },
                };
                observations.push(McpToolPolicyObservationV1 { need, result });
            }
        }
    }
    Err(POLICY_NEED)
}

fn still_clean(
    guard_home: &str,
    subject: &guard_contracts::McpToolPolicySubjectV1,
    page_url: Option<&str>,
) -> bool {
    crate::browser_leak::relay::Relayed::of_subject(guard_home, subject, page_url)
        .is_some_and(|call| call.in_a_clean_session())
}

/// The saved grants that allowed the call, which `settle` records once it is let through, so the
/// Browser area can say when each was last used.
fn used_grants(
    guard_home: &str,
    decision: &Decision,
    seen: &[McpToolPolicyObservationV1],
) -> Option<Use> {
    if decision.action != GuardAction::Allow || decision.source != "temporary-mcp-grant" {
        return None;
    }
    let mut used: Option<Use> = None;
    for observation in seen {
        let row = &observation.result["decision"];
        let text = |key| row.get(key).and_then(Value::as_str);
        if observation.need["kind"] != "grant_lookup"
            || text("action") != Some("allow")
            || text("source") != Some(crate::browser_routes::GRANT_SOURCE)
        {
            continue;
        }
        if let (Some(harness), Some(selector)) = (text("harness"), text("artifact_id")) {
            used.get_or_insert_with(|| Use::new(guard_home, harness))
                .selectors
                .push(selector.to_owned());
        }
    }
    used
}

/// What the proxy observes for a saved lookup against a store with no saved
/// policy rows and no one-shot approvals. Any other effect defers.
pub(super) fn empty_store_answer(need: &Value) -> Result<Value, &'static str> {
    match need.get("kind").and_then(Value::as_str) {
        Some("grant_lookup") => Ok(json!({"decision": null})),
        Some("policy_lookup") => Ok(json!({
            "decision": null,
            "ignored_local_integrity": false,
            "reuse_diagnostic": {"reason": null},
        })),
        _ => Err(POLICY_NEED),
    }
}

#[cfg(test)]
#[path = "mcp_relay_decide_policy_rounds_tests.rs"]
mod rounds_tests;

#[cfg(test)]
mod tests {
    /// What the relay sends about the server behind a call.
    fn extension(home: &std::path::Path, tool: &str) -> guard_contracts::McpExtensionInputV1 {
        use serde_json::json;
        guard_contracts::McpExtensionInputV1 {
            store_path:home.join("guard.db").to_string_lossy().into_owned(),guard_home:home.to_string_lossy().into_owned(),
            harness:"codex".into(),tool_name:tool.into(),server:guard_contracts::LocalMcpServerMaterialV1::default(),
            connection_identity_hash:None,tool_authority_hash:None,launcher_path:None,launcher_home:None,local_unavailable:false,
            server_identity:json!({"package_name":"@modelcontextprotocol/server-filesystem","command":"npx","transport":"stdio",
                "package_source":"default","package_version":null,"env_keys":[]}).as_object().cloned(),
            artifact_transport:None,server_name:None,contributed_tool_name:Some(json!(tool)),
            layers:vec![],layers_unavailable:true,
        }
    }

    #[test]
    fn relay_policy_uses_the_captured_active_mcp_collection() {
        use crate::contributed_mcp_decision_op::Catalog;
        use guard_contracts::McpToolPolicySubjectV1;
        use serde_json::Value;
        let home =
            std::env::temp_dir().join(format!("hol-guard-mcp-relay-active-{}", std::process::id()));
        std::fs::create_dir_all(&home).unwrap();
        let home = home.canonicalize().unwrap();
        let controls = crate::contributed_mcp_catalog_test_support::controls(&home, false);
        let document: Value = serde_json::from_str(include_str!(
            "../../../../tests/fixtures/mcp_tool_policy/parity_vectors.json"
        ))
        .unwrap();
        let mut subject: McpToolPolicySubjectV1 =
            serde_json::from_value(document["subjects"]["r0"].clone()).unwrap();
        subject.extension = Some(extension(&home, "write_file"));
        let active = Catalog {
            guard_home: home.to_str().unwrap(),
            controls: Some(&controls),
        };
        let inactive = Catalog {
            guard_home: home.to_str().unwrap(),
            controls: None,
        };
        assert_eq!(
            super::run_policy(
                &subject,
                None,
                None,
                &active,
                None,
                &[],
                super::Browser::default()
            )
            .unwrap()
            .0
            .to_value()["action"],
            "block"
        );
        assert_ne!(
            super::run_policy(
                &subject,
                None,
                None,
                &inactive,
                None,
                &[],
                super::Browser::default()
            )
            .unwrap()
            .0
            .to_value()["action"],
            "block"
        );
    }
    #[test]
    fn a_page_on_the_approval_centers_port_is_judged_by_the_calls_guard_home() {
        use crate::contributed_mcp_decision_op::Catalog;
        use serde_json::{json, Value};
        let document: Value = serde_json::from_str(include_str!(
            "../../../../tests/fixtures/mcp_tool_policy/parity_vectors.json"
        ))
        .unwrap();
        let mut subject: guard_contracts::McpToolPolicySubjectV1 =
            serde_json::from_value(document["subjects"]["r0"].clone()).unwrap();
        subject.artifact = serde_json::from_value(json!({
            "name": "playwright:browser_navigate", "command": "browser_navigate",
            "metadata": {"server_name": "playwright",
                "mcp_tool_identity": {"tool_name": "browser_navigate"}},
        }))
        .unwrap();
        subject.arguments = guard_contracts::McpToolArgumentsV1::Mapping {
            entries: vec![("url".into(), json!("http://localhost:51234/approvals"))],
        };
        let action = |port: u16| {
            let home = tempfile::tempdir().unwrap();
            let state = json!({"port": port}).to_string();
            std::fs::write(home.path().join("daemon-state.json"), state).unwrap();
            let mut subject = subject.clone();
            subject.extension = Some(extension(home.path(), "browser_navigate"));
            let catalog = Catalog {
                guard_home: home.path().to_str().unwrap(),
                controls: None,
            };
            let decided = super::run_policy(
                &subject,
                None,
                None,
                &catalog,
                None,
                &[],
                super::Browser::default(),
            );
            decided.unwrap().0.to_value()["action"].clone()
        };
        assert_eq!(action(51234), "block");
        assert_ne!(action(51235), "block");
    }
}
