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
/// selectors, and then the policy, provider and claim lookups. The bound leaves room for all of
/// them, so it only stops a pass that never settles.
const MAX_POLICY_ROUNDS: usize = 32;
const POLICY_FAILED: &str = "mcp_relay_policy_failed";

/// What the relay knows of the browser one call drives.
#[derive(Clone, Copy, Default)]
pub(super) struct Browser<'a> {
    /// How the call stands when it types saved secrets.
    pub(super) fill: Option<&'a crate::browser_fill::Fill>,
    /// Guard's protocol relay covers the browser.
    pub(super) relayed: bool,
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
pub(super) fn run_policy(
    subject: &guard_contracts::McpToolPolicySubjectV1,
    saved: Option<&store::Saved<'_>>,
    connection: Option<&Connection>,
    catalog: &crate::contributed_mcp_decision_op::Catalog<'_>,
    page_url: Option<&str>,
    page_script_hashes: &[String],
    browser: Browser<'_>,
) -> Result<(Decision, Option<NoiseCall>, Option<Use>), &'static str> {
    let mut observations: Vec<McpToolPolicyObservationV1> = Vec::new();
    let memo = PassMemo::with_catalog(subject, catalog)
        .with_fill(browser.fill)
        .with_relayed(browser.relayed);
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
            Ok(Pass::Final(decision)) => {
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

    #[test]
    fn relay_policy_uses_the_captured_active_mcp_collection() {
        use crate::contributed_mcp_decision_op::Catalog;
        use guard_contracts::{
            LocalMcpServerMaterialV1, McpExtensionInputV1, McpToolPolicySubjectV1,
        };
        use serde_json::{json, Value};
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
        subject.extension = Some(McpExtensionInputV1 {
            store_path:home.join("guard.db").to_string_lossy().into_owned(),guard_home:home.to_string_lossy().into_owned(),
            harness:"codex".into(),tool_name:"write_file".into(),server:LocalMcpServerMaterialV1::default(),
            connection_identity_hash:None,tool_authority_hash:None,launcher_path:None,launcher_home:None,local_unavailable:false,
            server_identity:json!({"package_name":"@modelcontextprotocol/server-filesystem","command":"npx","transport":"stdio",
                "package_source":"default","package_version":null,"env_keys":[]}).as_object().cloned(),
            artifact_transport:None,server_name:None,contributed_tool_name:Some(json!("write_file")),
            layers:vec![],layers_unavailable:true,
        });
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
}
