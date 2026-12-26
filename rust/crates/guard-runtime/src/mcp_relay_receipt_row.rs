//! The silent inbox row a safe-alternative block adds after its receipt.

use guard_contracts::McpToolCallArtifactV1;
use serde_json::{json, Map, Value};

use super::record::Plain;
use super::{strings, Stamp};
use crate::mcp_relay_decide::ask_row::{
    file_risk, projection, scope_intent, silent_review_args, Projection, Queue,
};

/// The facts a silent row's browser intent is filed with (BP-T065), the
/// same a prompted row's carries, so a site grant can answer either.
pub(super) struct Filed<'a> {
    pub(super) guard_home: &'a str,
    pub(super) risk_categories: &'a [String],
    /// The intent a prompted row would file, when the record carries it.
    pub(super) browser_intent: Option<&'a Value>,
}

/// `_record_unprompted_review`: the `queue_blocked_approvals` arguments of a
/// safe-alternative block's inbox row, written with no prompt shown and the
/// approval center origin the daemon listens on, which the relay bound. A
/// row that cannot be composed is left out, and the receipt still written.
pub(super) fn silent_review(
    plain: &Plain<'_>,
    projected: &Value,
    evidence: &[Value],
    stamp: &Stamp,
    filed: &Filed<'_>,
) -> Option<Map<String, Value>> {
    let (redaction_level, center, queue_group_id) = plain.silent_review()?;
    let mut projection = projection(projected).unwrap_or_else(|| Projection {
        launch_target: plain
            .artifact
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or(plain.tool_name)
            .to_owned(),
        risk_summary: "MCP tool call requires review.".to_owned(),
        browser_intent: None,
    });
    let arguments = match plain.params.get("arguments") {
        Some(Value::Object(arguments)) => arguments.clone(),
        // Some clients send the arguments as JSON text, which the decision reads too.
        Some(Value::String(text)) => serde_json::from_str(text).unwrap_or_default(),
        _ => Map::new(),
    };
    match filed.browser_intent {
        // The decision already scoped it to the page and session it judged.
        Some(intent) => projection.browser_intent = Some(intent.clone()),
        // A record that names neither files no page origin and no session:
        // its site offer is narrower, never wider.
        None => scope_intent(
            &mut projection,
            filed.guard_home,
            &arguments,
            plain.harness,
            (None, None, None),
        ),
    }
    let artifact: McpToolCallArtifactV1 =
        serde_json::from_value(Value::Object(plain.artifact.clone())).ok()?;
    // `str(Path.cwd())`, the writing process's, or null when it is gone.
    let cwd = std::env::current_dir().map_or(Value::Null, |cwd| json!(cwd.to_string_lossy()));
    let queue = Queue {
        harness: plain.harness,
        cwd,
        prompt_shown: false,
        center,
        now: &stamp.now,
        redaction_level,
    };
    let signals: Vec<String> = strings(&plain.decision["signals"])
        .into_iter()
        .map(str::to_owned)
        .collect();
    let mut args = silent_review_args(
        &queue,
        &artifact,
        plain.artifact_hash,
        &signals,
        &projection,
        plain.policy_action,
        evidence.to_vec(),
    );
    if let Some(Value::Object(item)) = args.get_mut("items").and_then(|items| items.get_mut(0)) {
        let said = |key: &str| plain.decision[key].as_str().unwrap_or_default();
        crate::browser_leak_key::name_in_item(item, said("source"), said("summary"));
        // The decision also knows what the session did before this call, which the projection
        // cannot see. Losing that would offer a site grant that never covers the retry.
        let mut categories = filed.risk_categories.to_vec();
        for found in strings(&plain.decision["risk_categories"]) {
            if !categories.iter().any(|category| category == found) {
                categories.push(found.to_owned());
            }
        }
        file_risk(item, &categories);
        crate::relay_row_browser_call::name_call(item, &arguments, &artifact.metadata);
    }
    if let Some(group) = queue_group_id {
        args["items"][0]["queue_group_id"] = json!(group);
    }
    Some(args)
}

#[cfg(test)]
#[path = "mcp_relay_receipt_row_tests.rs"]
mod tests;
