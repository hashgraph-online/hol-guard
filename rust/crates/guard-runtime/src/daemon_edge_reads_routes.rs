//! The store-backed `GET` routes the edge answers by path, as the daemon's
//! Python handler answers them.

use std::net::SocketAddr;

use serde_json::{json, Value};

use guard_contracts::DaemonRoutePayloadV1;

use super::super::http::{python_int, query_int, query_value, Request};
use super::{activity, business, evidence, inventory, records, settings};
use super::{authorize, composed, dispatch, health_details, network, plugin_updates, requests};
use super::{NativeReads, ReadConfig, MAX_READ_STATE_PAGES};
use crate::daemon_route_session::origin_decision;

pub(super) fn respond(
    request: &Request<'_>,
    local: Option<SocketAddr>,
    config: &ReadConfig,
    reads: &NativeReads,
) -> Option<(u16, Value, Option<String>, bool)> {
    if request.has_header("Content-Length") || request.has_header("Transfer-Encoding") {
        return None;
    }
    let caller = authorize(request, &config.token)?;
    // Reported at the start as well as the end, so a slow store read never
    // looks idle to the daemon.
    reads.report_activity();
    let hosted = caller.cors_origin.as_deref().is_some_and(|origin| {
        matches!(
            origin_decision(origin, "/"),
            DaemonRoutePayloadV1::Origin {
                hosted_origin: true,
                ..
            }
        )
    });
    if request.path == "/v1/requests" {
        return requests::list(request.query, hosted, config, reads)
            .map(|(status, body, no_store)| (status, body, caller.cors_origin, no_store));
    }
    if let Some(request_id) = single_segment(request.path, "/v1/requests/", "/resume") {
        return requests::resume(request_id, config, reads)
            .map(|(status, body)| (status, body, caller.cors_origin, false));
    }
    if let Some(request_id) = single_segment(request.path, "/v1/requests/", "/business-summary") {
        return business::summary(request_id, config, reads)
            .map(|(status, body)| (status, body, caller.cors_origin, true));
    }
    if let Some(request_id) = single_segment(request.path, "/v1/requests/", "") {
        return requests::detail(request_id, request.query, hosted, local, config, reads)
            .map(|(status, body, no_store)| (status, body, caller.cors_origin, no_store));
    }
    if request.path == "/v1/runtime/containment-health" {
        return network::containment_health(config)
            .map(|(status, body)| (status, body, caller.cors_origin, true));
    }
    if request.path == "/v1/plugins/updates" {
        return plugin_updates::read(config)
            .map(|(status, body)| (status, body, caller.cors_origin, true));
    }
    if request.path == "/v1/healthz/details" && reads.is_standalone() {
        // Only the daemon's token reads the details, as `_header_token_is_valid`.
        super::authorize_token(request, &config.token)?;
        return health_details::respond(config, reads)
            .map(|body| (200, body, caller.cors_origin, false));
    }
    if request.path == "/v1/network/status" {
        return network::status().map(|(status, body)| (status, body, caller.cors_origin, true));
    }
    let local_dashboard = !hosted && local.is_some_and(|addr| addr.ip().is_loopback());
    if request.path == "/v1/agent-network/status" {
        let (status, body) =
            crate::agent_network_local::status(config.guard_home(), local_dashboard);
        return Some((status, body, caller.cors_origin, true));
    }
    if request.path == "/v1/agent-network/audit" {
        let requested = query_value(request.query, "proof").ok().flatten();
        let proof = local_dashboard
            && requested.as_deref() == Some("1")
            && super::session_allows(request, &config.token, caller.cors_origin.as_deref());
        let (status, body) = crate::agent_network_local::list_audit(config.guard_home(), proof);
        return Some((status, body, caller.cors_origin, true));
    }
    if request.path == "/v1/agent-network/membership-updates" {
        let network_id = query_value(request.query, "network_id")
            .ok()
            .flatten()
            .unwrap_or_default();
        let devices = query_value(request.query, "devices").ok().flatten();
        if devices.is_some() && (!local_dashboard || devices.as_deref() != Some("1")) {
            return Some((404, json!({"error":"not_found"}), caller.cors_origin, true));
        }
        let (status, body) = crate::agent_network_local::membership_updates(
            config.guard_home(),
            &network_id,
            devices.is_some(),
        );
        return Some((status, body, caller.cors_origin, true));
    }
    if request.path == "/v1/agent-network/capability" {
        let (status, body) = crate::agent_network_local::capability(config.guard_home());
        return Some((status, body, caller.cors_origin, true));
    }
    if request.path == "/v1/effects/sessions" {
        // What each session's contained calls did, as `hol-guard effects summary`.
        let body = crate::effects_report::summary(config.guard_home(), None);
        return Some((200, body, caller.cors_origin, true));
    }
    if request.path == "/v1/effects/policy" {
        // The stored effect policy, as `hol-guard effects policy`.
        let body = crate::effects_policy::view(config.guard_home());
        return Some((200, body, caller.cors_origin, true));
    }
    if composed::routed(request.path) {
        let dashboard_session =
            super::session_allows(request, &config.token, caller.cors_origin.as_deref());
        let answer = composed::respond(request, config, reads, dashboard_session);
        reads.report_activity();
        return answer.map(|(status, body, no_store)| (status, body, caller.cors_origin, no_store));
    }
    if let Some((status, body)) = route(request.path, request.query, config, reads) {
        return Some((status, body, caller.cors_origin, false));
    }
    if !dispatch::get_routed(request.path) {
        return None;
    }
    // A route the edge owns whose store read could not be answered: the
    // store is unavailable, never a reason to hand the read elsewhere.
    reads.report_activity();
    Some((
        503,
        json!({"error": "daemon_route_unavailable"}),
        caller.cors_origin,
        true,
    ))
}

/// The answer the daemon's Python route gives for the same path and query, or
/// `None` for a path it does not serve here or a query it does not read the
/// same way.
pub(super) fn route(
    path: &str,
    query: &str,
    config: &ReadConfig,
    reads: &NativeReads,
) -> Option<(u16, Value)> {
    let not_found = || (404, json!({"error": "not_found"}));
    match path {
        "/v1/receipts" => {
            let limit = query_int(query, "limit", 200).ok()?.clamp(1, 500);
            let harness = query_value(query, "harness").ok()?;
            let items = reads.store_call(
                config,
                "list_receipts",
                json!({"limit": limit, "harness": harness}),
            )?;
            items.is_array().then(|| (200, json!({"items": items})))
        }
        "/v1/receipts/latest" => {
            let harness = query_value(query, "harness").ok()?;
            let artifact_id = query_value(query, "artifact_id").ok()?;
            let (Some(harness), Some(artifact_id)) = (harness, artifact_id) else {
                return Some((400, json!({"error": "missing_receipt_query"})));
            };
            let receipt = reads.store_call(
                config,
                "get_latest_receipt",
                json!({
                    "harness": harness,
                    "artifact_id": artifact_id,
                }),
            )?;
            Some(if receipt.is_null() {
                not_found()
            } else {
                (200, receipt)
            })
        }
        "/v1/inventory" => inventory::list(config, reads),
        "/v1/effects/reviews" => {
            let body = reads.store_call(
                config,
                crate::guard_store_effect_ops::LIST_METHOD,
                json!({}),
            )?;
            body.is_object().then_some((200, body))
        }
        "/v1/effects/decisions" => {
            let body = reads.store_call(
                config,
                crate::guard_store_effect_ops::DECISIONS_METHOD,
                json!({}),
            )?;
            body.is_object().then_some((200, body))
        }
        "/v1/effects/grants" => {
            let body = reads.store_call(
                config,
                crate::guard_store_mission_grants::LIST_METHOD,
                json!({}),
            )?;
            body.is_object().then_some((200, body))
        }
        "/v1/presence/devices" => {
            let body = reads.store_call(
                config,
                crate::guard_store_presence_ops::DEVICES_METHOD,
                json!({}),
            )?;
            body.is_object().then_some((200, body))
        }
        "/v1/supply-chain/bundle" => {
            let bundle = reads.store_call(config, "cached_supply_chain_bundle", json!({}))?;
            Some((200, json!({ "bundle": bundle })))
        }
        "/v1/policy/cloud-exceptions" => {
            let harness = query_value(query, "harness").ok()?;
            let items =
                reads.store_call(config, "list_cloud_exceptions", json!({"harness": harness}))?;
            items.is_array().then(|| (200, json!({"items": items})))
        }
        "/v1/events" => {
            let (_, _, _, fields) =
                crate::daemon_handler_requests::events_cursor(query).into_parts();
            let cursor = fields.get("cursor").and_then(Value::as_i64)?;
            let items = reads.store_call(
                config,
                "list_events_after",
                json!({"event_id": cursor, "limit": 200}),
            )?;
            items.is_array().then(|| (200, json!({"items": items})))
        }
        "/v1/read-state" => read_state(config, reads).map(|ids| (200, json!({"ids": ids}))),
        "/v1/evidence" => evidence::list(query, config, reads),
        "/v1/sessions" => records::sessions(config, reads),
        "/v1/command-activity" => activity::list(query, config, reads),
        "/v1/command-activity/analytics" => activity::analytics(query, config, reads),
        "/v1/command-activity/diagnostics" => activity::extensions::diagnostics(config, reads),
        "/v1/metrics/friction" => friction(query, config),
        "/v1/command-extensions" => activity::extensions::page(query, config),
        "/v1/connect/state" => Some((
            410,
            json!({
                "error": "legacy_pairing_disabled",
                "message": "Use hol-guard connect for browser OAuth.",
            }),
        )),
        "/v1/receipts/analytics" => records::receipt_analytics(query, config, reads),
        "/v1/settings" => settings::settings(config),
        "/v1/settings/export" => settings::export(config),
        "/v1/agent-network/envelopes" => {
            let (status, body) = crate::agent_network_local::list(config.guard_home());
            Some((status, body))
        }
        "/v1/agent-network/context/proposals" => {
            let (status, body) = crate::agent_network_local::list_context(config.guard_home());
            Some((status, body))
        }
        "/v1/agent-network/work" => {
            let (status, body) = crate::agent_network_local::list_work(config.guard_home());
            Some((status, body))
        }
        "/v1/agent-network/agents" => {
            let (status, body) = crate::agent_network_local::list_agents(config.guard_home());
            Some((status, body))
        }
        "/v1/agent-network/recovery" => {
            let (status, body) = crate::agent_network_local::recovery(config.guard_home(), None);
            Some((status, body))
        }
        _ => {
            if let Some(session_id) = single_segment(path, "/v1/sessions/", "/resume") {
                return records::session_resume(session_id, config, reads);
            }
            if let Some(operation_id) = single_segment(path, "/v1/operations/", "") {
                return records::operation(operation_id, config, reads);
            }
            if let Some(request_id) = single_segment(path, "/v1/mcp-policy/requests/", "") {
                return mcp_policy_request(request_id, config, reads);
            }
            if single_segment(path, "/v1/apps/", "/cloud").is_some() {
                return Some((
                    410,
                    json!({
                        "error": "legacy_cloud_handoff_disabled",
                        "message": "Use hol-guard connect for browser OAuth.",
                    }),
                ));
            }
            // The daemon serves `/v1/receipts/analytics` itself, ahead of its
            // receipt lookup.
            if let Some(receipt_id) =
                single_segment(path, "/v1/receipts/", "").filter(|segment| *segment != "analytics")
            {
                let receipt =
                    reads.store_call(config, "get_receipt", json!({"receipt_id": receipt_id}))?;
                return Some(if receipt.is_null() {
                    not_found()
                } else {
                    (200, receipt)
                });
            }
            let artifact_id = single_segment(path, "/v1/artifacts/", "/diff")?;
            let Some(harness) = query_value(query, "harness").ok()? else {
                return Some((400, json!({"error": "missing_harness"})));
            };
            let diff = reads.store_call(
                config,
                "artifact_latest_diff",
                json!({
                    "harness": harness,
                    "artifact_id": crate::claude_hook_bridge_url::py_unquote(artifact_id),
                }),
            )?;
            Some(if diff.is_object() {
                (200, diff)
            } else {
                not_found()
            })
        }
    }
}

/// `GET /v1/mcp-policy/requests/<id>`: the request's status, digests and
/// write-plan counts, never its policy text.
fn mcp_policy_request(
    request_id: &str,
    config: &ReadConfig,
    reads: &NativeReads,
) -> Option<(u16, Value)> {
    let now = records::now_isoformat()?;
    let row = reads.store_call(
        config,
        "get_mcp_policy_request",
        json!({"request_id": request_id, "now": now}),
    )?;
    let Value::Object(row) = row else {
        return Some((404, json!({"error": "not_found"})));
    };
    Some((200, mcp_policy_request_body(&row)))
}

pub(super) fn mcp_policy_request_body(row: &serde_json::Map<String, Value>) -> Value {
    let text = |key: &str| row.get(key).cloned().unwrap_or(Value::Null);
    let object = |key: &str| {
        row.get(key)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .and_then(|value| serde_json::from_str::<Value>(value).ok())
            .and_then(|value| match value {
                Value::Object(map) => Some(map),
                _ => None,
            })
            .unwrap_or_default()
    };
    let result = object("result_json");
    let plan = object("plan_json");
    // `_safe_int`: a boolean counts as 0 or 1, a negative or other value as 0.
    let count = |key: &str| match result.get(key) {
        Some(Value::Bool(flag)) => i64::from(*flag),
        Some(Value::Number(number)) => number.as_i64().filter(|value| *value >= 0).unwrap_or(0),
        _ => 0,
    };
    let list = |key: &str| match plan.get(key) {
        Some(Value::Array(items)) => items.clone(),
        _ => Vec::new(),
    };
    let (additions, replacements, removals) =
        (list("additions"), list("replacements"), list("removals"));
    let status = row.get("status").and_then(Value::as_str).unwrap_or("");
    json!({
        "requestId": text("request_id"),
        "status": status,
        "documentId": text("policy_document_id"),
        "candidateDigest": text("policy_document_digest"),
        "expectedCurrentDigest": text("expected_current_digest"),
        "expectedPolicyGeneration": text("expected_policy_generation"),
        "mode": text("mode"),
        "createdAt": text("created_at"),
        "expiresAt": text("expires_at"),
        "resolvedAt": text("resolved_at"),
        "failureCode": text("failure_code"),
        "isTerminal": matches!(status, "applied" | "declined" | "expired" | "failed"),
        // The read marks a request past its expiry expired, so none reads as
        // pending and expired at once.
        "isExpired": false,
        "result": {"inserted": count("inserted"), "replaced": count("replaced")},
        "writePlan": {
            "additions": additions.clone(),
            "replacements": replacements.clone(),
            "removals": removals.clone(),
        },
        "semanticDiff": {
            "additionCount": additions.len(),
            "replacementCount": replacements.len(),
            "removalCount": removals.len(),
        },
        "activeEnforcementWarning": status == "pending",
    })
}

/// The one path segment between `prefix` and `suffix`.
pub(super) fn single_segment<'a>(path: &'a str, prefix: &str, suffix: &str) -> Option<&'a str> {
    let segment = path.strip_prefix(prefix)?.strip_suffix(suffix)?;
    (!segment.is_empty() && !segment.contains('/')).then_some(segment)
}

/// Read request ids most recently read first, keeping rowid order for ties.
pub(super) fn read_state(config: &ReadConfig, reads: &NativeReads) -> Option<Vec<Value>> {
    let mut marks: Vec<(String, String)> = Vec::new();
    let mut after = Value::Null;
    for _ in 0..MAX_READ_STATE_PAGES {
        let page = reads.store_call(config, "get_read_state", json!({"after": after}))?;
        for mark in page.get("marks")?.as_array()? {
            let [request_id, read_at] = mark.as_array()?.as_slice() else {
                return None;
            };
            marks.push((
                request_id.as_str()?.to_owned(),
                read_at.as_str()?.to_owned(),
            ));
        }
        after = page.get("after")?.clone();
        if after.is_null() {
            marks.sort_by(|left, right| right.1.cmp(&left.1));
            return Some(marks.into_iter().map(|(id, _)| Value::from(id)).collect());
        }
    }
    None
}

/// How long the friction read waits on a busy store before it reports the
/// store unavailable.
const FRICTION_STORE_BUSY_MS: u64 = 200;

/// `GET /v1/metrics/friction?days=N`: the metrics command's report over the
/// last N days (default 7, at most 90), aggregate counts only.
fn friction(query: &str, config: &ReadConfig) -> Option<(u16, Value)> {
    use crate::friction_metrics_cli::friction_report;
    let Some(days) = friction_days(query) else {
        return Some((400, json!({"error": "invalid_days"})));
    };
    let report = friction_report(
        config.guard_home(),
        chrono::Utc::now(),
        days,
        std::time::Duration::from_millis(FRICTION_STORE_BUSY_MS),
    )?;
    Some((200, report))
}

/// The `days` a friction read asks for: the default when it names none, and
/// nothing when the value is not a whole number from 1 to the maximum.
fn friction_days(query: &str) -> Option<i64> {
    use crate::friction_metrics_cli::{DASHBOARD_DEFAULT_DAYS, DASHBOARD_MAX_DAYS};
    let days = match query_value(query, "days").ok()? {
        None => DASHBOARD_DEFAULT_DAYS,
        Some(value) => python_int(&value)?,
    };
    (1..=DASHBOARD_MAX_DAYS).contains(&days).then_some(days)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{friction_days, mcp_policy_request_body};

    #[test]
    fn friction_days_reads_only_a_whole_number_in_range() {
        assert_eq!(friction_days(""), Some(7));
        // A blank value reads as absent, as the query parser keeps no blanks.
        assert_eq!(friction_days("days="), Some(7));
        assert_eq!(friction_days("days=30"), Some(30));
        assert_eq!(friction_days("days=90"), Some(90));
        for query in ["days=abc", "days=1.5", "days=0", "days=91", "days=-1"] {
            assert_eq!(friction_days(query), None, "{query}");
        }
    }

    #[test]
    fn a_policy_request_reads_as_the_dashboard_summary() {
        let row = json!({
            "request_id": "r1", "status": "applied", "policy_document_id": "d",
            "policy_document_digest": "g", "expected_current_digest": null,
            "expected_policy_generation": 3, "mode": "merge",
            "plan_json": "{\"additions\": [{\"id\": 1}], \"removals\": \"bad\"}",
            "created_at": "c", "expires_at": "e", "resolved_at": "r",
            "result_json": "{\"inserted\": true, \"replaced\": -2}", "failure_code": null,
        });
        let body = mcp_policy_request_body(row.as_object().unwrap());
        assert_eq!(body["isTerminal"], true);
        assert_eq!(body["activeEnforcementWarning"], false);
        assert_eq!(body["result"], json!({"inserted": 1, "replaced": 0}));
        assert_eq!(body["writePlan"]["removals"], json!([]));
        assert_eq!(body["semanticDiff"]["additionCount"], 1);
        assert_eq!(body["expectedCurrentDigest"], serde_json::Value::Null);
        assert_eq!(body["expectedPolicyGeneration"], 3);
    }
}

#[cfg(test)]
#[path = "daemon_edge_read_state_tests.rs"]
mod read_state_tests;
