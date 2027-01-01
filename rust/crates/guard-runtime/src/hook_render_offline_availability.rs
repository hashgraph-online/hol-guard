//! Fixed replies for workers without a renderer.
pub(super) const UNAVAILABLE_KINDS: [&str; 2] =
    ["unavailable_event", "unavailable_event_failure_reason"];

use serde_json::{json, Map, Value};

use crate::hook_direct::{lifecycle::PASSTHROUGH_PERMISSION_HARNESSES, pi};
use crate::hook_fail_closed_envelopes::{frozen, frozen_families};
use crate::hook_payload_facts_op as facts;

// Interpreter facts are collected before the resident can be trusted.
// Freeze the complete search list with the installer for that bootstrap.
fn interpreter_layout() -> Value {
    let mut suffixes = Vec::new();
    for lib in ["lib", "lib64"] {
        for version in ["{major}", "{major}.{minor}"] {
            for directory in ["site-packages", "dist-packages"] {
                suffixes.push(format!("{lib}/python{version}/{directory}"));
            }
        }
    }
    json!({"sysconfig": ["purelib", "platlib"], "suffixes": suffixes})
}

pub(super) fn outage_reply(matches: bool, identified: bool, response: bool) -> &'static str {
    match (matches, identified, response) {
        (false, true, _) => "stop",
        (_, _, false) => "retry",
        (true, _, true) => "accept",
        _ => "stop",
    }
}

/// Preserve the positional table for callers of the original CLI operation.
pub(super) fn structured_delivery_plan() -> Value {
    // An older worker can return a separate overlay. A positive restriction
    // survives expiry, but only a timely, checked empty document can lift
    // the offline restriction. Never merge arbitrary fields from a peer.
    let mut delivery = Map::new();
    for observation in ["missing", "empty", "nonempty"] {
        let mut actions = Vec::new();
        for legacy_absent in [false, true] {
            for expired in [false, true] {
                actions.push(super::overlay_action(
                    observation == "nonempty",
                    observation == "empty",
                    legacy_absent,
                    expired,
                ));
            }
        }
        delivery.insert(observation.to_owned(), json!(actions));
    }
    Value::Object(delivery)
}

/// Both worker entry points use read-only renders. A structured attempt
/// shares its budget with the older helper if negotiation fails.
fn outage_protocol() -> Value {
    let basic = json!([super::CLI_FEATURE, {}]);
    // A missing reply permits read-only fallback. An answer naming a different
    // event cannot be retried as though the renderer had been unreachable.
    let reply = crate::resident_hook_handoff::project_routes(
        &[
            ("$matches", json!([true])),
            ("$identified", json!([true])),
            ("$response", json!([true])),
        ],
        &mut json!({}),
        |facts| {
            outage_reply(
                facts["$matches"] == true,
                facts["$identified"] == true,
                facts["$response"] == true,
            )
        },
    );
    // A worker keeps the original permission label for offline delivery.
    // Both renderers instead return the normalized availability identity.
    let permission = Map::from_iter([("event".into(), json!("copilotPermissionRequest"))]);
    let identity = facts::availability_response(&permission);
    // Both transports carry the same instruction. Earlier helpers echo
    // this flag even for prompts, so omit it outside the Watch event.
    let watch = [false, true].map(|requested| {
        let params = Map::from_iter([("watch_continue".into(), json!(requested))]);
        let mut fields = Map::new();
        if super::watch_continues("PreToolUse", &params) {
            fields.insert("PreToolUse".into(), Value::Object(params));
        }
        fields
    });
    json!({
        "reply": reply,
        "watch_fields": watch,
        "event_overrides": {(facts::runtime_event(&permission)): identity["event_name"]},
        "activity_owned": ([false, true].map(|direct| [false, true].map(|recorded| direct || recorded))),
        "renderers": ["resident", "standalone"],
        // A read-only outage needs only the event aliases, even on the resident
        // transport. Only the activity writer needs the original tool input.
        "request": {
            "text": ["reason_code", "reason", "prompt_reason", "failure_code"],
            "payload": [facts::CLI_EVENT_KEYS, Value::Null],
        },
        "command": super::CLI_COMMAND,
        "standalone_ms": 250,
        "verdict_feature": super::CLI_VERDICT_FEATURE,
        "delivery_feature": super::CLI_DELIVERY_FEATURE,
        "response_feature": super::CLI_AVAILABILITY_FEATURE,
        "facts_feature": facts::CLI_AVAILABILITY_FEATURE,
        "facts_command": facts::CLI_AVAILABILITY_COMMAND,
        "tool_name_chars": 4096,
        "limit": super::MAX_CLI_REQUEST_BYTES,
        "seconds": 1,
        "attempts": [
            [basic],
            [[super::CLI_STRUCTURED_OUTAGE_FEATURE, {"include_structured_outage": true}], basic]
        ],
        "failure_feature": super::FAILURE_REASON_FEATURE,
        "probe_ms": 50,
        "failures": {
            (crate::managed_resident::RESTART_CIRCUIT_OPEN): super::REPAIR_REASON
        }
    })
}

/// Older renderers omit the pending stamp. Recorded activity always wins.
/// A missing event uses the worker's offline identity, never a wire override.
fn outage_delivery() -> Value {
    use crate::resident_hook_handoff::project_routes;
    let mut activity = Map::new();
    for event in super::POST_ACTIVITY.iter().copied().chain(["*"]) {
        let post = super::POST_ACTIVITY.contains(&event);
        let route = project_routes(
            &[
                ("$uncertain", json!([true])),
                ("$submitted", json!([true])),
                ("activity_recorded", json!([true])),
                ("post_tool_activity_pending", json!([!post])),
            ],
            &mut json!({"post": post}),
            |facts| {
                if facts["$uncertain"] == true
                    || facts["$submitted"] == true
                    || facts["activity_recorded"] == true
                {
                    "skip"
                } else if facts["post_tool_activity_pending"]
                    .as_bool()
                    .unwrap_or(facts["post"] == true)
                {
                    "record"
                } else {
                    "skip"
                }
            },
        );
        activity.insert(event.to_owned(), route);
    }

    // Only a matching legacy reply may need a separate Watch continuation.
    let watch = project_routes(
        &[
            ("event_name", json!(["PreToolUse"])),
            ("$requested", json!([true])),
            ("watch_continue", json!([true])),
        ],
        &mut json!({}),
        |facts| {
            let params = Map::from_iter([("watch_continue".into(), facts["$requested"].clone())]);
            if facts["watch_continue"] != true
                && super::watch_continues(facts["event_name"].as_str().unwrap_or_default(), &params)
            {
                "continue"
            } else {
                "keep"
            }
        },
    );
    let structured = structured_contract();
    json!({"activity": activity, "watch": watch, "structured": structured, "pre_activity": ["PreToolUse"]})
}

/// Only the fixed withholding overlay can extend a settled reply.
/// A partial legacy reply may still require a read-only destination probe.
fn structured_contract() -> Value {
    use super::{overlay_action, DELIVERY, PROJECTION};
    use crate::resident_hook_handoff::project_routes;
    let route = project_routes(
        &[
            ("$probe", json!([true])),
            ("$original", json!([true])),
            ("$current", json!([true])),
            ("$complete", json!([true])),
            ("$bound", json!([true])),
        ],
        &mut json!({}),
        |facts| {
            if facts["$probe"] != true {
                "base"
            } else if facts["$original"] != true
                || facts["$current"] != true
                || facts["$complete"] != true
            {
                "overlay"
            } else if facts["$bound"] == true {
                "deliver"
            } else {
                "offline"
            }
        },
    );
    let overlay = project_routes(
        &[
            ("$nonempty", json!([true])),
            ("$empty_object", json!([true])),
            ("status", json!(["absent"])),
            ("$expired", json!([true])),
        ],
        &mut json!({}),
        |facts| {
            overlay_action(
                facts["$nonempty"] == true,
                facts["$empty_object"] == true,
                facts["status"] == "absent",
                facts["$expired"] == true,
            )
        },
    );
    // Resolve legacy and offline responses here too. An unchecked destination
    // uses the native outage policy, never a field supplied by the peer.
    let documents = super::outage_documents();
    let hosts: Map<String, Value> = pi::PI_HARNESSES
        .into_iter()
        .chain(pi::PI_ALIASES.map(|(alias, _)| alias))
        .map(|host| {
            let overlay = pi::outage_overlay(host, "PostToolUse", None);
            let action = documents
                .iter()
                .find(|(_, allowed)| allowed == &overlay)
                .map_or("withhold", |(name, _)| *name);
            (host.into(), json!(action))
        })
        .collect();
    json!({
        "projection": PROJECTION, "delivery": DELIVERY, "route": route, "overlay": overlay,
        "offline": {"PostToolUse": hosts}, "default": "unchanged",
        "documents": Map::from_iter(documents.map(|(key, doc)| (key.to_owned(), Value::Object(doc))))
    })
}

/// Resolve the envelopes before packaging. An offline worker only has the
/// event label, the adapter name and whether it can still probe the destination.
/// Keep passthrough grants keyed by exact event, never by envelope family.
fn worker_fallback(permissions: &Value, structured: &Map<String, Value>) -> Result<Value, String> {
    let mut families = Map::new();
    let mut exact = Map::new();
    for event in [
        "$event_name",
        "before",
        "UserPromptSubmit",
        "permissionrequest",
        "PreToolUse",
        "PostToolUse",
    ] {
        let kind = guard_command::hook_responses::fail_closed::event_kind(event);
        let templates = crate::hook_fail_closed_envelopes::contract()["envelopes"][kind]
            .as_object()
            .ok_or(super::INVALID)?;
        let mut hosts = Map::new();
        for host in templates.keys() {
            let document = super::response(host, event, false, &Map::new())?;
            hosts.insert(host.clone(), json!({"document": frozen(&document)}));
        }
        if event == "PostToolUse" {
            for host in structured.keys() {
                let document = super::response(host, event, false, &Map::new())?;
                let mut expired = document.as_object().ok_or(super::INVALID)?.clone();
                expired.extend(pi::outage_overlay(host, event, None));
                hosts.insert(
                    host.clone(),
                    json!({"document": frozen(&document), "expired": frozen(&Value::Object(expired))}),
                );
            }
        }
        if super::unavailable_code(event) == super::unavailable_code("unknown") {
            families.insert(kind.into(), Value::Object(hosts));
        } else {
            exact.insert(event.into(), Value::Object(hosts));
        }
    }
    for (event, overrides) in permissions.as_object().ok_or(super::INVALID)? {
        let mut hosts = Map::new();
        for (host, document) in overrides.as_object().ok_or(super::INVALID)? {
            hosts.insert(host.clone(), json!({"document": frozen(document)}));
        }
        exact.insert(event.clone(), Value::Object(hosts));
    }
    Ok(json!({"families": families, "events": exact}))
}

/// The caller frames the request before dispatch. Use the same limits the
/// resident enforces when computing its request digest.
fn render_transport() -> Value {
    use crate::hook_render_op::{CONTAINMENT_CLI_COMMAND, CONTAINMENT_CLI_FEATURE};
    use guard_contracts::{
        hook_render_max_bytes, HOOK_RENDER_FEATURE, HOOK_RENDER_REQUEST_SCHEMA,
        HOOK_RENDER_RESULT_SCHEMA,
    };

    let limits: Map<String, Value> = [
        "*",
        "cli_hook_emit",
        "cursor_shell_route",
        "binding_recording_only",
        "hermes_bridge",
        "muse_bridge",
        "saved_approval",
        "package_review_settle",
        "review_reuse",
        "unavailable_event",
        "unavailable_event_failure_reason",
        "exact_command_block",
    ]
    .into_iter()
    .map(|kind| (kind.to_owned(), json!(hook_render_max_bytes(kind))))
    .collect();
    json!({
        "feature": HOOK_RENDER_FEATURE,
        "request": HOOK_RENDER_REQUEST_SCHEMA,
        "result": HOOK_RENDER_RESULT_SCHEMA,
        "containment_feature": CONTAINMENT_CLI_FEATURE,
        "containment_command": CONTAINMENT_CLI_COMMAND,
        "site_review": [
            crate::hook_direct::saved_decision::site_grant::BROWSER_REVIEW_CODE,
            crate::policy_enforcement::BROWSER_REAPPROVAL_REASON,
        ],
        "limits": limits,
        "timeout_ms": 5000,
        "probe": {"kind": "cursor_shell_route", "op": "answer", "key": "probe_budget_ms", "timeout_ms": 9000},
        "failure_timeout_ms": 250,
        "failure_kinds": ["availability_response", "fail_closed_verdict", "fail_closed_review_verdict"],
        "outcomes": ["document", "silent", "fallback"],
        "policy_status": "structured_outage",
        "unavailable": UNAVAILABLE_KINDS,
        "verdict": ["fail_closed_verdict", "fail_closed_review_verdict"],
    })
}

use crate::hook_artifact_compose_transport as artifact;

/// Wire policy for the shared resident transport. Keep the pinned schema
/// names with their producers, even when the selected resident is older.
fn resident_transport() -> Value {
    json!({
        "artifact": artifact::transport(),
        "decision": crate::hook_decision_review_response::transport(),
        "binding": crate::hook_review_binding_op::transport(),
        "render": render_transport(),
        "edge": crate::resident_hook_edge_envelope::transport(),
        "snapshot_kinds": crate::runner_authority_op::SNAPSHOT_KINDS,
        // Never move an existing process-bound token or directory lease.
        // A fresh install must understand manifests without the retired probe.
        "fresh_owners": crate::resident_op_features::FRESH_OWNERS,
        "observer_artifact": crate::resident_op_features::OBSERVER_ARTIFACT,
        "repair_publication": {
            "feature": crate::resident_op_features::REPAIR_PUBLICATION,
            "operations": [
                "publication_repair_authorize", "publication_repair_claim_check",
                "publication_repair_publish", "publication_repair_apply", "publication_commit_repair"
            ]
        },
        "restart_feature": crate::resident_op_features::ADAPTER_RESTART_WAIT,
        "restart": ["hook_adapter", "codex_live_input"],
        "deadline": ["hook_review_pause", "request_context_build"],
        "variants": {"hook_direct": crate::hook_direct::reply_variants()},
        "direct": crate::hook_direct::request_plan(),
        "local_cli": crate::local_cli_hook_contained::reply_contract(),
        "schemas": {
            "hook_payload_facts": crate::hook_payload_facts_op::RESULT_SCHEMA,
            "hook_connector_facts": crate::hook_connector_facts_op::RESULT_SCHEMA,
            "hook_policy_fence_window": crate::hook_policy_fence_window_op::RESULT_SCHEMA,
            "hook_policy_admission": crate::hook_policy_admission_op::RESULT_SCHEMA,
            "hook_protection_admission": crate::hook_protection_admission_op::RESULT_SCHEMA,
            "hook_review_binding": crate::hook_review_binding_op::RESULT_SCHEMA,
            "hook_review_pause": crate::hook_review_pause_op::RESULT_SCHEMA,
            "hook_review_pause_effect": crate::hook_review_pause_effect_op::RESULT_SCHEMA,
        },
        "keys": {"hook_protection_admission": ["schema", "request_id", "result"]},
        "statuses": ["ok", "error"],
        "status_operations": [
            "local_cli_hook",
            "hook_evidence_writer",
            "hook_post_tool_single_evidence",
            "hook_post_tool_evidence",
            "hook_post_tool_resume",
            "hook_decide",
            "hook_adapter",
            "codex_live_input",
            "hook_authority_state",
            "hook_render",
            "hook_artifact_compose",
        ]
    })
}

pub(super) fn project() -> Result<Value, String> {
    let prompt_aliases: Map<String, Value> = facts::PROMPT_EVENTS
        .iter()
        .map(|&alias| {
            let payload = Map::from_iter([("event".into(), json!(alias))]);
            (alias.into(), json!(facts::runtime_event(&payload)))
        })
        .collect();
    let worker_aliases: Map<String, Value> = facts::PRE_EVENTS
        .iter()
        .chain(facts::POST_EVENTS)
        .chain(facts::PERMISSION_EVENTS)
        .chain(facts::PROMPT_EVENTS)
        .map(|&alias| {
            let payload = Map::from_iter([("event".into(), json!(alias))]);
            (alias.into(), json!(facts::runtime_event(&payload)))
        })
        .collect();
    let mut stateless = Map::new();
    for event in ["PermissionRequest", "copilotPermissionRequest"] {
        let mut replies = Map::new();
        for host in PASSTHROUGH_PERMISSION_HARNESSES {
            if let Some(reply) = crate::hook_worker_route::project(host, event, &Map::new()).1 {
                replies.insert(host.into(), reply);
            }
        }
        stateless.insert(event.into(), Value::Object(replies));
    }
    // An offline permission reply does not grant a stateless worker route.
    let mut offline = Value::Object(stateless.clone());
    offline["PermissionRequest"]["claude-code"] =
        super::response("claude-code", "PermissionRequest", true, &Map::new())?;
    let structured: Map<String, Value> = pi::PI_HARNESSES
        .into_iter()
        .chain(pi::PI_ALIASES.map(|(alias, _)| alias))
        .map(|host| {
            let mut rendered = super::render_availability(
                host,
                "PostToolUse",
                "$reason",
                "$reason_code",
                None,
                true,
                true,
            )?;
            let delivery = rendered.remove("delivery").ok_or(super::INVALID)?;
            Ok((host.to_owned(), frozen(&delivery)))
        })
        .collect::<Result<_, &'static str>>()?;
    let overlay = pi::outage_overlay("pi", "PostToolUse", None);
    Ok(json!({
        "schema": "hol-guard.hook-offline-availability.v1",
        "authority_repair": crate::transition_files::repair_transport(),
        "launch_approval_outage": crate::hook_launch_approval::outage(),
        "launch_settlement_fields": crate::hook_launch_approval::settlement_fields(),
        "interpreter_layout": interpreter_layout(),
        "manifest_refusals": crate::codex_hook_manifest_refusal::transport(),
        "hook_observations": crate::policy_snapshot_publish::transitions::hook_observation_transport(),
        "event_fields": facts::CLI_EVENT_KEYS,
        "payload_facts": facts::transport(),
        "claude_entry": crate::harness_adapter::claude_session_start_owned::entry_plan(),
        // Old frozen commands must refuse before reading input or starting a resident.
        "stale_codex_bridge": {
            "marker": crate::harness_adapter::FROZEN_BRIDGE_ARG,
            "message": "HOL Guard's Codex hook is out of date. Run `hol-guard repair` to restore protection.",
            "status": 2,
        },
        "cli_input": crate::hook_cli_input::transport(),
        "resident_transport": resident_transport(),
        "adapter_transport": crate::hook_adapter_op::transport(),
        "posture": crate::hook_render_posture::transport(),
        "worker_route_feature": crate::hook_worker_route::FEATURE,
        "worker_routes": crate::hook_worker_route::delivery_plan(),
        "worker_failure": crate::hook_worker_route::failure_plan(),
        "workspace_steps": crate::hook_workspace_convergence::publisher_steps(),
        "launcher": crate::hook_launch_cli::transport_plan(),
        "job_lease": crate::hook_launch_cli::job_lease_plan(),
        "quarantine": crate::hook_launch_cli::quarantine_plan(),
        "contained_authority": crate::contained_test_request::authority_plan(),
        "contained_program": guard_command::contained_program_kind::plan(),
        "pre_tool": crate::resident_hook_handoff::delivery_plan(),
        "worker_aliases": worker_aliases,
        "frozen_envelopes": frozen_families(),
        "worker_fallback": worker_fallback(&offline, &structured)?,
        "default_event": facts::runtime_event(&Map::new()),
        "wire_aliases": prompt_aliases,
        "passive": facts::PASSIVE_EVENTS,
        "passive_prefix": facts::PASSIVE_PREFIX,
        "activity": super::POST_ACTIVITY,
        "outage_protocol": outage_protocol(),
        "cli_worker": super::super::structured_outage::cli_plan()?,
        "outage_delivery": outage_delivery(),
        "reason": super::UNAVAILABLE_REASON,
        "codes": {
            "*": super::unavailable_code("unknown"),
            "PreToolUse": super::unavailable_code("PreToolUse"),
            "PostToolUse": super::unavailable_code("PostToolUse"),
        },
        "permission": offline,
        "stateless_permission": stateless,
        "structured": {"PostToolUse": structured},
        "structured_delivery": structured_delivery_plan(),
        "review_refresh": crate::hook_policy_fence_window_op::refresh_plan(),
        "overlay": overlay,
    }))
}
