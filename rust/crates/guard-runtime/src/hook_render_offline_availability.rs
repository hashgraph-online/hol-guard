//! Fixed replies for workers without a renderer.
use serde_json::{json, Map, Value};

use crate::hook_direct::{lifecycle::PASSTHROUGH_PERMISSION_HARNESSES, pi};
use crate::hook_payload_facts_op as facts;

/// Older renderers omit the pending stamp. A recorded activity takes
/// precedence even when a peer also claims the write is pending.
fn outage_activity() -> Value {
    let mut routes = Map::new();
    for event in super::POST_ACTIVITY.iter().copied().chain(["*"]) {
        let mut actions = Vec::new();
        for recorded in [false, true] {
            for pending in [None, Some(false), Some(true)] {
                actions.push(
                    !recorded && pending.unwrap_or_else(|| super::POST_ACTIVITY.contains(&event)),
                );
            }
        }
        routes.insert(event.to_owned(), json!(actions));
    }
    Value::Object(routes)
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
            Ok((host.to_owned(), delivery))
        })
        .collect::<Result<_, &'static str>>()?;
    let overlay = pi::outage_overlay("pi", "PostToolUse", None);
    Ok(json!({
        "schema": "hol-guard.hook-offline-availability.v1",
        "event_fields": facts::CLI_EVENT_KEYS,
        "worker_routes": crate::hook_worker_route::delivery_plan(),
        "pre_tool": crate::resident_hook_handoff::delivery_plan(),
        "worker_aliases": worker_aliases,
        "default_event": facts::runtime_event(&Map::new()),
        "wire_aliases": prompt_aliases,
        "passive": facts::PASSIVE_EVENTS,
        "passive_prefix": facts::PASSIVE_PREFIX,
        "activity": super::POST_ACTIVITY,
        "outage_activity": outage_activity(),
        "reason": super::UNAVAILABLE_REASON,
        "codes": {
            "*": super::unavailable_code("unknown"),
            "PreToolUse": super::unavailable_code("PreToolUse"),
            "PostToolUse": super::unavailable_code("PostToolUse"),
        },
        "permission": offline,
        "stateless_permission": stateless,
        "structured": {"PostToolUse": structured},
        "structured_delivery": super::structured_delivery_plan(),
        "review_refresh": crate::hook_policy_fence_window_op::refresh_plan(),
        "overlay": overlay,
    }))
}
