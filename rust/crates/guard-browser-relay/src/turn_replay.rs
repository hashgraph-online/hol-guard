//! What a driver hears after the person's turn: which pages and frames there are now.

use std::collections::{HashMap, HashSet};

use serde_json::Value;

use crate::turn_fields::WORLD;

/// Events a driver needs afterwards to know its pages and frames.
const KEPT: [&str; 14] = [
    "Target.attachedToTarget",
    "Target.detachedFromTarget",
    "Target.targetCreated",
    "Target.targetDestroyed",
    "Target.targetInfoChanged",
    "Page.frameAttached",
    "Page.frameDetached",
    "Page.frameNavigated",
    "Page.lifecycleEvent",
    "Page.frameStartedLoading",
    "Page.frameStoppedLoading",
    "Runtime.executionContextCreated",
    "Runtime.executionContextDestroyed",
    "Runtime.executionContextsCleared",
];
/// All that is left of them. A field that is not here is dropped, so a new one never tells the
/// driver what the page said.
const FIELDS: [&str; 41] = [
    "adFrameStatus",
    "attached",
    "auxData",
    "browserContextId",
    "canAccessOpener",
    "context",
    "crossOriginIsolatedContextType",
    "domainAndRegistry",
    "executionContextId",
    "executionContextUniqueId",
    "frame",
    "frameId",
    "gatedAPIFeatures",
    "id",
    "isDefault",
    "loaderId",
    "method",
    "mimeType",
    "name",
    "openerFrameId",
    "openerId",
    "origin",
    "params",
    "parentFrameId",
    "parentId",
    "pid",
    "reason",
    "secureContextType",
    "securityOrigin",
    "sessionId",
    "subtype",
    "targetId",
    "targetInfo",
    "timestamp",
    "title",
    "type",
    "uniqueId",
    "unreachableUrl",
    "url",
    "urlFragment",
    "waitingForDebugger",
];

/// The part of a message of the browser that is kept, if any of it is.
pub(crate) fn kept_part(text: &str) -> Option<Value> {
    let mut event = serde_json::from_str::<Value>(text).ok()?;
    let method = event["method"].as_str()?;
    if !KEPT.contains(&method) || event["params"]["context"]["name"] == WORLD {
        return None;
    }
    strip(&mut event);
    Some(event)
}

/// Leaves only what places a page or a frame. An address loses its query, its fragment and the
/// name in front of its host: a sign-in puts its codes there.
fn strip(value: &mut Value) {
    match value {
        Value::Object(fields) => {
            fields.retain(|name, _| FIELDS.contains(&name.as_str()));
            for (name, value) in fields {
                match (name.as_str(), &mut *value) {
                    ("url" | "unreachableUrl", Value::String(address)) => {
                        *address = place(address);
                    }
                    ("title" | "urlFragment", value) => *value = Value::from(""),
                    // A page may write anything in a frame's name. A context's name is the
                    // driver's own, and it finds its context by it.
                    ("frame", Value::Object(frame)) => {
                        if frame.contains_key("name") {
                            frame.insert("name".to_owned(), Value::from(""));
                        }
                        strip(value);
                    }
                    _ => strip(value),
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(strip),
        _ => {}
    }
}

fn place(address: &str) -> String {
    let address = &address[..address.find(['?', '#']).unwrap_or(address.len())];
    if address.starts_with("about:") {
        return address.to_owned();
    }
    let Some((scheme @ ("http" | "https"), rest)) = address.split_once("://") else {
        return String::new();
    };
    let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let host = host.rsplit_once('@').map_or(host, |(_, host)| host);
    format!("{scheme}://{host}{path}")
}

/// The path of a page the person only passed through may be a sign-in link, so only the pages that
/// are still open keep theirs: the driver can read that address anyway.
pub(crate) fn hide_passed_pages(events: &mut [Value]) {
    let mut open: HashMap<String, String> = HashMap::new();
    for event in events.iter() {
        let params = &event["params"];
        let text = |value: &Value| value.as_str().unwrap_or_default().to_owned();
        match event["method"].as_str().unwrap_or_default() {
            "Page.frameNavigated" => {
                let frame = &params["frame"];
                open.insert(text(&frame["id"]), text(&frame["url"]));
            }
            "Page.frameDetached" => drop(open.remove(&text(&params["frameId"]))),
            "Target.detachedFromTarget" | "Target.targetDestroyed" => {
                open.remove(&text(&params["targetId"]));
            }
            _ => {
                let target = &params["targetInfo"];
                if target.is_object() {
                    open.insert(text(&target["targetId"]), text(&target["url"]));
                }
            }
        }
    }
    let open: HashSet<String> = open.into_values().collect();
    for event in events {
        for part in ["frame", "targetInfo"] {
            for name in ["url", "unreachableUrl"] {
                let address = event.pointer_mut(&format!("/params/{part}/{name}"));
                if let Some(Value::String(address)) = address {
                    if !open.contains(address.as_str()) {
                        *address = site_only(address);
                    }
                }
            }
        }
    }
}

fn site_only(address: &str) -> String {
    let start = address.find("://").map_or(address.len(), |at| at + 3);
    let end = address[start..].find('/').map(|at| start + at + 1);
    address[..end.unwrap_or(address.len())].to_owned()
}
