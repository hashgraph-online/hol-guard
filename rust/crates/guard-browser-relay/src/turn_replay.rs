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
    let mut open = OpenPages::default();
    for event in events.iter() {
        open.hear(event);
    }
    let open: HashSet<String> = open.pages.into_values().map(|page| page.url).collect();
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

/// What the pages that are still open show, by the id of their target or frame.
#[derive(Default)]
struct OpenPages {
    pages: HashMap<String, OpenPage>,
    /// The target each connection to a page belongs to.
    targets: HashMap<String, String>,
}

struct OpenPage {
    url: String,
    /// The frame this one is in.
    within: Option<String>,
    /// The connection that told of it.
    session: Option<String>,
}

impl OpenPages {
    fn hear(&mut self, event: &Value) {
        let params = &event["params"];
        let text = |value: &Value| value.as_str().map(str::to_owned);
        let session = text(&event["sessionId"]);
        match event["method"].as_str().unwrap_or_default() {
            "Page.frameNavigated" => {
                let frame = &params["frame"];
                if let Some(id) = text(&frame["id"]) {
                    // The frames it had went with its page.
                    self.close(|page, _| page == id);
                    let page = OpenPage {
                        url: text(&frame["url"]).unwrap_or_default(),
                        within: text(&frame["parentId"]),
                        session,
                    };
                    self.pages.insert(id, page);
                }
            }
            "Page.frameDetached" => {
                let gone = text(&params["frameId"]);
                self.close(|page, _| Some(page) == gone.as_deref());
            }
            "Target.detachedFromTarget" | "Target.targetDestroyed" => {
                // Either may name the target only by the connection to it.
                let session = text(&params["sessionId"]);
                let known = session.as_ref().and_then(|key| self.targets.remove(key));
                let target = text(&params["targetId"]).or(known);
                self.close(|page, shown| {
                    Some(page) == target.as_deref()
                        || (session.is_some() && shown.session == session)
                });
            }
            method => {
                let target = &params["targetInfo"];
                let Some(id) = text(&target["targetId"]) else {
                    return;
                };
                if method == "Target.attachedToTarget" {
                    if let Some(session) = text(&params["sessionId"]) {
                        self.targets.insert(session, id.clone());
                    }
                }
                let url = text(&target["url"]).unwrap_or_default();
                let page = self.pages.entry(id).or_insert_with(|| OpenPage {
                    url: String::new(),
                    within: text(&target["parentFrameId"]),
                    session: None,
                });
                page.url = url;
            }
        }
    }

    /// Forgets the pages `is_gone` names, and every frame in them.
    fn close(&mut self, is_gone: impl Fn(&str, &OpenPage) -> bool) {
        let mut gone: HashSet<String> = self
            .pages
            .iter()
            .filter(|(id, page)| is_gone(id, page))
            .map(|(id, _)| id.clone())
            .collect();
        while !gone.is_empty() {
            self.pages.retain(|id, _| !gone.contains(id));
            gone = self
                .pages
                .iter()
                .filter(|(_, page)| page.within.as_ref().is_some_and(|id| gone.contains(id)))
                .map(|(id, _)| id.clone())
                .collect();
        }
    }
}

fn site_only(address: &str) -> String {
    let start = address.find("://").map_or(address.len(), |at| at + 3);
    let end = address[start..].find('/').map(|at| start + at + 1);
    address[..end.unwrap_or(address.len())].to_owned()
}
