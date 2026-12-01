//! Tracks the current origin of each target and frame from the browser's events (ADR 0017).
//!
//! Event fields are page-controlled text: they are read only to learn which origin a later
//! command acts on, never acted on themselves. A target or frame the tracker does not know, one
//! past the caps, or one with a navigation in flight has no origin, so a command on it has no
//! site and no grant covers it.

use std::collections::HashMap;
use std::sync::Arc;

use serde_json::Value;

use crate::caps::{TRACKED_FRAMES_PER_TARGET, TRACKED_TARGETS};
use crate::scripts::{note_script, PageScripts, ScriptPlace};

#[derive(Debug, Default)]
struct Target {
    /// The main frame's origin, `None` while unknown or opaque.
    origin: Option<String>,
    navigating: bool,
    /// The driver turned the `Page` domain off, so navigations go unreported until the browser
    /// reports a main-frame navigation again.
    blind: bool,
    main_frame: Option<String>,
    frames: HashMap<String, Frame>,
    /// Execution context id -> frame id.
    contexts: HashMap<i64, String>,
    /// The main frame document's scripts (`scripts.rs`).
    scripts: Arc<PageScripts>,
}

#[derive(Debug, Default)]
struct Frame {
    origin: Option<String>,
    navigating: bool,
}

/// Where a command acts: its target (by flattened session, or the socket's own page) and,
/// when the command names one, a frame or execution context.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Scope<'a> {
    pub session_id: Option<&'a str>,
    pub frame_id: Option<&'a str>,
    pub context_id: Option<i64>,
}

/// Target and frame state for one relayed connection.
#[derive(Debug, Default)]
pub struct Tracker {
    /// The target a command without a session acts on: the page for a page socket, none for the
    /// browser socket.
    own_target: Option<String>,
    targets: HashMap<String, Target>,
    /// Flattened session id -> target id.
    sessions: HashMap<String, String>,
}

impl Tracker {
    /// A tracker for a connection to the browser socket.
    pub fn for_browser() -> Self {
        Self::default()
    }

    /// A tracker for a connection to one page's socket.
    pub fn for_page(target_id: &str) -> Self {
        let mut tracker = Self::default();
        tracker
            .targets
            .insert(target_id.to_owned(), Target::default());
        tracker.own_target = Some(target_id.to_owned());
        tracker
    }

    /// The origin a command in `scope` acts on, or `None` when it has no site.
    pub fn origin(&self, scope: Scope<'_>) -> Option<String> {
        let target = self.target(scope.session_id)?;
        if target.navigating || target.blind {
            return None;
        }
        let frame_id = match (scope.frame_id, scope.context_id) {
            // A command naming both acts where they agree; when they disagree it has no site.
            (Some(frame_id), Some(context_id)) => {
                if target.contexts.get(&context_id).map(String::as_str) != Some(frame_id) {
                    return None;
                }
                Some(frame_id)
            }
            (Some(frame_id), None) => Some(frame_id),
            (None, Some(context_id)) => Some(target.contexts.get(&context_id)?.as_str()),
            (None, None) => None,
        };
        match frame_id {
            Some(frame_id) if target.main_frame.as_deref() != Some(frame_id) => {
                let frame = target.frames.get(frame_id)?;
                if frame.navigating {
                    return None;
                }
                frame.origin.clone()
            }
            _ => target.origin.clone(),
        }
    }

    /// The script inventory of the document in `session_id`'s target, with its origin, or `None`
    /// while the target has no site. The set is shared, not copied.
    pub fn page_scripts(&self, session_id: Option<&str>) -> Option<(String, Arc<PageScripts>)> {
        let target = self.target(session_id)?;
        if target.navigating || target.blind {
            return None;
        }
        Some((target.origin.clone()?, Arc::clone(&target.scripts)))
    }

    /// Marks the frame a forwarded navigation acts on as navigating: the named child frame, or
    /// else the target's main frame. The mark clears when the browser reports the navigation
    /// committed.
    pub fn note_navigation(&mut self, session_id: Option<&str>, frame_id: Option<&str>) {
        let Some(target) = self.target_mut(session_id) else {
            return;
        };
        match (frame_id, target.main_frame.as_deref()) {
            (Some(frame_id), Some(main)) if frame_id != main => {
                match frame_entry(target, frame_id) {
                    Some(entry) => entry.navigating = true,
                    // A frame past the cap cannot be marked, so the whole target is.
                    None => target.navigating = true,
                }
            }
            _ => target.navigating = true,
        }
    }

    /// Marks `session_id`'s target blind after the driver turns the `Page` domain off: its origin
    /// is unknown until the browser reports a main-frame navigation again.
    pub fn note_page_disabled(&mut self, session_id: Option<&str>) {
        if let Some(target) = self.target_mut(session_id) {
            target.blind = true;
        }
    }

    /// Reads one event from the browser.
    pub fn observe(&mut self, method: &str, params: &Value, session_id: Option<&str>) {
        match method {
            "Target.targetCreated" | "Target.targetInfoChanged" => {
                self.target_info(params.get("targetInfo"))
            }
            "Target.attachedToTarget" => {
                let info = params.get("targetInfo");
                self.target_info(info);
                let target_id = info.and_then(|info| text(info, "targetId"));
                if let (Some(session), Some(target_id)) = (text(params, "sessionId"), target_id) {
                    if self.targets.contains_key(target_id) && self.sessions.len() < TRACKED_TARGETS
                    {
                        self.sessions
                            .insert(session.to_owned(), target_id.to_owned());
                    }
                }
            }
            "Target.detachedFromTarget" => {
                if let Some(session) = text(params, "sessionId") {
                    self.sessions.remove(session);
                }
            }
            "Target.targetDestroyed" => {
                if let Some(target_id) = text(params, "targetId") {
                    self.targets.remove(target_id);
                    self.sessions.retain(|_, target| target != target_id);
                }
            }
            _ => self.observe_page(method, params, session_id),
        }
    }

    fn observe_page(&mut self, method: &str, params: &Value, session_id: Option<&str>) {
        let Some(target) = self.target_mut(session_id) else {
            return;
        };
        match method {
            "Page.frameNavigated" => {
                let Some(frame) = params.get("frame") else {
                    return;
                };
                let (Some(frame_id), Some(url)) = (text(frame, "id"), text(frame, "url")) else {
                    return;
                };
                if frame.get("parentId").is_none() {
                    target.main_frame = Some(frame_id.to_owned());
                    target.origin = origin(url);
                    target.navigating = false;
                    target.scripts = Arc::default();
                    target.blind = false;
                } else if let Some(entry) = frame_entry(target, frame_id) {
                    entry.origin = origin(url);
                    entry.navigating = false;
                }
            }
            "Page.frameStartedNavigating"
            | "Page.frameRequestedNavigation"
            | "Page.frameScheduledNavigation" => {
                let Some(frame_id) = text(params, "frameId") else {
                    return;
                };
                if target
                    .main_frame
                    .as_deref()
                    .is_none_or(|main| main == frame_id)
                {
                    target.navigating = true;
                } else if let Some(entry) = frame_entry(target, frame_id) {
                    entry.navigating = true;
                }
            }
            "Page.frameDetached" => {
                if let Some(frame_id) = text(params, "frameId") {
                    target.frames.remove(frame_id);
                    target.contexts.retain(|_, frame| frame != frame_id);
                }
            }
            "Runtime.executionContextCreated" => {
                let context = params.get("context");
                let id = context
                    .and_then(|context| context.get("id"))
                    .and_then(Value::as_i64);
                let frame_id = context
                    .and_then(|context| context.get("auxData"))
                    .and_then(|aux| text(aux, "frameId"));
                if let (Some(id), Some(frame_id)) = (id, frame_id) {
                    if target.contexts.len() < TRACKED_FRAMES_PER_TARGET {
                        target.contexts.insert(id, frame_id.to_owned());
                    }
                }
            }
            "Runtime.executionContextDestroyed" => {
                if let Some(id) = params.get("executionContextId").and_then(Value::as_i64) {
                    target.contexts.remove(&id);
                }
            }
            "Runtime.executionContextsCleared" => target.contexts.clear(),
            "Debugger.scriptParsed" => {
                let place = script_place(target, params);
                note_script(&mut target.scripts, params, place);
            }
            _ => {}
        }
    }

    fn target_info(&mut self, info: Option<&Value>) {
        let Some(info) = info else {
            return;
        };
        let Some(target_id) = text(info, "targetId") else {
            return;
        };
        if !self.targets.contains_key(target_id) && self.targets.len() >= TRACKED_TARGETS {
            return;
        }
        let target = self.targets.entry(target_id.to_owned()).or_default();
        let reported = text(info, "url").and_then(origin);
        if target.main_frame.is_none() {
            // Before the first committed navigation the target's own URL is all there is.
            target.origin = reported;
        } else if reported != target.origin {
            // The target moved to another origin without a frame event the tracker saw: it has
            // no site until the browser reports the main frame's navigation.
            target.origin = None;
        }
    }

    fn target(&self, session_id: Option<&str>) -> Option<&Target> {
        let target_id = match session_id {
            Some(session) => self.sessions.get(session)?,
            None => self.own_target.as_ref()?,
        };
        self.targets.get(target_id)
    }

    fn target_mut(&mut self, session_id: Option<&str>) -> Option<&mut Target> {
        let target_id = match session_id {
            Some(session) => self.sessions.get(session)?,
            None => self.own_target.as_ref()?,
        };
        self.targets.get_mut(target_id)
    }
}

/// Where a parsed script runs: its execution context's frame, against the target's main frame.
fn script_place(target: &Target, params: &Value) -> ScriptPlace {
    let frame = params
        .get("executionContextId")
        .and_then(Value::as_i64)
        .and_then(|id| target.contexts.get(&id));
    match (frame, target.main_frame.as_deref()) {
        (Some(frame), Some(main)) if frame == main => ScriptPlace::MainFrame,
        (Some(_), Some(_)) => ScriptPlace::Subframe,
        _ => ScriptPlace::Unknown,
    }
}

fn frame_entry<'a>(target: &'a mut Target, frame_id: &str) -> Option<&'a mut Frame> {
    if !target.frames.contains_key(frame_id) && target.frames.len() >= TRACKED_FRAMES_PER_TARGET {
        return None;
    }
    Some(target.frames.entry(frame_id.to_owned()).or_default())
}

fn text<'a>(value: &'a Value, field: &str) -> Option<&'a str> {
    value.get(field).and_then(Value::as_str)
}

/// The origin of an `http` or `https` URL: lowercase scheme and host, and the port when it is
/// not the scheme's default. Any other URL is opaque and has no origin.
pub fn origin(url: &str) -> Option<String> {
    // A browser reads `\` as `/` and drops tabs and line breaks in a web URL, so a URL holding one
    // may reach a different host than a plain reading names: it has no site.
    if url
        .bytes()
        .any(|byte| matches!(byte, b'\\' | b'\t' | b'\n' | b'\r'))
    {
        return None;
    }
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "http" => "80",
        "https" => "443",
        _ => return None,
    };
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let (host, port) = match host_port.rfind(':') {
        Some(index) if !host_port[index..].contains(']') => {
            (&host_port[..index], Some(&host_port[index + 1..]))
        }
        _ => (host_port, None),
    };
    if host.is_empty()
        || host
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control() || byte == b'%')
    {
        // A browser decodes a percent-escaped host, so its site is not the text read here.
        return None;
    }
    let host = host.to_ascii_lowercase();
    match port {
        None | Some("") => Some(format!("{scheme}://{host}")),
        Some(port) if port == default_port => Some(format!("{scheme}://{host}")),
        Some(port) if port.bytes().all(|byte| byte.is_ascii_digit()) && port.len() <= 5 => {
            Some(format!("{scheme}://{host}:{port}"))
        }
        Some(_) => None,
    }
}
