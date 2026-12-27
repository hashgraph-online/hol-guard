//! Tracks the current origin of each target and frame from the browser's events (ADR 0017).
//!
//! Event fields are page-controlled text: they are read only to learn which origin a later
//! command acts on, never acted on themselves. A target or frame the tracker does not know, one
//! past the caps, or one with a navigation in flight has no origin, so a command on it has no
//! site and no grant covers it.
//!
//! The tracker also keeps the script inventory of each target's main document (BP-T086): the
//! SHA-256 the browser reports in `Debugger.scriptParsed` for each script that runs in the main
//! frame's page world. It is read only when the driver has the debugger on, and it is a fact for a
//! `browser.script-integrity` provider, never a decision input. An inventory past
//! [`SCRIPT_HASHES_PER_TARGET`] is dropped whole, so a provider never sees a partial set.

use std::collections::{BTreeSet, HashMap};

use serde_json::Value;

use crate::caps::{SCRIPT_HASHES_PER_TARGET, TRACKED_FRAMES_PER_TARGET, TRACKED_TARGETS};

/// The URL Chromium commits for its own error page. A web page cannot navigate to it.
const ERROR_PAGE: &str = "chrome-error://";

/// Where the browser said the main frame's load is going.
#[derive(Debug, Default, PartialEq, Eq)]
enum Heading {
    /// It named nothing yet.
    #[default]
    Unnamed,
    Site(String),
    /// It named two sites, or one that cannot be read.
    Unclear,
}

#[derive(Debug, Default)]
struct Target {
    /// It can never show a page.
    pageless: bool,
    /// The main frame's origin, `None` while unknown or opaque.
    origin: Option<String>,
    navigating: bool,
    heading: Heading,
    /// The driver turned the `Page` domain off, so navigations go unreported until the browser
    /// reports a main-frame navigation again.
    blind: bool,
    /// The main frame shows the browser's own error page for a load that did not complete. It
    /// holds no site's content, so it has no origin.
    error_page: bool,
    main_frame: Option<String>,
    frames: HashMap<String, Frame>,
    /// Execution context id -> frame id, and whether it is the frame's page world.
    contexts: HashMap<i64, (String, bool)>,
    /// Hashes of the scripts that ran in the main document's page world.
    scripts: BTreeSet<String>,
    /// More scripts ran than the cap: the inventory is not reported.
    scripts_overflowed: bool,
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

    /// The sessions of every page and frame with its own connection; `None` is the socket's own
    /// page.
    pub(crate) fn page_sessions(&self) -> Vec<Option<String>> {
        let own = self.own_target.as_ref().map(|_| None);
        let pageless = |id| self.targets.get(id).is_some_and(|target| target.pageless);
        let shown = self.sessions.iter().filter(|(_, id)| !pageless(*id));
        let mut sessions: Vec<_> = shown.map(|(key, _)| Some(key.clone())).collect();
        sessions.sort();
        own.into_iter().chain(sessions).collect()
    }

    /// The pages to put in front of the person for a step on `site`, an origin or a domain. The only
    /// page there is when none shows that site, and none at all when Guard would have to guess.
    pub(crate) fn pages_to_show(&self, site: Option<&str>) -> Vec<Option<String>> {
        let mut pages = self.page_sessions();
        let shows = |session: &Option<String>| {
            let origin = self
                .target(session.as_deref())
                .and_then(|target| target.origin.as_deref());
            origin.zip(site).is_some_and(|(origin, site)| {
                let host = origin.split_once("://").map_or(origin, |(_, host)| host);
                let name = host.trim_end_matches(|part: char| part.is_ascii_digit());
                let host = name.strip_suffix(':').unwrap_or(host);
                origin == site
                    || host
                        .strip_suffix(site)
                        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
            })
        };
        if pages.iter().any(shows) {
            pages.retain(shows);
        } else if pages.len() != 1 {
            pages.clear();
        }
        pages
    }

    /// The page `session_id` shows is the browser's own error page, and no navigation is under
    /// way that could replace it.
    pub fn error_page(&self, session_id: Option<&str>) -> bool {
        self.target(session_id)
            .is_some_and(|target| target.error_page && !target.navigating && !target.blind)
    }

    /// The site the page of `scope` is leaving and the site it is moving to, while a load is
    /// under way and both are known. A command that names another frame than the page's own, or a
    /// context whose frame is not known, has neither.
    pub fn moving(&self, scope: Scope<'_>) -> Option<(String, String)> {
        let target = self.target(scope.session_id)?;
        if !target.navigating || target.blind {
            return None;
        }
        let context_frame =
            |context_id| target.contexts.get(&context_id).map(|(id, _)| id.as_str());
        let named = [
            scope.frame_id.map(Some),
            scope.context_id.map(context_frame),
        ];
        let main = target.main_frame.as_deref();
        if named
            .into_iter()
            .flatten()
            .any(|frame| frame.is_none() || frame != main)
        {
            return None;
        }
        match (&target.origin, &target.heading) {
            (Some(from), Heading::Site(to)) => Some((from.clone(), to.clone())),
            _ => None,
        }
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
                if target.contexts.get(&context_id).map(|(id, _)| id.as_str()) != Some(frame_id) {
                    return None;
                }
                Some(frame_id)
            }
            (Some(frame_id), None) => Some(frame_id),
            (None, Some(context_id)) => Some(target.contexts.get(&context_id)?.0.as_str()),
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

    /// The script inventory of the main document a command in `scope` acts on, sorted. Empty when
    /// the command acts on a child frame, the target is navigating, no script was reported, or
    /// the inventory passed the cap.
    pub fn script_hashes(&self, scope: Scope<'_>) -> Vec<String> {
        let Some(target) = self.target(scope.session_id) else {
            return Vec::new();
        };
        let frame_id = match (scope.frame_id, scope.context_id) {
            (Some(frame_id), _) => Some(frame_id),
            (None, Some(context_id)) => target.contexts.get(&context_id).map(|(id, _)| id.as_str()),
            (None, None) => target.main_frame.as_deref(),
        };
        let on_main = frame_id.is_some() && frame_id == target.main_frame.as_deref();
        if !on_main || target.navigating || target.blind || target.scripts_overflowed {
            return Vec::new();
        }
        target.scripts.iter().cloned().collect()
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
                // A child past the cap is untracked and already has no site, and its commit
                // cannot clear a mark, so the main frame stays usable.
                if let Some(entry) = frame_entry(target, frame_id) {
                    entry.navigating = true;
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
                    target.error_page = url.starts_with(ERROR_PAGE);
                    target.navigating = false;
                    target.heading = Heading::Unnamed;
                    target.scripts.clear();
                    target.scripts_overflowed = false;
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
                    note_heading(target, text(params, "url").and_then(origin));
                } else if let Some(entry) = frame_entry(target, frame_id) {
                    entry.navigating = true;
                }
            }
            "Page.frameDetached" => {
                if let Some(frame_id) = text(params, "frameId") {
                    target.frames.remove(frame_id);
                    target.contexts.retain(|_, (frame, _)| frame != frame_id);
                }
            }
            "Runtime.executionContextCreated" => {
                let context = params.get("context");
                let id = context
                    .and_then(|context| context.get("id"))
                    .and_then(Value::as_i64);
                let aux = context.and_then(|context| context.get("auxData"));
                let frame_id = aux.and_then(|aux| text(aux, "frameId"));
                let page_world = aux
                    .and_then(|aux| aux.get("isDefault"))
                    .and_then(Value::as_bool)
                    == Some(true);
                if let (Some(id), Some(frame_id)) = (id, frame_id) {
                    if target.contexts.len() < TRACKED_FRAMES_PER_TARGET {
                        target
                            .contexts
                            .insert(id, (frame_id.to_owned(), page_world));
                    }
                }
            }
            "Debugger.scriptParsed" => note_script(target, params),
            "Runtime.executionContextDestroyed" => {
                if let Some(id) = params.get("executionContextId").and_then(Value::as_i64) {
                    target.contexts.remove(&id);
                }
            }
            "Runtime.executionContextsCleared" => target.contexts.clear(),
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
        target.pageless = text(info, "type").is_some_and(crate::turn::is_pageless);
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

/// Keeps the one site the browser names for a load. A second, different one leaves it unclear until
/// the browser reports which page it committed.
fn note_heading(target: &mut Target, site: Option<String>) {
    target.heading = match (&target.heading, site) {
        (Heading::Unnamed, Some(site)) => Heading::Site(site),
        (Heading::Site(known), Some(site)) if *known == site => Heading::Site(site),
        _ => Heading::Unclear,
    };
}

/// Adds a script the main document's page world ran. A script in a child frame, in an isolated
/// world (an extension or the driver's own), in an unknown context, or with a hash that is not a
/// SHA-256 is not part of the page's inventory.
fn note_script(target: &mut Target, params: &Value) {
    let Some(hash) = text(params, "hash").filter(|hash| sha256_hex(hash)) else {
        return;
    };
    let context = params
        .get("executionContextId")
        .and_then(Value::as_i64)
        .and_then(|id| target.contexts.get(&id));
    let in_page_world = context.is_some_and(|(frame_id, page_world)| {
        *page_world && target.main_frame.as_deref() == Some(frame_id)
    });
    if !in_page_world || target.scripts_overflowed {
        return;
    }
    let hash = hash.to_ascii_lowercase();
    if !target.scripts.contains(&hash) && target.scripts.len() >= SCRIPT_HASHES_PER_TARGET {
        target.scripts.clear();
        target.scripts_overflowed = true;
        return;
    }
    target.scripts.insert(hash);
}

fn sha256_hex(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit())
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
