//! Driver commands: parsing, the facts a decision needs, and the hold answer.
//!
//! The relay decides nothing itself. [`facts`] reduces a command to its method and site, and a
//! [`RelayDecider`] (the runtime, through the browser action model) answers forward or hold. A
//! held command is answered with the protocol error from ADR 0017 and never forwarded.

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::downloads::Download;
use crate::page_gate::PageLoad;
use crate::targets::{origin, Scope, Tracker};

/// Longest method name the relay accepts.
const MAX_METHOD_BYTES: usize = 128;
/// Longest hold reason put on the wire.
const MAX_REASON_CHARS: usize = 120;

/// Commands whose destination is the URL they carry. They are decided on that URL's origin, and
/// the target counts as navigating once one is forwarded.
const URL_BEARING: [&str; 2] = ["Page.navigate", NEW_TAB];
/// Opens a tab on the address it names.
pub(crate) const NEW_TAB: &str = "Target.createTarget";
/// Commands that start a navigation without naming a URL.
const NAVIGATING: [&str; 2] = ["Page.reload", "Page.navigateToHistoryEntry"];
/// Parameters that pick a context, call frame, object or node the tracker cannot place. The
/// object, node or paused frame may live in a cross-origin frame, so a command naming one has no
/// site. Any key ending in one of [`UNPLACED_SUFFIXES`] counts too (`promiseObjectId`,
/// `prototypeObjectId`, and ones the protocol adds later).
const UNPLACED_SELECTORS: [&str; 2] = ["uniqueContextId", "callFrameId"];
/// Key endings that name a remote object or a DOM node.
const UNPLACED_SUFFIXES: [&str; 6] = [
    "objectId", "ObjectId", "nodeId", "NodeId", "nodeIds", "NodeIds",
];

/// One command from the driver.
#[derive(Clone, Debug, PartialEq)]
pub struct Command {
    pub id: u64,
    pub method: String,
    pub session_id: Option<String>,
    pub params: Map<String, Value>,
}

/// Why a driver message is not a command the relay can decide. Each closes the connection: a
/// message without a usable id cannot be answered, so it cannot be held either.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommandError {
    NotJson,
    NotObject,
    MissingId,
    InvalidMethod,
    InvalidSession,
    InvalidParams,
}

/// What a decision is made on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandFacts {
    pub method: String,
    /// The origin the command acts on: the destination for a URL-bearing command, else the
    /// current origin of its frame or target. `None` means no site, so no grant covers it.
    pub site: Option<String>,
    /// The command names a destination URL.
    pub url_bearing: bool,
    /// The destination URL itself, for a URL-bearing command whose `url` is a string of at most
    /// [`MAX_DESTINATION_BYTES`]. The decision reads its scheme (a `javascript:` URL runs script).
    pub destination: Option<String>,
    /// The `page.script_hashes` fact: the sorted SHA-256 inventory of the main document the
    /// command acts on, when the command has a site and the browser reported one. A provider
    /// fact, never a decision input. Empty for a URL-bearing command.
    pub script_hashes: Vec<String>,
    /// Lowercase hex SHA-256 of the command's `params` as relayed. An approval of a command that
    /// runs script binds this, so a different script asks again.
    pub params_digest: String,
    /// The origin of the page the command's session shows, whatever object, node or frame the
    /// command names. `None` while it is unknown, and for a URL-bearing command, which leaves its
    /// page. A command with no `site` of its own is still known to act inside this page.
    pub page_site: Option<String>,
    /// The second half of an input the driver already started: a key, button or touch going up.
    /// The first half may have moved the page.
    pub input_release: bool,
    /// The command's session shows the browser's own error page, which holds no site's content.
    /// Always false for a URL-bearing command.
    pub error_page: bool,
    /// The site the session's page is leaving and the one site the browser said it is moving to,
    /// while that load is under way: the command acts on one of the two. `None` when no load is
    /// under way, either site is unknown, or the browser named more than one destination.
    pub moving: Option<(String, String)>,
}

/// Longest destination URL carried into a decision; a longer one is decided with none.
pub const MAX_DESTINATION_BYTES: usize = 8 * 1024;

/// A decision on one command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayDecision {
    Forward,
    /// Answer with the hold error. The reason is short operator text, never page text.
    Hold {
        reason: String,
    },
}

/// Decides commands. The runtime implements this with the tool-call layer's browser model.
pub trait RelayDecider {
    fn decide(&mut self, facts: &CommandFacts) -> RelayDecision;

    /// Decides a top-level page load of a browser the relay started, whatever caused it: a link, a
    /// script, a timer, a form, a redirect or the driver. A hold fails the load at once.
    fn page_load(&mut self, load: &PageLoad) -> RelayDecision {
        self.decide(&load.facts())
    }

    /// The cookies the browser gets before the forwarded page load `load` leaves, as
    /// `Network.setCookie` takes each of them.
    fn sign_in_for(&mut self, _load: &PageLoad) -> Vec<Value> {
        Vec::new()
    }

    /// Decides a download of a browser the relay started, once it is complete in the holding
    /// folder. Anything but `Forward` deletes the file. A decider that knows nothing of downloads
    /// refuses them.
    fn download(&mut self, _download: &Download) -> RelayDecision {
        RelayDecision::Hold {
            reason: String::new(),
        }
    }

    /// An allowed download now sits at `path`, where the driver will find it.
    fn downloaded(&mut self, _download: &Download, _path: &std::path::Path) {}
}

/// Parses one text message from the driver as a command.
pub fn parse_command(text: &str) -> Result<Command, CommandError> {
    let value: Value = serde_json::from_str(text).map_err(|_| CommandError::NotJson)?;
    let Value::Object(mut object) = value else {
        return Err(CommandError::NotObject);
    };
    let id = object
        .get("id")
        .and_then(Value::as_u64)
        .ok_or(CommandError::MissingId)?;
    let method = match object.get("method") {
        Some(Value::String(method)) if valid_method(method) => method.clone(),
        _ => return Err(CommandError::InvalidMethod),
    };
    let session_id = match object.get("sessionId") {
        None => None,
        Some(Value::String(session)) if !session.is_empty() && session.len() <= 128 => {
            Some(session.clone())
        }
        Some(_) => return Err(CommandError::InvalidSession),
    };
    let params = match object.remove("params") {
        None => Map::new(),
        Some(Value::Object(params)) => params,
        Some(_) => return Err(CommandError::InvalidParams),
    };
    Ok(Command {
        id,
        method,
        session_id,
        params,
    })
}

/// The facts a decision on `command` needs, from the tracker's current state.
pub fn facts(command: &Command, tracker: &Tracker) -> CommandFacts {
    let url_bearing = URL_BEARING.contains(&command.method.as_str());
    let url = command
        .params
        .get("url")
        .and_then(Value::as_str)
        .filter(|_| url_bearing);
    let destination = url.filter(|url| url.len() <= MAX_DESTINATION_BYTES);
    let scope = Scope {
        session_id: command.session_id.as_deref(),
        frame_id: command.params.get("frameId").and_then(Value::as_str),
        context_id: command
            .params
            .get("contextId")
            .or_else(|| command.params.get("executionContextId"))
            .and_then(Value::as_i64),
    };
    let placed = !url_bearing && !command.params.keys().any(|key| unplaced_selector(key));
    let site = if url_bearing {
        // The site comes from the whole URL, so an oversized one still names where it goes.
        url.and_then(origin)
    } else if placed {
        tracker.origin(scope)
    } else {
        None
    };
    let script_hashes = if placed && site.is_some() {
        tracker.script_hashes(scope)
    } else {
        Vec::new()
    };
    let page_site = if url_bearing {
        None
    } else {
        tracker.origin(Scope {
            session_id: command.session_id.as_deref(),
            frame_id: None,
            context_id: None,
        })
    };
    CommandFacts {
        method: command.method.clone(),
        site,
        url_bearing,
        destination: destination.map(str::to_owned),
        script_hashes,
        params_digest: params_digest(&command.params),
        page_site,
        input_release: input_release(command),
        error_page: !url_bearing && tracker.error_page(command.session_id.as_deref()),
        moving: (!url_bearing).then(|| tracker.moving(scope)).flatten(),
    }
}

/// Whether the command lets go of a key, a mouse button or a touch.
fn input_release(command: &Command) -> bool {
    command.method.starts_with("Input.dispatch")
        && matches!(
            command.params.get("type").and_then(Value::as_str),
            Some("keyUp" | "mouseReleased" | "touchEnd")
        )
}

/// Lowercase hex SHA-256 of `params` serialized as JSON.
pub fn params_digest(params: &Map<String, Value>) -> String {
    let text = serde_json::to_vec(params).unwrap_or_default();
    Sha256::digest(&text)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Updates the tracker for a command the relay forwards.
pub fn note_forwarded(command: &Command, tracker: &mut Tracker) {
    let method = command.method.as_str();
    if method == "Page.navigate" || NAVIGATING.contains(&method) {
        // Only `Page.navigate` declares a `frameId`; every other navigation acts on the page.
        let frame_id = if method == "Page.navigate" {
            command.params.get("frameId").and_then(Value::as_str)
        } else {
            None
        };
        tracker.note_navigation(command.session_id.as_deref(), frame_id);
    } else if method == "Page.disable" {
        tracker.note_page_disabled(command.session_id.as_deref());
    }
}

/// The answer to a held command (ADR 0017), carrying the command's session when it has one.
pub fn hold_reply(command: &Command, reason: &str) -> String {
    let reason: String = reason
        .chars()
        .filter(|character| !character.is_control())
        .take(MAX_REASON_CHARS)
        .collect();
    let mut reply = json!({
        "id": command.id,
        "error": {"code": -32000, "message": format!("Held by HOL Guard: {reason}")},
    });
    if let (Some(session), Value::Object(object)) = (&command.session_id, &mut reply) {
        object.insert("sessionId".to_owned(), Value::String(session.clone()));
    }
    reply.to_string()
}

fn unplaced_selector(key: &str) -> bool {
    UNPLACED_SELECTORS.contains(&key) || UNPLACED_SUFFIXES.iter().any(|end| key.ends_with(end))
}

fn valid_method(method: &str) -> bool {
    let Some((domain, name)) = method.split_once('.') else {
        return false;
    };
    method.len() <= MAX_METHOD_BYTES
        && !domain.is_empty()
        && !name.is_empty()
        && domain.bytes().all(|byte| byte.is_ascii_alphanumeric())
        && name.bytes().all(|byte| byte.is_ascii_alphanumeric())
}
