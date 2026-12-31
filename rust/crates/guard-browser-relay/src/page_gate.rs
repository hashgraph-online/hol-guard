//! Pauses top-level page loads in a browser Guard started (BPN-T058, ADR 0026 section 1).
//!
//! The gate is Guard's own second DevTools connection to that browser, so the driver's connection
//! and its request interception are left alone. It attaches to every tab, halts a new tab until
//! the pause is in place, and gets each document request before it is sent. A frame inside a page
//! is continued. A top-level load is decided: continued, or failed at once with the review left
//! open, because a driver gives up on a step whose load is held for long.
//!
//! [`PageGate::attach`] returns only when every open tab is covered. Once the gate stops, nothing
//! decides page loads, so the caller closes the driver's connection with it.

use std::collections::HashMap;
use std::net::TcpStream;
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;

use serde_json::{json, Map, Value};

use crate::caps::TRACKED_TARGETS;
use crate::command::{
    params_digest, CommandFacts, RelayDecider, RelayDecision, MAX_DESTINATION_BYTES, NEW_TAB,
};
use crate::downloads::Downloads;
use crate::fills::Fills;
use crate::frame::Sender;
use crate::message::Message;
use crate::targets::origin;
use crate::wire::{Reader, Stop, Writer};

/// The only address a new tab may open on: the browser requests any other before the gate is
/// attached to the tab.
const BLANK_PAGE: &str = "about:blank";
/// The answer to a driver that opens a tab on an address.
const OPEN_BLANK: &str = "open a blank tab first, then go to the address";

/// More than a browser keeps for one site.
const MAX_COOKIES: usize = 200;

/// What a page sends in the body of a request.
#[derive(Clone, Default, PartialEq, Eq)]
pub enum FormBody {
    #[default]
    Nothing,
    Text(String),
    /// The browser says there is a body and does not show it.
    Unread,
}

impl FormBody {
    pub(crate) fn of(params: &Value) -> Self {
        let has = params.pointer("/request/hasPostData") == Some(&Value::Bool(true));
        match params.pointer("/request/postData").and_then(Value::as_str) {
            Some(text) => Self::Text(text.to_owned()),
            None if has => Self::Unread,
            None => Self::Nothing,
        }
    }
}

/// Never shows the text: it may hold what the person typed.
impl std::fmt::Debug for FormBody {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(match self {
            Self::Nothing => "Nothing",
            Self::Text(_) => "Text",
            Self::Unread => "Unread",
        })
    }
}

/// One top-level page load the browser paused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PageLoad {
    /// The address the page is about to request.
    pub url: String,
    /// The HTTP method: `POST` for a submitted form.
    pub method: String,
    /// The site that sent a form, as the browser names it in the request's `Origin` header.
    /// `None` when the request has no such header or hides it (`null`).
    pub source: Option<String>,
    /// A server answered the load before this one with a redirect to here.
    pub redirected: bool,
    /// The browser's own name for the set of tabs that share their cookies with this one.
    pub context: String,
    /// What the page sends along with the address.
    pub body: FormBody,
}

impl PageLoad {
    /// Whether the address or the form takes a secret Guard typed to a site it was not typed on.
    /// A body nobody can read counts when there is such a secret.
    pub fn takes_a_secret(&self, fills: &Fills, own_site: impl Fn(&str) -> bool) -> bool {
        let body = match &self.body {
            FormBody::Nothing => false,
            FormBody::Text(sent) => fills.carried(sent, &own_site).is_some(),
            FormBody::Unread => fills.typed_for_another(&own_site),
        };
        body || fills.carried(&self.url, &own_site).is_some()
    }

    /// The load as the navigation command that asks for the same thing.
    pub fn facts(&self) -> CommandFacts {
        let mut params = Map::new();
        params.insert("url".to_owned(), Value::String(self.url.clone()));
        if self.method != "GET" {
            params.insert("method".to_owned(), Value::String(self.method.clone()));
        }
        CommandFacts {
            method: "Page.navigate".to_owned(),
            site: origin(&self.url),
            url_bearing: true,
            destination: Some(self.url.clone()).filter(|url| url.len() <= MAX_DESTINATION_BYTES),
            script_hashes: Vec::new(),
            params_digest: params_digest(&params),
            page_site: None,
            input_release: false,
            error_page: false,
            moving: None,
        }
    }
}

/// The driver's decider while a gate runs. It refuses the one command whose page load the gate
/// cannot pause.
pub(crate) struct Gated(pub(crate) Box<dyn RelayDecider>);

impl RelayDecider for Gated {
    fn decide(&mut self, facts: &CommandFacts) -> RelayDecision {
        if facts.method == NEW_TAB && facts.destination.as_deref() != Some(BLANK_PAGE) {
            return RelayDecision::Hold {
                reason: OPEN_BLANK.to_owned(),
            };
        }
        self.0.decide(facts)
    }
}

/// The target an attached session shows, and the tabs it shares its cookies with.
struct Tab {
    target: String,
    context: String,
}

/// A tab whose pause was asked for and not confirmed yet.
struct Opening {
    session: String,
    /// The tab is halted until the gate lets it run.
    halted: bool,
}

/// Guard's own connection to one browser.
pub(crate) struct PageGate {
    reader: Reader,
    writer: Writer,
    /// The target each attached session shows. Its main frame has the same id.
    pages: HashMap<String, Tab>,
    opening: HashMap<u64, Opening>,
    next_id: u64,
    /// The gate is still covering the tabs that were open when it connected.
    attaching: bool,
    /// The holding folder's downloads, decided here until the driver hears them itself.
    downloads: Option<Arc<Downloads>>,
}

impl PageGate {
    /// Attaches to every tab of the browser behind `stream`, an open browser socket. `None` when
    /// any open tab could not be covered. With `downloads`, it first sends every download to the
    /// holding folder those settings name (BPN-T062): Chrome follows the last connection that
    /// chose, so the gate chooses before the driver can send a command, and `None` when the
    /// browser refuses.
    pub(crate) fn attach(
        stream: TcpStream,
        leftover: Vec<u8>,
        downloads: Option<Value>,
    ) -> Option<Self> {
        let writer = Writer::new(stream.try_clone().ok()?, true);
        let reader = Reader::new(
            stream,
            leftover,
            Sender::Server,
            Arc::new(AtomicUsize::new(0)),
        );
        let mut gate = Self {
            reader,
            writer,
            pages: HashMap::new(),
            opening: HashMap::new(),
            next_id: 0,
            attaching: true,
            downloads: None,
        };
        let params = json!({
            "autoAttach": true,
            "waitForDebuggerOnStart": true,
            "flatten": true,
            "filter": [{"type": "page"}, {"type": "tab", "exclude": true}, {"exclude": true}],
        });
        let holding = match downloads {
            Some(behavior) => Some(
                gate.send(crate::downloads::DOWNLOAD_BEHAVIOR, behavior, None)
                    .ok()?,
            ),
            None => None,
        };
        let attached = gate.send("Target.setAutoAttach", params, None).ok()?;
        // No decider runs yet, so a load that starts while the gate attaches is failed.
        let mut refuse = RefuseLoads;
        let mut listed = false;
        let mut held = holding.is_none();
        while !listed || !held || !gate.opening.is_empty() {
            let message = gate.next_message().ok()?;
            let id = message.get("id").and_then(Value::as_u64);
            if id.is_some() && id == holding {
                message.get("result")?;
                held = true;
                continue;
            }
            if id == Some(attached) {
                message.get("result")?;
                listed = true;
                continue;
            }
            gate.handle(&message, &mut refuse).ok()?;
        }
        gate.attaching = false;
        Some(gate)
    }

    /// A handle that ends [`PageGate::run`] from another thread.
    pub(crate) fn socket(&self) -> std::io::Result<TcpStream> {
        self.reader.socket()
    }

    /// Decides the downloads only this connection hears (BPN-T062): those that finish before the
    /// driver chooses a folder of its own.
    pub(crate) fn with_downloads(mut self, downloads: Option<Arc<Downloads>>) -> Self {
        self.downloads = downloads;
        self
    }

    /// Decides page loads until the connection ends or the browser breaks the protocol. A page may
    /// stay quiet for as long as it likes.
    pub(crate) fn run(mut self, decider: &mut dyn RelayDecider) {
        if self.reader.wait_without_limit().is_err() {
            return self.writer.shutdown();
        }
        while let Ok(message) = self.next_message() {
            if self.handle(&message, decider).is_err() {
                // The driver loses its browser with the gate, so say which step ended it.
                let step = message
                    .get("method")
                    .and_then(Value::as_str)
                    .unwrap_or("an answer");
                let refusal = message.pointer("/error/message").and_then(Value::as_str);
                let refusal: String = refusal.unwrap_or("").chars().take(160).collect();
                eprintln!("hol-guard browser relay: page protection stopped at {step} {refusal}");
                break;
            }
        }
        self.writer.shutdown();
    }

    fn send(&mut self, method: &str, params: Value, session: Option<&str>) -> std::io::Result<u64> {
        self.next_id += 1;
        let mut command = json!({"id": self.next_id, "method": method, "params": params});
        if let Some(session) = session {
            command["sessionId"] = json!(session);
        }
        self.writer.send(&Message::Text(command.to_string()))?;
        Ok(self.next_id)
    }

    fn next_message(&mut self) -> Result<Value, Stop> {
        loop {
            match self.reader.next()? {
                Message::Text(text) => {
                    return serde_json::from_str(&text).map_err(|_| Stop::Closed);
                }
                Message::Ping(payload) => self.writer.send(&Message::Pong(payload))?,
                Message::Pong(_) => {}
                Message::Binary(_) | Message::Close(_) => return Err(Stop::Closed),
            }
        }
    }

    fn handle(&mut self, message: &Value, decider: &mut dyn RelayDecider) -> Result<(), Stop> {
        if let Some(id) = message.get("id").and_then(Value::as_u64) {
            return self.answered(id, message.get("result").is_some());
        }
        let params = message.get("params").unwrap_or(&Value::Null);
        let text = |pointer: &str| params.pointer(pointer).and_then(Value::as_str);
        match message.get("method").and_then(Value::as_str) {
            Some("Target.attachedToTarget") => {
                let (Some(session), Some(target)) =
                    (text("/sessionId"), text("/targetInfo/targetId"))
                else {
                    return Err(Stop::Closed);
                };
                let halted = params.get("waitingForDebugger") == Some(&Value::Bool(true));
                let context = text("/targetInfo/browserContextId").unwrap_or_default();
                let tab = Tab {
                    target: target.to_owned(),
                    context: context.to_owned(),
                };
                self.opened(session, tab, halted)
            }
            Some("Target.detachedFromTarget") => {
                if let Some(session) = text("/sessionId") {
                    self.pages.remove(session);
                    self.opening.retain(|_, tab| tab.session != session);
                }
                Ok(())
            }
            Some("Fetch.requestPaused") => {
                let session = message.get("sessionId").and_then(Value::as_str);
                self.paused(params, session, decider)
            }
            _ => {
                if let Some(downloads) = &self.downloads {
                    downloads.observe_gate(message);
                }
                Ok(())
            }
        }
    }

    fn opened(&mut self, session: &str, tab: Tab, halted: bool) -> Result<(), Stop> {
        if self.pages.len() >= TRACKED_TARGETS {
            return Err(Stop::Closed);
        }
        self.pages.insert(session.to_owned(), tab);
        let params = json!({
            "patterns": [{"resourceType": "Document", "requestStage": "Request"}],
        });
        let id = self.send("Fetch.enable", params, Some(session))?;
        let session = session.to_owned();
        self.opening.insert(id, Opening { session, halted });
        Ok(())
    }

    /// The browser answered command `id`. A tab whose pause is in place may run. A tab whose pause
    /// was refused stays halted, and one that is already running ends the gate. While the gate
    /// attaches, any refused pause fails the attachment, so the driver is never connected to a
    /// tab it cannot use.
    fn answered(&mut self, id: u64, accepted: bool) -> Result<(), Stop> {
        let Some(tab) = self.opening.remove(&id) else {
            return Ok(());
        };
        match (accepted, tab.halted) {
            (true, true) => {
                self.send(
                    "Runtime.runIfWaitingForDebugger",
                    json!({}),
                    Some(&tab.session),
                )?;
                Ok(())
            }
            (false, true) if self.attaching => Err(Stop::Closed),
            (true, false) | (false, true) => Ok(()),
            (false, false) => Err(Stop::Closed),
        }
    }

    fn paused(
        &mut self,
        params: &Value,
        session: Option<&str>,
        decider: &mut dyn RelayDecider,
    ) -> Result<(), Stop> {
        let text = |pointer: &str| params.pointer(pointer).and_then(Value::as_str);
        let Some(request) = text("/requestId") else {
            return Err(Stop::Closed);
        };
        let tab = session.and_then(|session| self.pages.get(session));
        let mut sign_in = Vec::new();
        let go = match (tab, text("/frameId"), text("/request/url")) {
            (Some(tab), Some(frame), Some(_)) if frame != tab.target => true,
            (Some(tab), Some(_), Some(url)) => {
                let load = PageLoad {
                    url: url.to_owned(),
                    method: text("/request/method").unwrap_or_default().to_owned(),
                    source: source_site(params.pointer("/request/headers")),
                    redirected: text("/redirectedRequestId").is_some(),
                    context: tab.context.clone(),
                    body: FormBody::of(params),
                };
                let go = decider.page_load(&load) == RelayDecision::Forward;
                if go {
                    sign_in = decider.sign_in_for(&load);
                }
                go
            }
            _ => false,
        };
        // Chrome runs a page's commands in order, so the held load leaves with the cookies. One
        // command for each, so that one cookie Chrome refuses does not lose the others.
        for cookie in sign_in.into_iter().take(MAX_COOKIES) {
            self.send("Network.setCookie", cookie, session)?;
        }
        let (method, params) = if go {
            ("Fetch.continueRequest", json!({"requestId": request}))
        } else {
            (
                "Fetch.failRequest",
                json!({"requestId": request, "errorReason": "BlockedByClient"}),
            )
        };
        self.send(method, params, session)?;
        Ok(())
    }
}

/// The origin in a paused request's `Origin` header.
fn source_site(headers: Option<&Value>) -> Option<String> {
    let headers = headers?.as_object()?;
    let (_, value) = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("origin"))?;
    origin(value.as_str()?)
}

/// Holds every page load.
struct RefuseLoads;

impl RelayDecider for RefuseLoads {
    fn decide(&mut self, _: &CommandFacts) -> RelayDecision {
        RelayDecision::Hold {
            reason: String::new(),
        }
    }
}
