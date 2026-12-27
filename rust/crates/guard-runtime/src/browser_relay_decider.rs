//! BP-T083: the protocol relay's decider (ADR 0017, PRD 5.6).
//!
//! The relay reduces each driver command to its method and site and asks a [`RelayDecider`]
//! whether to forward it. This decider answers through the same resident authority an MCP relay
//! uses: each command becomes a `tools/call` of the shipped `browser.cdp-relay` profile's one
//! `protocol` tool, on the `hol-guard-cdp-relay` server. That profile is a `cdpPassthrough` tool,
//! so the resident projects the call through the CDP verb table exactly as `relay_action` does,
//! and every approval, Always allow, session-site grant and evidence record works as it does for
//! a browser MCP server. Nothing here decides a command itself, except that a command on one of
//! Guard's own pages is held before it is asked about.
//!
//! The relay tracks the site each command acts on from the browser's own events, so that site is
//! handed over as a confirmed page before the decision, the way an MCP relay hands over the
//! answer to its page probe. A URL-bearing command is decided on its destination, and no page.
//! The relay has no prompt to raise, so a call that would raise one is held and its review waits
//! in the Guard inbox.
//!
//! When Guard started the browser, its page gate also asks about every top-level page load
//! (BPN-T058). A load an allowed call in flight names goes on. Any other is decided as the driver's
//! own open-page call (`browser_driver_page_load.rs`), so a link, a script, a timer or a redirect
//! to a site the session has not opened waits for a review. A form sent to another site acts on
//! that site, so it is decided as an action there, and a site that may only be read never covers it.

use std::path::{Path, PathBuf};
use std::time::Instant;

use guard_browser_relay::command::{CommandFacts, RelayDecider, RelayDecision};
use guard_browser_relay::downloads::Download;
use guard_browser_relay::page_gate::PageLoad;
use guard_browser_relay::targets::origin;
use guard_command::browser_guard_origin::is_guard_origin;
use guard_command::browser_leak_address::is_local;
use guard_command::browser_relay_action::{
    relay_action, relay_verdict, RelayCommand, RelayContext, RelayVerdict, RELAY_TOOL,
};
use guard_command::mcp_tool_signals::GUARD_ORIGIN_SUMMARY;
use guard_contracts::McpCatalogCursorV1;
use serde_json::{json, Map, Value};

use crate::browser_driver_page_load::PageLoads;
use crate::browser_fill_relay::shared as fills;
use crate::browser_live::relay::SessionHold;
use crate::browser_read_sites::same_site;
use crate::browser_relay_call_cover::{self as call_cover, CallAnswer, CallLedger, Coverage};
use crate::browser_relay_download;
use crate::browser_turn::desk;
use crate::browser_turn_loads;
use crate::mcp_relay_authority::{RelayAuthority, ToolCallVerdict};
use crate::mcp_relay_catalog::RelayCatalog;

#[path = "browser_relay_decider_ask.rs"]
mod asking;
use asking::ask;

/// The hold reason when the authority answered without a message of its own.
const HELD: &str = "Guard held this command";
/// The hold reason for a call that needs an approval the relay cannot ask for inline.
const NEEDS_APPROVAL: &str = "Guard needs an approval for this command; review it in HOL Guard";

/// The hold reason for a command no browser tool call asked for.
const NO_CALL: &str =
    "Guard allows this browser command only while an allowed browser tool call is running";

/// The hold reason for a page load that would send private text away.
const LEAVES: &str = "Guard stopped this page: its address would carry private text to another \
     site. Open the site's front page instead";

/// The hold reason for a page load before the driver listed the tool that opens pages.
const NO_TOOLS: &str = "Guard has not seen this browser driver's tools yet";
/// A downloaded file whose content contradicts its name, such as a program named as a document.
const MISMATCH: &str = "The downloaded file's content does not match its name, so Guard deleted it";

/// Decides relayed commands through a relay authority.
pub(crate) struct AuthorityDecider<A> {
    authority: A,
    catalog: RelayCatalog,
    guard_origins: Vec<String>,
    next_id: u64,
    /// Managed mode: the MCP relay in this process opens covers for the calls it allowed
    /// (`browser_relay_cover.rs`).
    covered: bool,
    /// Guard started the browser: the tool calls in flight cover the commands they cause
    /// (`browser_relay_call_cover.rs`).
    calls: Option<CallLedger>,
    /// Guard started the browser: its page loads are decided on the driver's own server.
    pages: Option<PageLoads<A>>,
    /// The Guard home whose download ledger records each file handed to the driver (BPN-T063).
    download_ledger: Option<PathBuf>,
    /// The stop or pause of this process's browser session. It holds every command, those an
    /// allowed call covers included (BPN-T069).
    session: Option<SessionHold>,
    /// Whether the person has the browser now (`browser_turn.rs`).
    persons_turn: fn() -> bool,
}

impl<A: RelayAuthority> AuthorityDecider<A> {
    /// A decider over `authority`. The one-tool catalog is reported to it as a whole listing, so
    /// the server shows in the inventory like any relayed MCP server.
    pub(crate) fn new(mut authority: A, guard_origins: Vec<String>) -> Self {
        let catalog = relay_catalog();
        if let Some(tools) = catalog.complete_tools() {
            authority.catalog_complete(&tools);
        }
        Self {
            authority,
            catalog,
            guard_origins,
            next_id: 0,
            covered: false,
            calls: None,
            pages: None,
            download_ledger: None,
            session: None,
            persons_turn: || crate::browser_turn::desk().is_on(),
        }
    }

    /// Holds every command while the user has the session stopped or paused.
    pub(crate) fn held_by(mut self, session: SessionHold) -> Self {
        self.session = Some(session);
        self
    }

    /// Why no command may go on now: it acts on Guard's own page, or the session is held.
    fn refused(&mut self, facts: &CommandFacts) -> Option<RelayDecision> {
        if let Some(reason) = self.guard_page(facts) {
            return Some(hold(&reason));
        }
        self.session.as_mut()?.line().map(hold)
    }

    /// Decides page loads through `pages`.
    pub(crate) fn page_loads(mut self, pages: PageLoads<A>) -> Self {
        self.pages = Some(pages);
        self
    }

    /// Record each download handed to the driver in `guard_home`'s ledger, so a later shell card
    /// says where the file came from.
    pub(crate) fn recording_downloads(mut self, guard_home: PathBuf) -> Self {
        self.download_ledger = Some(guard_home);
        self
    }

    /// Whether the MCP relay in this process covers the commands its allowed calls cause.
    pub(crate) fn covered(mut self, coverage: Coverage) -> Self {
        self.covered = coverage == Coverage::Named;
        self.calls = matches!(coverage, Coverage::Started(_)).then(|| call_cover::shared().clone());
        self
    }

    /// The decision the calls in flight settle, when Guard started the browser. `None` leaves the
    /// command to the resident.
    fn call_decision(&self, facts: &CommandFacts) -> Option<RelayDecision> {
        let calls = self.calls.as_ref()?;
        match call_cover::lock(calls).answer(facts, Instant::now()) {
            CallAnswer::Forward => Some(RelayDecision::Forward),
            CallAnswer::Idle => Some(hold(NO_CALL)),
            CallAnswer::Ask => None,
        }
    }

    /// The command goes to exactly the destination of a call the MCP relay in this process
    /// allowed and has in flight, and spends that call's cover.
    fn takes_cover(&self, facts: &CommandFacts) -> bool {
        self.covered
            && facts.url_bearing
            && facts
                .destination
                .as_deref()
                .is_some_and(crate::browser_relay_cover::take)
    }

    /// The command names no destination, acts on exactly the page of a call the MCP relay in
    /// this process allowed and has in flight, and is routine with no sensitive surface (what a
    /// `session-site` grant could cover), and spends that call's page cover.
    fn takes_page_cover(&self, facts: &CommandFacts) -> bool {
        self.covered
            && !facts.url_bearing
            && matches!(
                self.verdict(facts),
                RelayVerdict::Review {
                    site_grantable: true,
                    ..
                }
            )
            && facts
                .site
                .as_deref()
                .is_some_and(crate::browser_relay_cover::take_page)
    }

    fn is_configured_guard(&self, target: &str) -> bool {
        origin(target).is_some_and(|target| {
            self.guard_origins
                .iter()
                .any(|guard| origin(guard).as_ref() == Some(&target))
        })
    }

    fn guard_page(&self, facts: &CommandFacts) -> Option<String> {
        // Guard's approval center may answer on several loopback ports and spellings, so the
        // tracked site and a destination are also read the way a browser reads them.
        // A command that names an object or a node has no site of its own, so the page its
        // session shows is read too.
        let on_guard = [&facts.site, &facts.destination, &facts.page_site]
            .into_iter()
            .flatten()
            .any(|target| is_guard_origin(target) || self.is_configured_guard(target));
        if on_guard {
            return Some(GUARD_ORIGIN_SUMMARY.to_owned());
        }
        match self.verdict(facts) {
            RelayVerdict::Block { reason } => Some(reason),
            RelayVerdict::Review { .. } => None,
        }
    }

    /// Decides a command as a call of the protocol relay's own tool. `form` is the HTTP method of
    /// a page load that sends a form to another site.
    fn ask_protocol(&mut self, facts: &CommandFacts, form: Option<&str>) -> RelayDecision {
        self.ask_call(facts, call_params(facts, form))
    }

    fn ask_call(&mut self, facts: &CommandFacts, call: Map<String, Value>) -> RelayDecision {
        self.next_id += 1;
        ask(
            &mut self.authority,
            &self.catalog,
            self.next_id,
            call,
            page_report(page_before(facts), &facts.script_hashes),
            page_after(facts),
        )
    }

    fn verdict(&self, facts: &CommandFacts) -> RelayVerdict {
        let origins: Vec<&str> = self.guard_origins.iter().map(String::as_str).collect();
        let command = RelayCommand {
            method: &facts.method,
            url_bearing: facts.url_bearing,
            destination: facts.destination.as_deref(),
            site: facts.site.as_deref(),
            sends_form: false,
        };
        let context = RelayContext {
            session_ref_digest: None,
            guard_origins: &origins,
        };
        relay_verdict(&relay_action(&command, &context))
    }
}

/// The `protocol` tool the relay server lists.
pub(crate) fn tool_definition() -> Value {
    json!({
        "name": RELAY_TOOL,
        "description": "One DevTools protocol command, relayed by HOL Guard.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "method": {"type": "string"},
                "params": {"type": "object"}
            },
            "required": ["method"]
        }
    })
}

fn relay_catalog() -> RelayCatalog {
    let mut catalog = RelayCatalog::default();
    let generation = catalog.begin(McpCatalogCursorV1::None);
    let listing = json!({"jsonrpc": "2.0", "id": 0, "result": {"tools": [tool_definition()]}});
    catalog.capture(McpCatalogCursorV1::None, generation, &listing);
    catalog
}

/// The `tools/call` params for one command. Only a URL-bearing command's bounded destination is
/// passed as a parameter: the projection reads no other. Every command also carries the digest
/// of its params. `form` is the HTTP method of a page load that sends a form to another site.
fn call_params(facts: &CommandFacts, form: Option<&str>) -> Map<String, Value> {
    let mut params = Map::new();
    if let (true, Some(url)) = (facts.url_bearing, facts.destination.as_deref()) {
        params.insert("url".to_owned(), Value::String(url.to_owned()));
    }
    if let Some(form) = form {
        params.insert("method".to_owned(), Value::String(form.to_owned()));
    }
    let mut arguments = Map::new();
    arguments.insert("method".to_owned(), Value::String(facts.method.clone()));
    arguments.insert("params".to_owned(), Value::Object(params));
    // An approval binds the command's full params, as Always allow binds an MCP call's
    // arguments: changed script, typed text or other input asks again. A site-verb grant is the
    // wider choice for routine commands.
    arguments.insert(
        "paramsDigest".to_owned(),
        Value::String(facts.params_digest.clone()),
    );
    let mut call = Map::new();
    call.insert("name".to_owned(), Value::String(RELAY_TOOL.to_owned()));
    call.insert("arguments".to_owned(), Value::Object(arguments));
    call
}

/// A page report naming `url`, in the shape a driver's page probe answers with. The page's script
/// inventory (BP-T086) rides along when the relay has one, for a provider that takes it.
fn page_report(url: Option<&str>, script_hashes: &[String]) -> Option<Value> {
    url.map(|url| {
        let mut content = json!({"pageUrl": url});
        if !script_hashes.is_empty() {
            content["scriptHashes"] = json!(script_hashes);
        }
        json!({"result": {"structuredContent": content}})
    })
}

/// The page the command acts on before it runs: its tracked site. A URL-bearing command leaves
/// its page, so it is decided on its destination and no page.
fn page_before(facts: &CommandFacts) -> Option<&str> {
    (!facts.url_bearing)
        .then_some(facts.site.as_deref())
        .flatten()
}

/// The page the command leaves the session on once forwarded.
fn page_after(facts: &CommandFacts) -> Option<&str> {
    if facts.url_bearing {
        facts.destination.as_deref()
    } else {
        facts.site.as_deref()
    }
}

fn hold(reason: &str) -> RelayDecision {
    RelayDecision::Hold {
        reason: reason.to_owned(),
    }
}

/// The hold for a response the authority answered without forwarding: its error message.
fn held(response: &Value) -> RelayDecision {
    let message = response
        .pointer("/error/message")
        .and_then(Value::as_str)
        .filter(|message| !message.trim().is_empty())
        .unwrap_or(HELD);
    hold(message)
}

impl<A: RelayAuthority> RelayDecider for AuthorityDecider<A> {
    fn decide(&mut self, facts: &CommandFacts) -> RelayDecision {
        if let Some(refused) = self.refused(facts) {
            return refused;
        }
        if self.takes_cover(facts) || self.takes_page_cover(facts) {
            return RelayDecision::Forward;
        }
        if let Some(decision) = self.call_decision(facts) {
            return decision;
        }
        self.ask_protocol(facts, None)
    }

    fn page_load(&mut self, load: &PageLoad) -> RelayDecision {
        let facts = load.facts();
        let decision = self.decide_load(load, &facts);
        // The call in flight now reports on the page it was allowed to move to.
        if decision == RelayDecision::Forward {
            if let (Some(calls), Some(site)) = (self.calls.as_ref(), facts.site.as_deref()) {
                call_cover::lock(calls).arrive(site);
            }
        }
        decision
    }

    fn sign_in_for(&mut self, load: &PageLoad) -> Vec<Value> {
        // Only a browser that Guard started has a ledger.
        let home = self.download_ledger.as_deref();
        home.map_or_else(Vec::new, |home| desk().sign_in_for(home, load))
    }

    /// BPN-T062: a held download is asked about as the download command on its source site, so
    /// Always allow covers that kind of file from that site and no temporary grant covers any.
    fn download(&mut self, download: &Download) -> RelayDecision {
        if download.mismatch {
            return hold(MISMATCH);
        }
        if (self.persons_turn)() {
            return hold(browser_turn_loads::NO_FILES);
        }
        let facts = browser_relay_download::download_facts(download);
        if let Some(refused) = self.refused(&facts) {
            return refused;
        }
        let home = self.download_ledger.as_deref();
        if browser_relay_download::is_quiet(download, self.calls.as_ref(), home) {
            return RelayDecision::Forward;
        }
        // The card names the kind of file. Its name and size stay off the call: the approval
        // binds the call, and Always allow covers one kind of file from one site.
        let mut call = call_params(&facts, None);
        let arguments = call.get_mut("arguments");
        let params = arguments.and_then(|arguments| arguments.get_mut("params"));
        if let Some(Value::Object(params)) = params {
            params.insert("kind".to_owned(), download.kind.label().into());
        }
        self.ask_call(&facts, call)
    }

    fn downloaded(&mut self, download: &Download, path: &Path) {
        browser_relay_download::saved(self.download_ledger.as_deref(), download, path);
    }
}

impl<A: RelayAuthority> AuthorityDecider<A> {
    fn decide_load(&mut self, load: &PageLoad, facts: &CommandFacts) -> RelayDecision {
        if let Some(refused) = self.refused(facts) {
            return refused;
        }
        if (self.persons_turn)() {
            return if browser_turn_loads::may_load(&mut self.authority, load) {
                RelayDecision::Forward
            } else {
                hold(LEAVES)
            };
        }
        // The relay alone knows the value of a secret it typed. The question names the secret.
        let secret = fills().carried(&load.url, |site| same_site(site, &load.url));
        let leaves = if secret.is_some() {
            Some(true)
        } else if is_local(&load.url) {
            Some(false)
        } else {
            self.authority.load_leaves(&load.url, load.redirected)
        };
        match leaves {
            Some(false) => {}
            // Asked as the driver's own call to open the page, so the person can let it through.
            Some(true) => match self.ask_page(secret.as_deref().unwrap_or(&load.url), LEAVES) {
                // The answer was for opening this very page, so nothing is left to ask.
                RelayDecision::Forward
                    if load.method == "GET" && facts.destination.as_ref() == Some(&load.url) =>
                {
                    return RelayDecision::Forward;
                }
                RelayDecision::Forward => {}
                held => return held,
            },
            None => return hold(LEAVES),
        }
        // A form send is an action on the site it goes to. Within one site it reads like any page
        // of it only while an allowed action on the page that sent it is in flight; a page that
        // sends one on its own, or a read-only grant, is asked about as an action.
        let acted = |source: &str| {
            same_site(source, &load.url)
                && self
                    .calls
                    .as_ref()
                    .is_some_and(|calls| call_cover::lock(calls).acts_on(source, Instant::now()))
        };
        if load.method != "GET" && !load.source.as_deref().is_some_and(acted) {
            return self.ask_protocol(facts, Some(&load.method));
        }
        // With no call in flight the page moved on its own, which is asked about like any other.
        if self.call_decision(facts) == Some(RelayDecision::Forward) {
            return RelayDecision::Forward;
        }
        let Some(url) = facts.destination.as_deref() else {
            return hold(HELD);
        };
        self.ask_page(url, HELD)
    }

    /// Asks about the driver's own call to open `url`. Without one, the load is held for `held`.
    fn ask_page(&mut self, url: &str, held: &str) -> RelayDecision {
        self.next_id += 1;
        let Some(pages) = self.pages.as_mut() else {
            return hold(held);
        };
        let params = pages.call_params(url);
        let Some((authority, catalog)) = pages.authority() else {
            return hold(NO_TOOLS);
        };
        ask(authority, catalog, self.next_id, params, None, Some(url))
    }
}

#[cfg(test)]
#[path = "browser_relay_decider_call_tests.rs"]
mod call_tests;
#[cfg(test)]
#[path = "browser_relay_decider_download_tests.rs"]
mod download_tests;
#[cfg(test)]
#[path = "browser_relay_decider_page_tests.rs"]
mod page_tests;
#[cfg(test)]
#[path = "browser_relay_decider_tests.rs"]
mod tests;
