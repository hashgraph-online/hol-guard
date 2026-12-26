//! What one call to a browser the agent's product ships does, step by step (Silent Browser
//! Protection, C1, C4, C5).
//!
//! [`crate::browser_product_prompt`] names the calls that open a site. This module names the calls
//! that only look at one, those that act on it and those that open it, with the tab each works in.
//! It authorizes nothing: [`crate::browser_opened_tabs`] decides whether Guard knows the page.
//!
//! A step is a look only when its tool, its action and every argument are on a closed list here.
//! Anything else counts as an act, or as a step nobody named, and keeps the answer it has today.

use serde_json::{Map, Value};

use crate::browser_batch::BrowserBatchPart;
use crate::browser_first_party_drivers::{
    first_party_server_driver, CLAUDE_BROWSER_PANE_DRIVER_ID, CLAUDE_IN_CHROME_DRIVER_ID,
};
use crate::browser_hook_mcp::hook_browser_mcp_call;
use crate::browser_script_reads::{only_reads_page, stays_on_page};
use crate::browser_tab_elements::{ordinary_act, ActTarget};
use crate::browser_tab_report::Place;

const HARNESS: &str = "claude-code";

/// The looks: a tool, its action where it has one, and the arguments a look may have.
const LOOKS: [(&str, Option<&str>, &[&str]); 12] = [
    ("computer", Some("screenshot"), &["scale"]),
    ("computer", Some("zoom"), &["region", "scale"]),
    ("computer", Some("wait"), &["duration"]),
    (
        "computer",
        Some("scroll"),
        &["coordinate", "scroll_direction", "scroll_amount", "ref"],
    ),
    ("computer", Some("scroll_to"), &["ref", "coordinate"]),
    ("find", None, &["query"]),
    ("get_page_text", None, &["max_chars"]),
    (
        "read_page",
        None,
        &["filter", "depth", "ref_id", "max_chars"],
    ),
    (
        "read_console_messages",
        None,
        &["onlyErrors", "clear", "pattern", "limit"],
    ),
    (
        "read_network_requests",
        None,
        &["urlPattern", "clear", "limit"],
    ),
    ("javascript_tool", None, &["text"]),
    // The size of the window and the colours a page is drawn in. Nothing on the page is used.
    (
        "resize_window",
        None,
        &["width", "height", "preset", "colorScheme"],
    ),
];
/// Tools that always say which tab they ran in, after what the page gave them. A script writes the
/// end of its own answer, so it is not one of them.
const REPORTING: [&str; 7] = [
    "computer",
    "find",
    "form_input",
    "get_page_text",
    "read_page",
    "read_console_messages",
    "read_network_requests",
];
/// Acts that stay inside the page: clicks, keys, form fields and scripts.
const PAGE_ACTS: [&str; 3] = ["computer", "form_input", "javascript_tool"];
const LIST_TOOLS: [&str; 2] = ["tabs_context", "tabs_context_mcp"];
/// Steps that change the browser's tabs and touch no page.
const TAB_TOOLS: [(&str, TabChange); 5] = [
    ("tabs_create", TabChange::New),
    ("tabs_create_mcp", TabChange::New),
    ("tabs_close", TabChange::Close),
    ("tabs_close_mcp", TabChange::Close),
    ("tabs_select", TabChange::Choose),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TabChange {
    New,
    Close,
    Choose,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProductStepKind {
    /// Opens this address.
    Open(String),
    /// Reads the page and changes nothing.
    Look,
    /// Acts on the page the tab shows.
    Act(ActTarget),
    /// Runs a script that Guard cannot prove to stay on the page.
    Script,
    /// Lists the tabs.
    List,
    /// Opens an empty tab, or closes or chooses one.
    Tabs(TabChange),
    /// Anything else, a move through the tab's history included.
    Other,
}

/// One step and the tab it names, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductStep {
    pub tab: Option<String>,
    pub kind: ProductStepKind,
}

/// One call to a browser the product ships.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductCall {
    /// The server's name, as the harness wrote it.
    pub server: String,
    pub steps: Vec<ProductStep>,
    /// Where the product's own list of tabs stands in the answer.
    place: Option<Place>,
    /// Whether a step's answer always holds that list, so that a missing one says something.
    reports: bool,
    /// The answer lists the page's elements and holds nothing else a page can write.
    lists_elements: bool,
}

impl ProductCall {
    /// Reads a hook payload. `None` for any other harness, server or a batch Guard cannot read.
    pub fn read(harness: &str, payload: &Value) -> Option<Self> {
        if harness != HARNESS {
            return None;
        }
        let call = hook_browser_mcp_call(harness, payload)?;
        let server = call.artifact.metadata.get("server_name")?.as_str()?;
        let driver = first_party_server_driver(&server.to_lowercase())?;
        let pane = driver == CLAUDE_BROWSER_PANE_DRIVER_ID;
        if (!pane && driver != CLAUDE_IN_CHROME_DRIVER_ID) || call.batch_unread() {
            return None;
        }
        let parts = call.batch_parts();
        let (steps, place) = if parts.is_empty() {
            let tool = call.artifact.command.as_deref()?;
            let empty = Map::new();
            let arguments = call.arguments.as_object().unwrap_or(&empty);
            (vec![step(tool, arguments)], Some(Place::OwnItem))
        } else {
            // The pane writes a report into each step's text, where only the last can be told from
            // what a page wrote, and only after a tool that always adds one.
            let trusted = parts
                .last()
                .is_some_and(|last| REPORTING.contains(&last.tool.as_str()));
            let place = match pane {
                true => trusted.then_some(Place::EndOfBatch),
                false => Some(Place::OwnItem),
            };
            (parts.iter().map(part).collect(), place)
        };
        let reports = match parts.last() {
            Some(last) => REPORTING.contains(&last.tool.as_str()),
            None => call.artifact.command.as_deref().is_some_and(|tool| {
                REPORTING.contains(&tool) || matches!(tool, "javascript_tool" | "navigate")
            }),
        };
        let lists = |tool: &str| matches!(tool, "find" | "read_page");
        let lists_elements = match parts.is_empty() {
            true => call.artifact.command.as_deref().is_some_and(lists),
            false => {
                // After the list only looks: an act or an open could put another page, with the
                // same references, under the names that were listed.
                let from = parts.iter().position(|part| lists(&part.tool));
                from.is_some_and(|from| {
                    steps[from..]
                        .iter()
                        .all(|step| step.kind == ProductStepKind::Look)
                }) && parts.iter().all(|part| {
                    lists(&part.tool) || matches!(part.tool.as_str(), "computer" | "navigate")
                }) && steps.iter().all(|step| step.tab == steps[0].tab)
            }
        };
        Some(Self {
            server: server.to_owned(),
            steps,
            place,
            reports,
            lists_elements,
        })
    }

    pub fn report_place(&self) -> Option<Place> {
        self.place
    }

    pub(crate) fn lists_elements(&self) -> bool {
        self.lists_elements
    }

    /// Whether the answer to this call always lists the tabs, unless the call failed.
    pub fn reports_tabs(&self) -> bool {
        self.reports
    }
}

fn part(part: &BrowserBatchPart) -> ProductStep {
    step(&part.tool, &part.arguments)
}

fn step(tool: &str, arguments: &Map<String, Value>) -> ProductStep {
    ProductStep {
        tab: tab_of(arguments),
        kind: kind_of(tool, arguments),
    }
}

/// The tab id as text. The product writes it as a number or as text.
pub(crate) fn tab_of(arguments: &Map<String, Value>) -> Option<String> {
    match arguments.get("tabId")? {
        Value::String(tab) => Some(tab.trim().to_owned()).filter(|tab| !tab.is_empty()),
        Value::Number(tab) => Some(tab.to_string()),
        _ => None,
    }
}

fn kind_of(tool: &str, arguments: &Map<String, Value>) -> ProductStepKind {
    if matches!(tool, "navigate" | "preview_start") {
        return opened(tool, arguments).map_or(ProductStepKind::Other, ProductStepKind::Open);
    }
    if LIST_TOOLS.contains(&tool) {
        return ProductStepKind::List;
    }
    if let Some((_, change)) = TAB_TOOLS.iter().find(|(name, _)| *name == tool) {
        return ProductStepKind::Tabs(*change);
    }
    if is_look(tool, arguments) {
        return ProductStepKind::Look;
    }
    if tool == "javascript_tool" && !script_of(arguments).is_some_and(stays_on_page) {
        return ProductStepKind::Script;
    }
    // Not an act on the page either: the person loses the log, on the agent's own app as well.
    if empties_the_log(tool, arguments) {
        return ProductStepKind::Other;
    }
    if PAGE_ACTS.contains(&tool) && (tool == "javascript_tool" || ordinary_act(tool, arguments)) {
        return ProductStepKind::Act(ActTarget::of(tool, arguments));
    }
    ProductStepKind::Other
}

/// The address an open names. `preview_start` with a server's name runs a project command instead,
/// and `back` and `forward` name no address.
fn opened(tool: &str, arguments: &Map<String, Value>) -> Option<String> {
    let known = ["url", "tabId", "action_summary"];
    let address = arguments.get("url")?.as_str()?.trim();
    if tool == "preview_start" && !arguments.keys().all(|key| known.contains(&key.as_str())) {
        return None;
    }
    let lowered = address.to_ascii_lowercase();
    if lowered.starts_with("http://") || lowered.starts_with("https://") {
        return Some(address.to_owned());
    }
    // The product adds the scheme to a bare host. Any other scheme opens no site.
    (!address.contains(':') && address.contains('.') && !address.contains(char::is_whitespace))
        .then(|| format!("https://{address}"))
}

/// A read of the console or the network list that also empties it for everyone else.
fn empties_the_log(tool: &str, arguments: &Map<String, Value>) -> bool {
    matches!(tool, "read_console_messages" | "read_network_requests")
        && (arguments.get("clear")).is_some_and(|clear| *clear != Value::Bool(false))
}

fn is_look(tool: &str, arguments: &Map<String, Value>) -> bool {
    let action = arguments.get("action").and_then(Value::as_str);
    LOOKS.iter().any(|(name, wanted, known)| {
        *name == tool
            && wanted.is_none_or(|wanted| action == Some(wanted))
            && arguments.keys().all(|key| {
                matches!(key.as_str(), "tabId" | "action" | "action_summary")
                    || known.contains(&key.as_str())
            })
    }) && !empties_the_log(tool, arguments)
        && (tool != "javascript_tool" || script_of(arguments).is_some_and(only_reads_page))
}

/// The one script of the call. An argument Guard does not know could be a second one.
fn script_of(arguments: &Map<String, Value>) -> Option<&str> {
    arguments
        .keys()
        .all(|key| matches!(key.as_str(), "tabId" | "action" | "action_summary" | "text"))
        .then(|| arguments.get("text")?.as_str())
        .flatten()
}
