//! What one call to the public Playwright driver does (Silent Browser Protection, C1 and C4).
//!
//! The driver starts a browser of its own, and its tools name no tab: each works on the page in
//! front. This module names the calls that only look at that page, those that open one and those
//! that change the tabs. It authorizes nothing: [`crate::browser_driver_pages`] decides whether
//! Guard knows the page.
//!
//! A step is a look only when its tool and every argument are on a closed list here. Anything else
//! keeps the answer it has today.

use serde_json::{Map, Value};

use crate::browser_first_party_drivers::{
    first_party_browser_drivers, first_party_server_driver, PLAYWRIGHT_DRIVER_ID,
};
use crate::browser_hook_mcp::hook_browser_mcp_call;
use crate::browser_launch_args::{debugging_or_shared_launch, flag_name};
use crate::browser_script_reads::only_reads_page;

/// The looks that ask on a page Guard does not know, with the arguments a look may have. A request's
/// headers and body, a file to write and an element to pass to a script are not among them.
const LOOKS: [(&str, &[&str]); 4] = [
    ("browser_network_requests", &["static", "includeStatic"]),
    ("browser_resize", &["width", "height"]),
    ("browser_mouse_wheel", &["deltaX", "deltaY"]),
    ("browser_evaluate", &["function"]),
];
/// Reads that cannot move the page. They keep the answer they have on any page, and what Guard knows
/// about the page still holds.
const STILL: [&str; 7] = [
    "browser_snapshot",
    "browser_take_screenshot",
    "browser_wait_for",
    "browser_console_messages",
    "browser_network_requests",
    "browser_network_request",
    "browser_resize",
];
/// Tools whose answer names the page they ended on, in the driver's own section. A script writes
/// its own answer, and a list of messages, requests or tabs is written by pages.
const REPORTING: [&str; 11] = [
    "browser_navigate",
    "browser_navigate_back",
    "browser_snapshot",
    "browser_take_screenshot",
    "browser_click",
    "browser_hover",
    "browser_type",
    "browser_press_key",
    "browser_fill_form",
    "browser_select_option",
    "browser_mouse_wheel",
];

/// Tools whose answer is written by the page or by a script. A page named in there may be made up.
/// The list of tabs also has the titles and addresses of the other tabs.
const PAGE_WRITTEN: [&str; 7] = [
    "browser_evaluate",
    "browser_run_code",
    "browser_run_code_unsafe",
    "browser_console_messages",
    "browser_network_requests",
    "browser_network_request",
    "browser_tabs",
];

/// A flag that reads the browser's settings from a file, where Guard does not see what they say.
const SETTINGS_FILE: &str = "--config";
/// How the driver's own environment variables start. They can name another browser to attach to.
const SETTINGS_VARIABLE: &str = "PLAYWRIGHT_MCP_";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DriverStep {
    /// Opens this address on the page in front.
    Open(String),
    /// Reads the page in front and changes nothing.
    Look,
    /// Reads something, and keeps its own answer. The page stays where it is.
    Still,
    /// Lists the tabs.
    List,
    /// Opens an empty tab.
    New,
    /// Brings a tab to the front.
    Select(usize),
    /// Closes a tab, or the browser.
    Close,
    /// Anything else, which can move the page.
    Other,
}

/// One call to the driver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriverCall {
    /// The server's name, or the package that Cursor's launch command runs.
    pub server: String,
    pub step: DriverStep,
    /// Whether the answer names the page the call ended on.
    pub reports: bool,
    /// Whether the page, or a script, writes the answer.
    pub page_written: bool,
    /// Whether one server can serve several sessions, so that a tab may be another session's.
    pub shared_server: bool,
}

impl DriverCall {
    /// Whether the call reads a page and the driver does not say which one it was. A page that the
    /// answer names all the same proves nothing.
    pub fn leaves_its_page_unsaid(&self) -> bool {
        self.page_written || (self.step == DriverStep::Look && !self.reports)
    }

    /// Whether another session in the same browser can end up on another page after this call.
    pub fn moves_a_shared_browser(&self) -> bool {
        self.shared_server
            && !matches!(
                self.step,
                DriverStep::Look | DriverStep::Still | DriverStep::List
            )
    }

    /// Reads a hook payload. `None` for any other server.
    pub fn read(harness: &str, payload: &Value) -> Option<Self> {
        let call = hook_browser_mcp_call(harness, payload)?;
        let server = call.artifact.metadata.get("server_name")?.as_str()?;
        if !is_playwright(server) || call.batch_unread() || !call.batch_parts().is_empty() {
            return None;
        }
        let tool = call.artifact.command.as_deref()?;
        Some(Self {
            server: server.to_lowercase(),
            step: step(tool, call.arguments.as_object()?),
            reports: REPORTING.contains(&tool),
            page_written: PAGE_WRITTEN.contains(&tool),
            shared_server: harness == "cursor",
        })
    }
}

fn is_playwright(server: &str) -> bool {
    let server = server.to_lowercase();
    first_party_server_driver(&server) == Some(PLAYWRIGHT_DRIVER_ID)
        || first_party_browser_drivers()
            .iter()
            .find(|driver| driver.id == PLAYWRIGHT_DRIVER_ID)
            .is_some_and(|driver| driver.matches.packages.contains(&server))
}

/// Whether a driver started with `arguments` and these environment variables runs a browser of its
/// own, as far as its launch says: not one that was already running, and no settings Guard has not
/// read.
pub fn starts_its_own_browser(arguments: &[String], environment: &[String]) -> bool {
    let arguments = || arguments.iter().map(String::as_str);
    !debugging_or_shared_launch(arguments())
        && !arguments().any(|argument| flag_name(argument) == SETTINGS_FILE)
        && !environment
            .iter()
            .any(|name| name.to_uppercase().starts_with(SETTINGS_VARIABLE))
}

fn step(tool: &str, arguments: &Map<String, Value>) -> DriverStep {
    match tool {
        "browser_navigate" => {
            let address = arguments.get("url").and_then(Value::as_str);
            return address.map_or(DriverStep::Other, |url| DriverStep::Open(url.to_owned()));
        }
        "browser_tabs" => return tabs(arguments),
        "browser_close" => return DriverStep::Close,
        _ => {}
    }
    let look = LOOKS.iter().any(|(name, allowed)| {
        *name == tool && arguments.keys().all(|key| allowed.contains(&key.as_str()))
    });
    let script = arguments.get("function").and_then(Value::as_str);
    if look && (tool != "browser_evaluate" || script.is_some_and(only_reads_page)) {
        return DriverStep::Look;
    }
    match STILL.contains(&tool) {
        true => DriverStep::Still,
        false => DriverStep::Other,
    }
}

fn tabs(arguments: &Map<String, Value>) -> DriverStep {
    let only = |allowed: &[&str]| arguments.keys().all(|key| allowed.contains(&key.as_str()));
    let index = arguments.get("index").and_then(Value::as_u64);
    match arguments.get("action").and_then(Value::as_str) {
        Some("list") if only(&["action"]) => DriverStep::List,
        Some("new") if only(&["action"]) => DriverStep::New,
        Some("select") if only(&["action", "index"]) => index
            .and_then(|index| usize::try_from(index).ok())
            .map_or(DriverStep::Close, DriverStep::Select),
        // Guard cannot tell which tab is in front afterwards.
        _ => DriverStep::Close,
    }
}

#[cfg(test)]
#[path = "browser_driver_step_tests.rs"]
mod tests;
