//! BPN-T058: a page load of a browser Guard started, decided as the driver's own open-page call.
//!
//! The protocol relay pauses each top-level page load (`guard_browser_relay::page_gate`). A load no
//! allowed navigation asked for is put to the resident as a call of the tool the driver opens pages
//! with, on the driver's own server, carrying only the address. The review then names the driver
//! and the site, every grant the person gave that driver applies to it, and an approval of it also
//! answers the driver's own call to the same address.
//!
//! The tool is the one the driver listed. The MCP relay of the same process hands its list over
//! once it is complete; before that nothing can be decided, and a load is held.

use std::sync::{Mutex, PoisonError};

use guard_contracts::McpCatalogCursorV1;
use serde_json::{json, Map, Value};

use crate::mcp_relay_catalog::RelayCatalog;

/// The tools the connected driver of this process listed. One MCP relay process serves one driver.
static LISTED: Mutex<Option<Vec<Value>>> = Mutex::new(None);

/// Keeps the driver's complete tool list for the page gate.
pub(crate) fn share_listed_tools(tools: &[Value]) {
    *LISTED.lock().unwrap_or_else(PoisonError::into_inner) = Some(tools.to_vec());
}

/// The driver's tool list, once the MCP relay has it.
pub(crate) fn listed_tools() -> Option<Vec<Value>> {
    LISTED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

/// The tool a connected driver opens an address with.
fn open_page_tool(package: &str) -> &'static str {
    if package == "chrome-devtools-mcp" {
        "navigate_page"
    } else {
        "browser_navigate"
    }
}

/// Asks about page loads on the driver's own server.
pub(crate) struct PageLoads<A> {
    package: &'static str,
    tools: Box<dyn Fn() -> Option<Vec<Value>>>,
    open: Box<dyn Fn() -> A>,
    /// Opened by the first load that needs a decision, then kept for the connection.
    ready: Option<(A, RelayCatalog)>,
    /// The tool list `ready`'s catalog was built from.
    listed: Vec<Value>,
}

impl<A> PageLoads<A> {
    /// `tools` answers the driver's tool list and `open` an authority over the driver's server.
    pub(crate) fn new(
        package: &'static str,
        tools: Box<dyn Fn() -> Option<Vec<Value>>>,
        open: Box<dyn Fn() -> A>,
    ) -> Self {
        Self {
            package,
            tools,
            open,
            ready: None,
            listed: Vec::new(),
        }
    }

    /// The authority and the tools to decide the next load with; `None` before the driver listed
    /// its tools. The authority is kept for the connection; the catalog follows the driver's latest
    /// tool list, so a changed tool schema is decided as the driver now describes it.
    pub(crate) fn authority(&mut self) -> Option<&mut (A, RelayCatalog)> {
        if let Some(tools) = (self.tools)() {
            match &mut self.ready {
                Some((_, cached)) if self.listed != tools => *cached = catalog(&tools),
                Some(_) => {}
                None => self.ready = Some(((self.open)(), catalog(&tools))),
            }
            self.listed = tools;
        }
        self.ready.as_mut()
    }

    /// The `tools/call` params that open `url`.
    pub(crate) fn call_params(&self, url: &str) -> Map<String, Value> {
        let mut call = Map::new();
        call.insert("name".to_owned(), json!(open_page_tool(self.package)));
        call.insert("arguments".to_owned(), json!({"url": url}));
        call
    }
}

fn catalog(tools: &[Value]) -> RelayCatalog {
    let mut catalog = RelayCatalog::default();
    let generation = catalog.begin(McpCatalogCursorV1::None);
    let listing = json!({"jsonrpc": "2.0", "id": 0, "result": {"tools": tools}});
    catalog.capture(McpCatalogCursorV1::None, generation, &listing);
    catalog
}

#[cfg(test)]
#[path = "browser_driver_page_load_tests.rs"]
mod tests;
