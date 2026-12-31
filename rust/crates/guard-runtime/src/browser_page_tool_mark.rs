//! State `page-tool`: which tool of a page a step calls.
//!
//! A page may offer tools of its own. Calling one is an act on that page's site, whatever the page
//! says the tool does. A person may allow one such tool on one site for good, so Guard files a
//! digest of the tool's name in the intent. A call Guard cannot read in full, and one whose name or
//! arguments pay, delete, send or do another strict step, has no mark and asks as before.

use guard_command::browser_page_tool::ordinary_name;
use serde_json::{Map, Value};

use crate::browser_session_schema::is_digest;

/// The intent field that names the page's tool.
pub(crate) const PAGE_TOOL: &str = "page_tool";
const PRIVILEGED_INTENT: &str = "browser.privileged";
const EVALUATE_VERB: &str = "evaluate";
/// What a durable allow for one tool of a page starts its verb with.
pub(crate) const PAGE_TOOL_VERB: &str = "page-tool-";

/// Files in `fields` which ordinary tool of the page this call runs. A mark the caller brought is
/// dropped first.
pub(crate) fn mark(fields: &mut Map<String, Value>, arguments: &Map<String, Value>) {
    fields.remove(PAGE_TOOL);
    let text = |key| fields.get(key).and_then(Value::as_str);
    if text("intent") != Some(PRIVILEGED_INTENT) || text("verb") != Some(EVALUATE_VERB) {
        return;
    }
    let digest = text("mcp_tool_name")
        .and_then(|operation| ordinary_name(operation, arguments))
        .map(|name| guard_policy_snapshot::digest_bytes(name.as_bytes()));
    if let Some(digest) = digest {
        fields.insert(PAGE_TOOL.to_owned(), Value::String(digest));
    }
}

/// The digest [`mark`] filed for an ordinary tool of the page.
pub(crate) fn marked(intent: &Map<String, Value>) -> Option<&str> {
    let text = |key| intent.get(key).and_then(Value::as_str);
    let runs = text("intent") == Some(PRIVILEGED_INTENT) && text("verb") == Some(EVALUATE_VERB);
    text(PAGE_TOOL).filter(|digest| runs && is_digest(digest))
}

/// The verb a durable allow for this tool is filed under.
pub(crate) fn durable_verb(intent: &Map<String, Value>) -> Option<String> {
    marked(intent).map(|digest| format!("{PAGE_TOOL_VERB}{digest}"))
}

#[cfg(test)]
#[path = "browser_page_tool_mark_tests.rs"]
mod tests;
