//! BPN-T104: the tab a relayed browser call names.
//!
//! The DevTools driver runs a call in the tab its `pageId` names, whichever tab is selected. The
//! relay follows the selected tab, so a site grant for that tab's site says nothing about a call
//! that names another one. Such a call is decided with no page, which is the riskier reading: it
//! asks where the site grant would have answered.
//!
//! Choosing or closing a tab does nothing on the page itself, so those calls keep the page.

use serde_json::{Map, Value};

use crate::mcp_relay_browser_page::opens_with_scheme;

/// The marker a DevTools-style driver puts after the selected page's URL.
const SELECTED_MARKER: &str = "[selected]";
/// The argument that names the tab a call runs in.
const TAB_KEY: &str = "pageId";
/// Calls whose `pageId` picks a tab rather than acting in it.
const TAB_TOOLS: [&str; 2] = ["select_page", "close_page"];

/// The tab the `tools/call` `params` run in, or `None` when they name none.
pub(crate) fn named_tab(params: &Map<String, Value>) -> Option<String> {
    let tool = params.get("name").and_then(Value::as_str)?;
    if TAB_TOOLS.contains(&tool) {
        return None;
    }
    match params.get("arguments")?.get(TAB_KEY)? {
        Value::Null => None,
        Value::String(tab) => Some(tab.trim().to_owned()),
        tab => Some(tab.to_string()),
    }
}

/// The number of the selected tab in the driver's page list, when every selected entry in the
/// answer agrees with the reported page `url` and with each other. Page text can imitate an entry,
/// and a title with a line break can split one, so a disagreement, a marker on a line that is no
/// entry, or a second entry with the same number names no tab.
pub(crate) fn selected_tab(response: &Value, url: &str) -> Option<String> {
    let content = response.pointer("/result/content")?.as_array()?;
    let mut found: Option<&str> = None;
    for text in content.iter().filter_map(|item| item.get("text")?.as_str()) {
        for line in text.lines().map(str::trim) {
            if !line.ends_with(SELECTED_MARKER) {
                continue;
            }
            let (tab, entry) = selected_entry(line)?;
            if entry != url || found.is_some_and(|seen| seen != tab) {
                return None;
            }
            found = Some(tab);
        }
    }
    let tab = found?;
    let entries = content
        .iter()
        .filter_map(|item| item.get("text")?.as_str())
        .flat_map(str::lines)
        .filter(|line| entry_number(line) == Some(tab))
        .count();
    (entries == 1).then(|| tab.to_owned())
}

/// The number a page list entry opens with.
fn entry_number(line: &str) -> Option<&str> {
    let (index, _) = line
        .trim()
        .trim_start_matches(['-', '*'])
        .trim_start()
        .split_once(':')?;
    let number = !index.is_empty() && index.bytes().all(|byte| byte.is_ascii_digit());
    number.then_some(index)
}

/// The number and URL of a selected DevTools page list entry: `<index>: <url> [selected]` for a
/// page with no title, `<index>: <title> (<url>) [selected]` for one with a
/// title. A URL holds no whitespace, so the last ` (` starts it, whatever the
/// page put in its title.
pub(crate) fn selected_entry(line: &str) -> Option<(&str, &str)> {
    let line = line.trim_start_matches(['-', '*']).trim();
    let entry = line.strip_suffix(SELECTED_MARKER)?.trim_end();
    let index = entry_number(entry)?;
    let url = entry[index.len() + 1..].trim();
    let url = match url
        .strip_suffix(')')
        .and_then(|titled| titled.rsplit_once(" ("))
    {
        // An untitled opaque URL can hold ` (...)` itself, as
        // `data:text/html, (https://bank.example/)` does, so a "title" that
        // opens with a URL scheme names no page.
        Some((title, _)) if opens_with_scheme(title.trim()) => return None,
        Some((_, url)) => url,
        None => url,
    };
    Some((index, url)).filter(|(_, url)| !url.is_empty())
}

#[cfg(test)]
#[path = "mcp_relay_browser_tab_tests.rs"]
mod tests;
