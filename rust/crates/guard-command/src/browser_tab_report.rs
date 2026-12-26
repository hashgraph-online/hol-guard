//! Which page each tab shows, in the browser's own words.
//!
//! Claude Code's two built-in browsers end nearly every answer with a block of their own:
//!
//! ```text
//! Tab Context:
//! - Executed on tabId: 7
//! - Available tabs:
//!   • tabId 7: "Example shop" ("https://shop.example.test/")
//! ```
//!
//! A page writes the text in front of the block, and it chooses its own title. So the block counts
//! only when it stands where no page text can stand, when no second one stands there, and when every
//! line of it reads in full from its end. Anything else is no report, and Guard asks.

use serde_json::Value;

const MARKER: &str = "Tab Context:";
const RAN_ON: &str = "- Executed on tabId: ";
const LIST: &str = "- Available tabs:";
const TAB: &str = "  • tabId ";

/// Where the block stands in an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// In a content item of its own, after the first one.
    OwnItem,
    /// At the end of the last text item, after the text of a batch's last step. Only for a batch
    /// whose last step always carries the block: a page can write a block of its own, but it can
    /// never keep the real one out, and two are none.
    EndOfBatch,
}

/// The tabs one answer names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TabReport {
    ran_on: String,
    tabs: Vec<(String, String)>,
}

impl TabReport {
    /// The report in `answer`, the result of a tool call as the agent received it.
    pub fn read(answer: &Value, place: Place) -> Option<Self> {
        let items = answer
            .get("content")
            .unwrap_or(answer)
            .as_array()
            .filter(|items| items.len() < 1_000)?;
        let texts: Vec<(usize, &str)> = items
            .iter()
            .enumerate()
            .filter_map(|(at, item)| Some((at, item.get("text")?.as_str()?)))
            .collect();
        match place {
            Place::OwnItem => {
                // The first item is the page's own text. A block in it counts for nothing.
                let mut marked = texts
                    .iter()
                    .filter(|(at, text)| *at > 0 && text.contains(MARKER));
                let (_, text) = marked.next()?;
                if marked.next().is_some() {
                    return None;
                }
                Self::block(text)
            }
            Place::EndOfBatch => {
                let (_, text) = texts.last()?;
                let start = text.find(MARKER)?;
                let own_line = start == 0 || text[..start].ends_with('\n');
                own_line.then(|| Self::block(&text[start..])).flatten()
            }
        }
    }

    /// The answer to a request for the list of tabs: JSON the product writes itself, in the first
    /// text item. It says nothing about the tab in front.
    pub fn list(answer: &Value) -> Option<Self> {
        let items = answer.get("content").unwrap_or(answer);
        let text = match items {
            Value::String(text) => text.as_str(),
            _ => items.as_array()?.first()?.get("text")?.as_str()?,
        };
        let mut values = serde_json::Deserializer::from_str(text).into_iter::<Value>();
        let list = values.next()?.ok()?;
        let entries = ["availableTabs", "tabs"]
            .iter()
            .find_map(|key| list.get(key))
            .unwrap_or(&list)
            .as_array()?;
        let mut tabs: Vec<(String, String)> = Vec::new();
        for entry in entries {
            let id = match entry.get("tabId").or_else(|| entry.get("id"))? {
                Value::Number(id) => id.to_string(),
                id => tab_id(id.as_str()?)?,
            };
            if tabs.iter().any(|(known, _)| *known == id) {
                return None;
            }
            tabs.push((id, entry.get("url")?.as_str()?.to_owned()));
        }
        let ran_on = String::new();
        Some(Self { ran_on, tabs })
    }

    /// The tab the call ran on.
    pub fn tab(&self) -> &str {
        &self.ran_on
    }

    /// The address of the page that tab shows now.
    pub fn page(&self) -> &str {
        self.page_of(&self.ran_on).unwrap_or_default()
    }

    /// The address of the page `tab` shows, if the browser lists that tab.
    pub fn page_of(&self, tab: &str) -> Option<&str> {
        self.tabs
            .iter()
            .find_map(|(id, address)| (id == tab).then_some(address.as_str()))
    }

    /// Every tab the browser lists, with its page's address.
    pub fn pages(&self) -> impl Iterator<Item = (&str, &str)> {
        self.tabs
            .iter()
            .map(|(tab, page)| (tab.as_str(), page.as_str()))
    }

    fn block(text: &str) -> Option<Self> {
        if text.matches(MARKER).count() != 1 {
            return None;
        }
        let mut lines = text.trim_end().split('\n');
        (lines.next()? == MARKER).then_some(())?;
        let ran_on = tab_id(lines.next()?.strip_prefix(RAN_ON)?)?;
        (lines.next()? == LIST).then_some(())?;
        let mut tabs: Vec<(String, String)> = Vec::new();
        let mut ended = false;
        for line in lines {
            if let Some(tab) = line.strip_prefix(TAB).filter(|_| !ended) {
                let (id, address) = listed(tab)?;
                if tabs.iter().any(|(known, _)| *known == id) {
                    return None;
                }
                tabs.push((id, address));
            } else if line.is_empty() || line.starts_with("- ") {
                // The pane adds a note of its own after the list.
                ended = true;
            } else {
                return None;
            }
        }
        let known = tabs.iter().any(|(id, _)| *id == ran_on);
        known.then_some(Self { ran_on, tabs })
    }
}

/// `7: "<title>" ("<address>")`. The title is the page's own and may hold anything, so the address
/// is read from the end of the line.
fn listed(tab: &str) -> Option<(String, String)> {
    let (id, rest) = tab.split_once(": \"")?;
    let (_, address) = rest.strip_suffix("\")")?.rsplit_once("\" (\"")?;
    let plain = !address.is_empty()
        && !address
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '"');
    plain.then_some((tab_id(id)?, address.to_owned()))
}

fn tab_id(text: &str) -> Option<String> {
    let plain = !text.is_empty()
        && text.len() <= 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'));
    plain.then(|| text.to_owned())
}

#[cfg(test)]
#[path = "browser_tab_report_tests.rs"]
mod tests;
