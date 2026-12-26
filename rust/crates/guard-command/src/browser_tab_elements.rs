//! What a click or typed text in a product browser lands on (Silent Browser Protection, C6).
//!
//! The product's `read_page` and `find` list the page's elements as `button "Save" [ref_12]`, and a
//! later click names only `ref_12`. Guard keeps the names, so a step that deletes, sends, pays or
//! signs in is still told from an ordinary one. The page chooses these names, so a name never
//! makes a step quieter than the person's own answer for the site: an element without one, a
//! bare picture position and an unknown key keep their question.

use std::collections::HashMap;

use serde_json::{Map, Value};

const MAX_ELEMENTS: usize = 4096;
const MAX_NAME_BYTES: usize = 400;
const CLICKS: [&str; 4] = ["left_click", "double_click", "triple_click", "hover"];
/// Keys that move inside a page. Enter can send a form, and a shortcut can do anything.
const MOVING_KEYS: [&str; 14] = [
    "tab",
    "shift+tab",
    "escape",
    "up",
    "down",
    "left",
    "right",
    "arrowup",
    "arrowdown",
    "arrowleft",
    "arrowright",
    "pageup",
    "pagedown",
    "backspace",
];

/// What an act names as its target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActTarget {
    /// The element with this reference.
    Element(String),
    /// Whatever holds the focus.
    Focus,
    /// Nothing Guard can name.
    Unknown,
}

impl ActTarget {
    pub(crate) fn of(tool: &str, arguments: &Map<String, Value>) -> Self {
        let text = |key| arguments.get(key).and_then(Value::as_str);
        let only = |known: &[&str]| {
            arguments.keys().all(|key| {
                matches!(key.as_str(), "action" | "tabId" | "action_summary")
                    || known.contains(&key.as_str())
            })
        };
        let element =
            || text("ref").map_or(Self::Unknown, |element| Self::Element(element.to_owned()));
        match (tool, text("action")) {
            ("form_input", None) if only(&["ref", "value"]) => element(),
            ("computer", Some(action)) if CLICKS.contains(&action) && only(&["ref"]) => element(),
            ("computer", Some("type"))
                if only(&["text"])
                    && text("text").is_some_and(|typed| !typed.contains(['\n', '\r'])) =>
            {
                Self::Focus
            }
            ("computer", Some("key"))
                if only(&["text", "repeat"])
                    && text("text").is_some_and(|keys| {
                        keys.split_whitespace()
                            .all(|key| MOVING_KEYS.contains(&key.to_ascii_lowercase().as_str()))
                    }) =>
            {
                Self::Focus
            }
            _ => Self::Unknown,
        }
    }
}

/// The names one tab's elements were last listed under.
#[derive(Debug, Clone, Default)]
pub(crate) struct TabElements {
    /// `None` for an element the product listed without a name.
    names: HashMap<String, Option<String>>,
    /// The name of the element that was used last, which typed text goes to.
    focus: Option<String>,
}

impl TabElements {
    /// Notes the elements an answer lists. Only an answer of `read_page` or `find` may come here.
    pub(crate) fn note(&mut self, answer: &Value) {
        let mut listed: HashMap<String, Option<String>> = HashMap::new();
        let items = answer.get("content").unwrap_or(answer);
        let texts = match items {
            Value::String(text) => vec![text.as_str()],
            Value::Array(items) => items
                .iter()
                .filter_map(|item| item.get("text")?.as_str())
                .collect(),
            _ => Vec::new(),
        };
        for line in texts.into_iter().flat_map(str::lines) {
            for (element, name) in elements(line) {
                let room = listed.len() < MAX_ELEMENTS;
                match listed.get_mut(element) {
                    // One reference under two names: a page can print a line that looks like the
                    // product's own. Both names count.
                    Some(known) => {
                        *known = known
                            .take()
                            .zip(name)
                            .map(|(known, name)| format!("{known} {name}"));
                    }
                    None if room => {
                        listed.insert(element.to_owned(), name.map(str::to_owned));
                    }
                    None => {}
                }
            }
        }
        if self.names.len() + listed.len() > MAX_ELEMENTS {
            self.names.clear();
        }
        self.names.extend(listed);
    }

    /// Notes that an act ran, so typed text now goes to the element it used.
    pub(crate) fn used(&mut self, target: &ActTarget) {
        if *target != ActTarget::Focus {
            self.focus = self.name(target).map(str::to_owned);
        }
    }

    /// The name of what `target` acts on.
    pub(crate) fn name(&self, target: &ActTarget) -> Option<&str> {
        match target {
            ActTarget::Element(element) => self.names.get(element)?.as_deref(),
            ActTarget::Focus => self.focus.as_deref(),
            ActTarget::Unknown => None,
        }
    }
}

/// The references in one line, each with the text the line quotes before it.
fn elements(line: &str) -> Vec<(&str, Option<&str>)> {
    let marks: Vec<(usize, &str)> = line
        .match_indices("[ref_")
        .filter_map(|(at, _)| {
            let element = &line[at + 1..];
            Some((at, &element[..element.find(']')?]))
        })
        .collect();
    let single = marks.len() == 1;
    marks
        .into_iter()
        .map(|(at, element)| {
            let name = line[..at]
                .trim_end()
                .strip_suffix('"')
                .and_then(|before| Some(&before[before.find('"')? + 1..]))
                .filter(|name| single && !name.trim().is_empty() && name.len() <= MAX_NAME_BYTES);
            (element, name)
        })
        .collect()
}

#[cfg(test)]
#[path = "browser_tab_elements_tests.rs"]
mod tests;
