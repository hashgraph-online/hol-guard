//! What a page snapshot of the Playwright or DevTools driver shows: the controls by their
//! reference, and the page's address where the driver writes it into the snapshot itself.

use std::collections::{HashMap, HashSet};

/// The roles of a control a person clicks on. A picture inside a button is not one: the button's
/// own name would be missing.
const CONTROLS: [&str; 10] = [
    "button",
    "link",
    "tab",
    "menuitem",
    "checkbox",
    "radio",
    "switch",
    "option",
    "searchbox",
    "textbox",
];

#[derive(Clone, Debug, PartialEq)]
pub(super) struct Control {
    pub(super) role: String,
    pub(super) name: String,
}

/// The controls a snapshot names, by their reference. A reference the text holds twice is left
/// out: page text could have written the second one.
pub(super) fn controls_in(text: &str) -> HashMap<String, Control> {
    let mut controls = HashMap::new();
    let mut seen = HashSet::new();
    let mut twice = HashSet::new();
    for line in text.lines() {
        for reference in references(line) {
            if !seen.insert(reference.to_owned()) {
                twice.insert(reference.to_owned());
            }
        }
        if let Some((reference, control)) = playwright_line(line).or_else(|| devtools_line(line)) {
            controls.insert(reference.to_owned(), control);
        }
    }
    controls.retain(|reference, _| !twice.contains(reference));
    controls
}

fn references(line: &str) -> impl Iterator<Item = &str> {
    let bracketed = line
        .split("[ref=")
        .skip(1)
        .filter_map(|rest| rest.split_once(']').map(|(reference, _)| reference));
    let plain = line
        .split("uid=")
        .skip(1)
        .filter_map(|rest| rest.split_whitespace().next());
    bracketed.chain(plain)
}

/// `- button "Continue" [ref=e5] [cursor=pointer]:`, which YAML may put in single quotes.
fn playwright_line(line: &str) -> Option<(&str, Control)> {
    let item = line.trim_start().strip_prefix("- ")?;
    let item = item.strip_prefix('\'').unwrap_or(item);
    let (control, rest) = role_and_name(item)?;
    let (attributes, _) = rest.rsplit_once(']')?;
    let reference = attributes.split("[ref=").nth(1)?.split(']').next()?;
    Some((reference, control))
}

/// `uid=1_2 button "Continue"`.
fn devtools_line(line: &str) -> Option<(&str, Control)> {
    let (reference, item) = line.trim_start().strip_prefix("uid=")?.split_once(' ')?;
    Some((reference, role_and_name(item)?.0))
}

/// The address in the line a DevTools snapshot opens with, which the driver writes:
/// `uid=1_0 RootWebArea "Shop" url="https://shop.example/"`. A title that could pass for the
/// address names no page. The address only counts once the browser itself confirms the same one.
pub(super) fn devtools_page(text: &str) -> Option<&str> {
    let mut lines = text.lines().map(str::trim).filter(|line| !line.is_empty());
    let line = lines.find(|line| !line.starts_with("## "))?;
    let (_, item) = line.strip_prefix("uid=")?.split_once(' ')?;
    let mut parts = item.strip_prefix("RootWebArea ")?.split("url=\"");
    let (_, address, None) = (parts.next()?, parts.next()?, parts.next()) else {
        return None;
    };
    let address = address.strip_suffix('"')?;
    (!address.contains(['"', ' '])).then_some(address)
}

fn role_and_name(item: &str) -> Option<(Control, &str)> {
    let (role, quoted) = item.split_once(' ')?;
    if !CONTROLS.contains(&role) || !quoted.starts_with('"') {
        return None;
    }
    let mut escaped = false;
    let end = quoted.char_indices().skip(1).find_map(|(index, letter)| {
        let closes = letter == '"' && !escaped;
        escaped = letter == '\\' && !escaped;
        closes.then_some(index)
    })?;
    let name = quoted[1..end].trim();
    let control = Control {
        role: role.to_owned(),
        name: name.to_owned(),
    };
    (!name.is_empty()).then_some((control, &quoted[end + 1..]))
}
