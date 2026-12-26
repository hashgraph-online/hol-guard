//! Which ordinary steps need no question in a throw-away browser (`clean-session`, D5).
//!
//! In a browser Guard started, that nobody signed in to and nobody typed a password into, an
//! ordinary click can only do what any visitor could do. The relay names the control from the
//! page it read itself. The agent's own words for it can only make the answer stricter.
//! The resident still decides: this only tells it what the relay saw.

use std::collections::{HashMap, HashSet};

use guard_command::browser_leak_address::{has_unknown_part, site_of, text_has_unknown_part};
use guard_command::browser_mcp_intent::classify_operation;
use guard_command::browser_step_kind::{name_step_kind, text_names_step};
use guard_contracts::BrowserIntentV1;
use serde_json::{Map, Value};

use crate::browser_secrets::mentions_placeholder;

/// The request field, sent only when it is true.
const FIELD: &str = "browser_first_click";
/// The tools whose answer is the page's own list of controls.
const SNAPSHOTS: [&str; 2] = ["browser_snapshot", "take_snapshot"];
const CLICKS: [&str; 2] = ["browser_click", "click"];
const TYPES: [&str; 2] = ["browser_type", "fill"];
const FORMS: [&str; 2] = ["browser_fill_form", "fill_form"];
const KEYS: [&str; 2] = ["browser_press_key", "press_key"];
/// Interactions that put no text of the agent's on the page.
const POINTS: [&str; 5] = [
    "browser_hover",
    "hover",
    "browser_select_option",
    "browser_drag",
    "drag",
];
/// The arguments an ordinary step may have. Any other one asks. A call that names a tab other than
/// the selected one has no known page (`mcp_relay_browser_page.rs`), so `pageId` opens no other tab.
const PLAIN_ARGUMENTS: [&str; 8] = [
    "element", "ref", "target", "uid", "text", "value", "submit", "pageId",
];
const REFERENCES: [&str; 3] = ["ref", "target", "uid"];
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
/// Words on a control that sends, keeps or starts something, next to the strict steps every
/// site grant leaves out.
const COMMITS: [&str; 24] = [
    "submit",
    "comment",
    "reply",
    "book",
    "register",
    "sign",
    "signup",
    "create",
    "join",
    "upload",
    "save",
    "confirm",
    "order",
    "subscribe",
    "unsubscribe",
    "vote",
    "report",
    "apply",
    "donate",
    "invite",
    "contact",
    "reserve",
    "enroll",
    "agree",
];
/// Once the agent typed on a page, only a button that looks something up is ordinary.
const LOOKUPS: [&str; 5] = ["search", "find", "filter", "go", "show"];
const SECRET_FIELDS: [&str; 10] = [
    "password",
    "passcode",
    "passphrase",
    "pin",
    "code",
    "otp",
    "token",
    "secret",
    "key",
    "cvv",
];

/// Whether the browser has anything of the person's in it.
#[derive(Clone, Debug, PartialEq)]
enum Throwaway {
    Clean,
    /// Guard filled a saved password in on this site, or the person signed in on it. Other sites
    /// are over.
    SignedIn(String),
    /// The person had the browser and gave it back. The page it shows next is the one they signed
    /// in on, if it is on the site named here.
    Handed(Option<String>),
    Over,
}

#[derive(Clone, Debug, PartialEq)]
struct Control {
    role: String,
    name: String,
}

pub(super) struct FirstClick {
    state: Throwaway,
    controls: HashMap<String, Control>,
    /// The page `controls` were read on.
    shown_on: Option<String>,
    /// The agent typed on the open page.
    typed: bool,
    /// How often the person had the browser before the last step.
    turns: u32,
    /// How many kept sign-ins Guard had put back before the last step.
    restored: usize,
}

impl FirstClick {
    /// `clean`: the launch brings nothing of the person's into the browser.
    pub(super) fn of_launch(clean: bool) -> Self {
        Self {
            state: if clean {
                Throwaway::Clean
            } else {
                Throwaway::Over
            },
            controls: HashMap::new(),
            shown_on: None,
            typed: false,
            turns: 0,
            restored: 0,
        }
    }

    /// Whether the person had the browser since the last step. `turns` counts all of them.
    pub(super) fn handed_over(&mut self, turns: u32) -> bool {
        if self.turns == turns {
            return false;
        }
        self.turns = turns;
        self.state = match std::mem::replace(&mut self.state, Throwaway::Over) {
            Throwaway::Clean => Throwaway::Handed(None),
            Throwaway::SignedIn(site) => Throwaway::Handed(Some(site)),
            state => state,
        };
        self.leave_page();
        true
    }

    /// Guard put kept sign-ins back on `sites`, in this order. Whether one of them is new.
    pub(super) fn restored(&mut self, sites: &[String]) -> bool {
        let new = sites.get(self.restored..).unwrap_or_default();
        for site in new {
            self.state = match std::mem::replace(&mut self.state, Throwaway::Over) {
                Throwaway::Clean => Throwaway::SignedIn(site.clone()),
                Throwaway::SignedIn(held) if held == *site => Throwaway::SignedIn(held),
                Throwaway::Handed(held) if held.as_ref().is_none_or(|held| held == site) => {
                    Throwaway::Handed(Some(site.clone()))
                }
                _ => Throwaway::Over,
            };
        }
        if self.state == Throwaway::Over {
            self.controls.clear();
        }
        self.restored = sites.len();
        !new.is_empty()
    }

    /// Whether nothing of the person's is in the browser, a saved password aside.
    pub(super) fn throwaway(&self) -> bool {
        matches!(self.state, Throwaway::Clean | Throwaway::SignedIn(_))
    }

    /// The site Guard filled a saved password in on.
    pub(super) fn signed_in(&self) -> Option<&str> {
        match &self.state {
            Throwaway::SignedIn(site) => Some(site),
            _ => None,
        }
    }

    /// Tells the resident when the step in `params` is an ordinary one. `started` is the driver
    /// whose browser Guard started; in any other browser no step is.
    pub(super) fn note(
        &self,
        started: Option<&str>,
        params: &Map<String, Value>,
        page: Option<&str>,
        request: &mut Value,
    ) {
        // Without a known page the mark only has the browser asked for it: the resident counts it
        // with a page, and the step is then judged here again on the page the browser named.
        let page = page.or(self.shown_on.as_deref());
        if started.is_some() && self.is_ordinary(params, page).is_some() {
            request[FIELD] = Value::Bool(true);
        }
    }

    fn is_ordinary(&self, params: &Map<String, Value>, page: Option<&str>) -> Option<()> {
        let page = page.filter(|page| self.shown_on.as_deref() == Some(page))?;
        match &self.state {
            Throwaway::Clean => {}
            Throwaway::SignedIn(site) if site_of(page).as_ref() == Some(site) => {}
            _ => return None,
        }
        let tool = params.get("name")?.as_str()?;
        let arguments = params.get("arguments")?.as_object()?;
        let known = |name: &String| PLAIN_ARGUMENTS.contains(&name.as_str());
        if !arguments.keys().all(known) {
            return None;
        }
        let control = self.control(arguments)?;
        if commits(&control.name) || words_of(arguments).is_some_and(commits) {
            return None;
        }
        let typing = matches!(control.role.as_str(), "textbox" | "searchbox");
        if CLICKS.contains(&tool) {
            let presses = control.role == "button" && self.typed;
            return (!presses || has_word(&control.name, &LOOKUPS)).then_some(());
        }
        if !TYPES.contains(&tool) || !typing || is_secret_field(&control.name) {
            return None;
        }
        let text = typed_text(arguments)?;
        if mentions_placeholder(text) || text_has_unknown_part(text) {
            return None;
        }
        let looks_up = control.role == "searchbox" || has_word(&control.name, &["search"]);
        match arguments.get("submit") {
            None | Some(Value::Bool(false)) => Some(()),
            Some(Value::Bool(true)) => looks_up.then_some(()),
            Some(_) => None,
        }
    }

    /// The words of the control a call is aimed at on `page`, when the page itself showed them.
    /// Without a known page they only have the browser asked for it, as in [`Self::note`].
    pub(super) fn button(&self, params: &Map<String, Value>, page: Option<&str>) -> Option<&str> {
        page.or(self.shown_on.as_deref())
            .filter(|page| self.shown_on.as_deref() == Some(page))?;
        let control = self.control(params.get("arguments")?.as_object()?)?;
        Some(control.name.as_str())
    }

    /// The control a call is aimed at, as the page itself showed it.
    fn control(&self, arguments: &Map<String, Value>) -> Option<&Control> {
        let mut aims = REFERENCES.iter().filter_map(|key| arguments.get(*key));
        let aim = aims.next()?.as_str()?;
        aims.all(|other| other.as_str() == Some(aim))
            .then(|| self.controls.get(aim))?
    }

    /// The allowed call `message` is about to be written.
    pub(super) fn forwarding(&mut self, server: &str, message: &Value, page: Option<&str>) {
        let tool = message.pointer("/params/name").and_then(Value::as_str);
        let empty = Map::new();
        let arguments = message
            .pointer("/params/arguments")
            .and_then(Value::as_object)
            .unwrap_or(&empty);
        let Some((tool, intent)) =
            tool.and_then(|tool| Some((tool, classify_operation(tool, server)?)))
        else {
            return self.end();
        };
        match intent {
            BrowserIntentV1::Inspect => {}
            // The page the person left is not read yet, and this step may lead to another one.
            _ if matches!(self.state, Throwaway::Handed(_)) => self.end(),
            BrowserIntentV1::Navigation => {
                self.leave_page();
                // A link with a random part may sign the browser in.
                if arguments
                    .values()
                    .filter_map(Value::as_str)
                    .any(has_unknown_part)
                {
                    self.end();
                }
            }
            BrowserIntentV1::Interact => self.interacting(tool, arguments, page),
            _ => self.end(),
        }
    }

    fn interacting(&mut self, tool: &str, arguments: &Map<String, Value>, page: Option<&str>) {
        if CLICKS.contains(&tool) {
            self.leave_page();
        } else if KEYS.contains(&tool) {
            let key = arguments.get("key").and_then(Value::as_str);
            // One character at a time is typing Guard cannot read.
            if key.is_none_or(|key| key.chars().count() < 2) {
                self.end();
            }
            self.leave_page();
        } else if TYPES.contains(&tool) {
            self.typing(arguments, page);
            if arguments.get("submit") == Some(&Value::Bool(true)) {
                self.leave_page();
            }
        } else if FORMS.contains(&tool) {
            let fields = arguments
                .get("fields")
                .or_else(|| arguments.get("elements"))
                .and_then(Value::as_array);
            for field in fields.into_iter().flatten() {
                match field.as_object() {
                    Some(field) => self.typing(field, page),
                    None => self.end(),
                }
            }
        } else if !POINTS.contains(&tool) {
            self.end();
        }
    }

    fn typing(&mut self, field: &Map<String, Value>, page: Option<&str>) {
        self.typed = true;
        if typed_text(field).is_some_and(mentions_placeholder) {
            let site = page.and_then(site_of);
            self.state = match (&self.state, site) {
                (Throwaway::Clean, Some(site)) => Throwaway::SignedIn(site),
                (Throwaway::SignedIn(before), Some(site)) if *before == site => return,
                _ => Throwaway::Over,
            };
            return;
        }
        // A password the agent typed itself signs the browser in, and a field nobody can name
        // may be one.
        let shown = self.control(field).map(|control| control.name.clone());
        let said = words_of(field);
        let named = shown.is_some() || said.is_some();
        if !named
            || shown.as_deref().is_some_and(is_secret_field)
            || said.is_some_and(is_secret_field)
        {
            self.end();
        }
    }

    fn end(&mut self) {
        self.state = Throwaway::Over;
        self.controls.clear();
    }

    fn leave_page(&mut self) {
        self.controls.clear();
        self.shown_on = None;
        self.typed = false;
    }

    /// The browser answered `tool` with `text` while `page` was open.
    pub(super) fn answered(&mut self, tool: &str, page: Option<&str>, text: &str, cut: bool) {
        // Playwright names no page after typing. What the page showed then still counts, but
        // only for a step on that same page once the browser has confirmed it.
        let only_typed = page.is_none() && TYPES.contains(&tool);
        if !only_typed && (page.is_none() || self.shown_on.as_deref() != page) {
            self.controls.clear();
            self.shown_on = None;
        }
        if !SNAPSHOTS.contains(&tool) {
            return;
        }
        if let Throwaway::Handed(before) = &self.state {
            self.state = match page.and_then(site_of) {
                Some(site) if before.as_ref().is_none_or(|before| *before == site) => {
                    Throwaway::SignedIn(site)
                }
                _ => Throwaway::Over,
            };
        }
        self.controls = if cut || !self.throwaway() {
            HashMap::new()
        } else {
            controls_in(text)
        };
        self.shown_on = page.map(str::to_owned);
    }
}

/// The controls a snapshot names, by their reference. A reference the text holds twice is left
/// out: page text could have written the second one.
fn controls_in(text: &str) -> HashMap<String, Control> {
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

/// What the agent itself calls the control.
fn words_of(arguments: &Map<String, Value>) -> Option<&str> {
    let said = arguments.get("element").or_else(|| arguments.get("name"));
    said.and_then(Value::as_str)
        .filter(|words| !words.trim().is_empty())
}

fn typed_text(arguments: &Map<String, Value>) -> Option<&str> {
    let text = arguments.get("text").or_else(|| arguments.get("value"));
    text.and_then(Value::as_str)
}

/// Whether a control with this name does more than show something.
fn commits(name: &str) -> bool {
    name_step_kind(name).is_some() || text_names_step(name) || has_word(name, &COMMITS)
}

fn is_secret_field(name: &str) -> bool {
    has_word(name, &SECRET_FIELDS)
}

fn has_word(text: &str, words: &[&str]) -> bool {
    text.split(|letter: char| !letter.is_alphanumeric())
        .any(|word| words.iter().any(|known| word.eq_ignore_ascii_case(known)))
}

#[cfg(test)]
#[path = "mcp_relay_resident_first_click_tests.rs"]
mod tests;
