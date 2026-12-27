//! What one tool call would send to a site: the addresses it opens, the text it types or posts,
//! the scripts it runs and the words it searches for (Silent Browser Protection, B5 and B6).
//!
//! The hook and the relay both read a call here, so a step gives the same parts on either route.
//! A tool's name only ever adds a reading. An argument this module does not know counts as text.

use serde_json::Value;

use crate::browser_leak_check::{add_new, LeakFinding, LeakSession};
use crate::browser_leak_pages::Pages;

/// How many parts of one call are judged apart. Texts after these are judged together: a part that
/// nobody read would be a way out.
const MAX_STEPS: usize = 256;

/// One thing a call sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeakStep {
    Open(String),
    Text(String),
    Script(String),
    Search(String),
}

/// One step, and the tab it runs in. The name is empty when the call names none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TabStep {
    pub tab: String,
    pub step: LeakStep,
}

/// Arguments that hold an address, written without the marks between words.
const ADDRESS_KEYS: [&str; 8] = [
    "url",
    "uri",
    "href",
    "address",
    "link",
    "targeturl",
    "starturl",
    "urls",
];
/// Arguments that point at something on the page or in the browser. The page never gets them.
const POINTER_KEYS: [&str; 31] = [
    "ref",
    "element",
    "selector",
    "uid",
    "id",
    "index",
    "tabid",
    "tabgroupid",
    "action",
    "method",
    "name",
    "type",
    "button",
    "description",
    "startref",
    "endref",
    "startelement",
    "endelement",
    "fromuid",
    "touid",
    "sourceselector",
    "targetselector",
    "modifiers",
    "direction",
    "level",
    "format",
    "imageid",
    "language",
    "intent",
    "waituntil",
    "actions",
];
/// Arguments that hold text whatever it looks like.
const TEXT_KEYS: [&str; 5] = ["text", "value", "input", "content", "body"];
const SCRIPT_KEYS: [&str; 9] = [
    "script",
    "code",
    "function",
    "expression",
    "js",
    "javascript",
    "functiondeclaration",
    "scriptsource",
    "initscript",
];
const FILE_KEYS: [&str; 7] = [
    "path",
    "paths",
    "file",
    "files",
    "filename",
    "filepath",
    "filepaths",
];
/// Parts of a tool's name that say its text is a script.
const SCRIPT_TOOLS: [&str; 5] = ["script", "evaluate", "eval", "runcode", "cdp"];
/// Read-only tools of the shipped drivers. The text they take is looked for on the page.
const LOOKING_TOOLS: [&str; 10] = [
    "find",
    "waitfor",
    "readpage",
    "getpagetext",
    "readconsolemessages",
    "readnetworkrequests",
    "snapshot",
    "takesnapshot",
    "takescreenshot",
    "consolemessages",
];

pub use crate::browser_page_tool::plain;

/// What the browser call `tool` sends with `arguments`. A batch is read part by part by its
/// caller ([`crate::browser_batch::browser_batch_parts`]).
pub fn browser_steps(tool: &str, arguments: &Value) -> Vec<LeakStep> {
    if crate::browser_page_tool::is_page_tool(tool) {
        return page_tool_steps(arguments);
    }
    let tool = plain(tool);
    let tool = tool.strip_prefix("browser").unwrap_or(&tool);
    let call = Call {
        script: SCRIPT_TOOLS.iter().any(|part| tool.contains(part)),
        looking: LOOKING_TOOLS.contains(&tool),
        upload: tool.contains("upload"),
    };
    let mut steps = Vec::new();
    call.read("", arguments, &mut steps);
    steps
}

/// What a web fetch or web search tool sends. `None` for every other tool.
pub fn web_steps(tool: &str, arguments: &Value) -> Option<Vec<LeakStep>> {
    let last = tool.rsplit("__").next().unwrap_or(tool);
    let texts = |keys: &[&str]| -> Vec<String> {
        keys.iter()
            .filter_map(|key| arguments.get(*key))
            .flat_map(|value| match value {
                Value::Array(items) => items.iter().filter_map(Value::as_str).collect(),
                value => value.as_str().into_iter().collect::<Vec<_>>(),
            })
            .map(str::to_owned)
            .collect()
    };
    let steps = match plain(last).as_str() {
        "webfetch" | "fetchweb" | "fetch" | "fetchurl" => texts(&["url", "urls"])
            .iter()
            .map(|address| open(address))
            .collect(),
        "websearch" | "searchweb" => texts(&["query", "queries", "search_term", "q"])
            .into_iter()
            .map(LeakStep::Search)
            .collect(),
        // Some agents read a web page with their file tool.
        "read" => texts(&["path", "file_path", "url"])
            .iter()
            .filter(|path| is_web(path))
            .map(|address| open(address))
            .collect(),
        _ => return None,
    };
    let steps: Vec<LeakStep> = steps;
    (!steps.is_empty()).then_some(steps)
}

/// What a call of a tool the page offers sends: all of it but the tab. The page gets every name and
/// text as written, so no key only points at something here.
fn page_tool_steps(arguments: &Value) -> Vec<LeakStep> {
    let sent = || {
        let fields = arguments.as_object().into_iter().flatten();
        fields.filter_map(|(key, value)| {
            // A number that names the tab is the driver's own. The page never gets it.
            let tab =
                value.is_number() && crate::browser_page_tool::TAB_KEYS.contains(&key.as_str());
            let reaches = key == "name" || !POINTER_KEYS.contains(&plain(key).as_str());
            (reaches && !tab).then_some(value)
        })
    };
    // First, so the texts as written are the last ones the session remembers.
    let pieces = crate::browser_leak_pieces::joined_pieces(sent());
    let mut steps: Vec<LeakStep> = pieces.map(LeakStep::Text).into_iter().collect();
    for value in sent() {
        page_texts(value, &mut steps);
    }
    steps
}

fn page_texts(value: &Value, steps: &mut Vec<LeakStep>) {
    match value {
        Value::Object(fields) => {
            for (name, value) in fields {
                add_step(steps, LeakStep::Text(name.clone()));
                page_texts(value, steps);
            }
        }
        Value::Array(items) => {
            for item in items {
                page_texts(item, steps);
            }
        }
        Value::String(text) if !text.trim().is_empty() => {
            add_step(steps, LeakStep::Text(text.clone()));
            if let Some(inner) = crate::browser_page_tool::inner_json(text) {
                page_texts(&inner, steps);
            }
        }
        Value::Number(number) => add_step(steps, LeakStep::Text(number.to_string())),
        _ => {}
    }
}

/// Adds `step`. Past `MAX_STEPS` a text joins the text before it, and a script the script.
fn add_step(steps: &mut Vec<LeakStep>, step: LeakStep) {
    if steps.len() >= MAX_STEPS {
        match (steps.last_mut(), &step) {
            (Some(LeakStep::Text(all)), LeakStep::Text(more))
            | (Some(LeakStep::Script(all)), LeakStep::Script(more)) => {
                all.push('\n');
                all.push_str(more);
                return;
            }
            _ => {}
        }
    }
    steps.push(step);
}

fn is_web(text: &str) -> bool {
    let start = text.trim_start().get(..8).unwrap_or(text.trim_start());
    let start = start.to_ascii_lowercase();
    start.starts_with("https://") || start.starts_with("http://")
}

/// The step of an address argument. A browser completes an address written without its scheme, and
/// runs one that holds a page or a script of its own.
fn open(address: &str) -> LeakStep {
    // A browser drops control characters around an address, and tabs and line ends inside it.
    let address: String = address
        .trim_matches(|character: char| character.is_control() || character.is_whitespace())
        .chars()
        .filter(|character| !matches!(character, '\t' | '\n' | '\r'))
        .collect();
    let address = address.as_str();
    let lower = address.to_ascii_lowercase();
    if ["javascript:", "data:", "blob:"]
        .iter()
        .any(|scheme| lower.starts_with(scheme))
    {
        return LeakStep::Script(address.to_owned());
    }
    let address = if lower.starts_with("view-source:") {
        &address["view-source:".len()..]
    } else {
        address
    };
    if address.contains("://") || !address.contains(['.', ':']) {
        return LeakStep::Open(address.to_owned());
    }
    LeakStep::Open(format!("https://{}", address.trim_start_matches('/')))
}

struct Call {
    script: bool,
    looking: bool,
    upload: bool,
}

impl Call {
    fn read(&self, key: &str, value: &Value, steps: &mut Vec<LeakStep>) {
        match value {
            Value::Object(fields) => {
                for (name, value) in fields {
                    self.read(&plain(name), value, steps);
                }
            }
            Value::Array(items) => {
                for item in items {
                    self.read(key, item, steps);
                }
            }
            Value::String(text) if !text.trim().is_empty() => {
                if let Some(step) = self.text(key, text) {
                    add_step(steps, step);
                }
            }
            _ => {}
        }
    }

    fn text(&self, key: &str, text: &str) -> Option<LeakStep> {
        if ADDRESS_KEYS.contains(&key) || (is_web(text) && !TEXT_KEYS.contains(&key)) {
            return Some(open(text));
        }
        if FILE_KEYS.contains(&key) && !self.script {
            // A site gets the name of an uploaded file, never the folder it is in.
            let name = text.rsplit(['/', '\\']).next().unwrap_or(text);
            return self.upload.then(|| LeakStep::Text(name.to_owned()));
        }
        if POINTER_KEYS.contains(&key) || (key == "target" && is_snapshot_reference(text)) {
            return None;
        }
        if self.script || SCRIPT_KEYS.contains(&key) {
            return Some(LeakStep::Script(text.to_owned()));
        }
        // A named key such as `Enter` is no text. One character is.
        if self.looking || (key == "key" && text.chars().count() > 1) {
            return None;
        }
        Some(LeakStep::Text(text.to_owned()))
    }
}

/// Whether `text` is a name a page snapshot gives a control, such as `e4` or `f1e23`. Tools take it
/// as `target`, which in other tools may hold any text.
fn is_snapshot_reference(text: &str) -> bool {
    let mut rest = text;
    for _ in 0..3 {
        let Some(number) = rest.strip_prefix(['e', 'f', 's']) else {
            return false;
        };
        let digits = number.bytes().take_while(u8::is_ascii_digit).count();
        if !(1..=4).contains(&digits) {
            return false;
        }
        rest = &number[digits..];
        if rest.is_empty() {
            return true;
        }
    }
    false
}

/// The site name of a search tool's answers.
const SEARCH: &str = "a web search";
/// The site name when Guard does not know the page.
pub(crate) const UNKNOWN_PAGE: &str = "a page Guard could not name";

/// One leak a call would cause.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leak {
    pub finding: LeakFinding,
    /// Whether the text is typed or uploaded. Every other leak is in an address, a search or a
    /// script, which have a safe other way.
    pub typed: bool,
}

impl LeakSession {
    /// Everything `steps` would leak, sent in order from `pages`. A step is judged with the ones
    /// before it, so text split over the parts of a batch is seen. Nothing is remembered.
    pub fn check_steps(&mut self, steps: &[TabStep], pages: &Pages) -> Vec<Leak> {
        let mut pages = pages.clone();
        let mut findings = Vec::new();
        let saved = (steps.len() > 1).then(|| self.save());
        let mut opened = Vec::new();
        for step in steps {
            let typed = matches!(step.step, LeakStep::Text(_));
            let leaks = self.step_leaks(&step.step, pages.get(&step.tab));
            add_new(
                &mut findings,
                leaks.into_iter().map(|finding| Leak { finding, typed }),
            );
            if saved.is_some() {
                opened.extend(self.note_step(step, &mut pages));
            }
        }
        if let Some(saved) = saved {
            self.put_back(saved, &opened);
        }
        findings
    }

    /// The steps ran. `pages` move on to the last addresses they opened.
    pub fn note_steps(&mut self, steps: &[TabStep], pages: &mut Pages) {
        for step in steps {
            self.note_step(step, pages);
        }
    }

    fn step_leaks(&self, step: &LeakStep, page: Option<&str>) -> Vec<LeakFinding> {
        let words = |text: &str| match page {
            Some(page) => self.text_leaks(text, page),
            None => self.word_leaks(text, UNKNOWN_PAGE),
        };
        match step {
            LeakStep::Open(address) => self.address_leaks(address),
            LeakStep::Search(text) => self.word_leaks(text, SEARCH),
            LeakStep::Text(text) => words(text),
            LeakStep::Script(script) => self.script_leaks(script, words(script)),
        }
    }

    /// Remembers one step, and gives the mark of an address nothing had given before.
    fn note_step(&mut self, step: &TabStep, pages: &mut Pages) -> Option<u64> {
        match &step.step {
            LeakStep::Open(address) => {
                let added = self.note_opened(address);
                if address.contains("://") {
                    pages.set(&step.tab, address);
                }
                added
            }
            LeakStep::Search(words) => {
                self.note_words(words, SEARCH);
                None
            }
            LeakStep::Text(text) | LeakStep::Script(text) => {
                match pages.get(&step.tab) {
                    Some(page) => self.note_typed(text, page),
                    None => self.note_words(text, UNKNOWN_PAGE),
                }
                None
            }
        }
    }
}

/// Whether a call reads what sites keep in the browser: by its name, or by the script it runs.
pub fn reads_storage(tool: &str, arguments: &Value) -> bool {
    let named = |text: &str| {
        let text = text.to_ascii_lowercase();
        ["cookie", "storage", "indexeddb"]
            .iter()
            .any(|word| text.contains(word))
    };
    named(tool)
        || browser_steps(tool, arguments)
            .iter()
            .any(|step| matches!(step, LeakStep::Script(text) if named(text)))
}

/// The values in a listing of cookies or storage entries. Names, dates and plain words are not
/// values: only a run with both letters and digits counts, a number of nine digits or more, or
/// letters nobody would write.
pub fn stored_values(listing: &str) -> impl Iterator<Item = &str> {
    listing
        .split(|character: char| {
            character.is_whitespace() || "\"'`\\=;,:{}[]()<>|".contains(character)
        })
        .filter(|run| {
            let digits = run.bytes().filter(u8::is_ascii_digit).count();
            let letters = run.bytes().any(|byte| byte.is_ascii_alphabetic());
            !is_time(run)
                && ((run.len() >= 8 && digits > 0 && letters)
                    || digits >= 9
                    || crate::browser_leak_random::is_random(run))
        })
}

/// Whether `run` starts as a date does: `2026-12-25T10`.
fn is_time(run: &str) -> bool {
    let bytes = run.as_bytes();
    bytes.len() >= 10
        && bytes[..10].iter().enumerate().all(|(at, byte)| match at {
            4 | 7 => *byte == b'-',
            _ => byte.is_ascii_digit(),
        })
}

#[cfg(test)]
#[path = "browser_leak_step_tests.rs"]
mod tests;
