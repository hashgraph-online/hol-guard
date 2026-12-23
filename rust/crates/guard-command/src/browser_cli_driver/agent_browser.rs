//! `agent-browser` subcommands as Playwright MCP calls.

use super::{
    place, plain_output, plain_sign_in_output, CliBrowserCall, CliDriver, CliLaunch, Words,
};
use base64::Engine as _;
use serde_json::{json, Map, Value};

const SWITCHES: &[&str] = &[
    "abort",
    "annotate",
    "auto-connect",
    "b",
    "base64",
    "c",
    "clear",
    "compact",
    "delta",
    "exact",
    "full",
    "headed",
    "http-only",
    "i",
    "ignore-https-errors",
    "if-changed",
    "interactive",
    "json",
    "new-tab",
    "secure",
    "submit",
];
const VALUED: &[&str] = &[
    "allow-origin",
    "args",
    "body",
    "button",
    "by",
    "cdp",
    "config",
    "d",
    "depth",
    "engine",
    "executable-path",
    "extension",
    "f",
    "filter",
    "fn",
    "headers",
    "l",
    "label",
    "load",
    "modifiers",
    "name",
    "namespace",
    "p",
    "profile",
    "provider",
    "proxy",
    "restore",
    "s",
    "same-site",
    "selector",
    "session",
    "session-name",
    "state",
    "t",
    "text",
    "u",
    "url",
];
/// Launch options that use the person's own browser or a saved sign-in.
const OWN_BROWSER: &[&str] = &[
    "auto-connect",
    "cdp",
    "profile",
    "restore",
    "session-name",
    "state",
];
/// Launch options that can load code or settings Guard does not read.
const UNREAD_LAUNCH: &[&str] = &[
    "args",
    "config",
    "engine",
    "executable-path",
    "extension",
    "p",
    "provider",
    "proxy",
];

/// Each subcommand, the tool that does the same, and the argument name of each plain word.
const COMMANDS: &[(&str, &str, &[&str])] = &[
    ("open", "browser_navigate", &["url"]),
    ("goto", "browser_navigate", &["url"]),
    ("navigate", "browser_navigate", &["url"]),
    ("back", "browser_navigate_back", &[]),
    ("forward", "browser_navigate_forward", &[]),
    ("reload", "browser_reload", &[]),
    ("close", "browser_close", &[]),
    ("quit", "browser_close", &[]),
    ("exit", "browser_close", &[]),
    ("connect", "browser_raw_cdp", &["target"]),
    ("snapshot", "browser_snapshot", &[]),
    ("click", "browser_click", &["element"]),
    ("dblclick", "browser_click", &["element"]),
    ("check", "browser_click", &["element"]),
    ("uncheck", "browser_click", &["element"]),
    ("focus", "browser_focus", &["element"]),
    ("hover", "browser_hover", &["element"]),
    ("fill", "browser_type", &["element", "text"]),
    ("type", "browser_type", &["element", "text"]),
    ("press", "browser_press_key", &["key"]),
    ("key", "browser_press_key", &["key"]),
    ("keydown", "browser_press_key", &["key"]),
    ("keyup", "browser_press_key", &["key"]),
    ("scroll", "browser_scroll", &["direction", "amount"]),
    ("scrollintoview", "browser_scroll", &["element"]),
    ("scrollinto", "browser_scroll", &["element"]),
    ("drag", "browser_drag", &["startElement", "endElement"]),
    (
        "screenshot",
        "browser_take_screenshot",
        &["target", "filename"],
    ),
    ("pdf", "browser_pdf_save", &["filename"]),
    ("highlight", "browser_highlight", &["element"]),
    ("console", "browser_console_messages", &[]),
    ("errors", "browser_console_messages", &[]),
    ("frame", "browser_select_page", &["element"]),
];

/// The same for subcommands of two words.
const NESTED: &[(&str, &str, &str, &[&str])] = &[
    ("cookies", "get", "browser_cookies_get", &[]),
    ("cookies", "set", "browser_cookies_set", &["name", "value"]),
    ("cookies", "clear", "browser_cookies_clear", &[]),
    ("state", "save", "browser_storage_state", &["filename"]),
    ("state", "load", "browser_set_storage_state", &["filename"]),
    ("dialog", "accept", "browser_dialog_accept", &["promptText"]),
    ("dialog", "dismiss", "browser_dialog_dismiss", &[]),
    ("get", "title", "browser_get_dom", &[]),
    ("get", "url", "browser_get_dom", &[]),
    ("get", "text", "browser_get_dom", &["element"]),
    ("get", "html", "browser_get_html", &["element"]),
    ("get", "value", "browser_get_dom", &["element"]),
    ("get", "attr", "browser_get_dom", &["element", "attribute"]),
    ("get", "count", "browser_get_dom", &["element"]),
    ("get", "box", "browser_get_dom", &["element"]),
    ("get", "styles", "browser_get_dom", &["element"]),
    ("get", "cdp-url", "browser_raw_cdp", &[]),
    ("is", "visible", "browser_get_dom", &["element"]),
    ("is", "enabled", "browser_get_dom", &["element"]),
    ("is", "checked", "browser_get_dom", &["element"]),
    ("network", "route", "browser_route", &["pattern"]),
    ("network", "unroute", "browser_unroute", &["pattern"]),
    ("network", "requests", "browser_network_requests", &[]),
    ("network", "request", "browser_network_request", &["index"]),
    ("mouse", "move", "browser_hover", &["x", "y"]),
    ("mouse", "down", "browser_click", &["button"]),
    ("mouse", "up", "browser_click", &["button"]),
    ("mouse", "wheel", "browser_scroll", &["y", "x"]),
    ("record", "start", "browser_start_recording", &["filename"]),
    (
        "record",
        "restart",
        "browser_start_recording",
        &["filename"],
    ),
    ("record", "stop", "browser_stop_recording", &[]),
    (
        "set",
        "viewport",
        "browser_resize",
        &["width", "height", "scale"],
    ),
    ("set", "device", "browser_emulate_media", &["device"]),
    (
        "set",
        "media",
        "browser_emulate_media",
        &["colorScheme", "reducedMotion"],
    ),
    ("set", "offline", "browser_network_state_set", &["state"]),
    ("set", "headers", "browser_auth_headers", &["headers"]),
    (
        "set",
        "credentials",
        "browser_auth_headers",
        &["username", "password"],
    ),
    (
        "set",
        "auth",
        "browser_auth_headers",
        &["username", "password"],
    ),
    ("window", "new", "browser_new_page", &["url"]),
];

pub(super) fn read(words: &[String]) -> Option<CliBrowserCall> {
    let mut words = Words::read(words, SWITCHES, VALUED)?;
    // Resolve each selector once; do not guess which duplicate the driver uses.
    if words.repeated(&["session"]) || words.repeated(&["namespace"]) {
        return None;
    }
    let session = words.take(&["session"]);
    let namespace = words.take(&["namespace"]);
    let session = match (namespace, session) {
        (None, session) => session,
        (Some(space), session) => Some(format!("{space}/{}", session.unwrap_or_default())),
    };
    if words.plain.is_empty() {
        return None;
    }
    let command = words.plain.remove(0);
    let launch = launch(&command, &words);
    // The launch options are answered by `launch`; the call's arguments are the rest. An address
    // they name stays, so the risk screen still reads it.
    let (tool, arguments) = call(&command, words)?;
    // A sign-in file that is loaded is only read, so its folder does not matter here.
    let plain = if tool == "browser_storage_state" {
        arguments
            .get("filename")
            .and_then(Value::as_str)
            .is_some_and(plain_sign_in_output)
    } else {
        tool == "browser_set_storage_state"
            || arguments
                .get("filename")
                .is_none_or(|file| file.as_str().is_some_and(plain_output))
    };
    plain.then_some(CliBrowserCall {
        driver: CliDriver::AgentBrowser,
        session,
        tool,
        arguments,
        launch,
    })
}

fn launch(command: &str, words: &Words) -> CliLaunch {
    if command == "connect" || words.has(OWN_BROWSER, SWITCHES) {
        CliLaunch::Own
    } else if words.has(UNREAD_LAUNCH, SWITCHES) || !words.only(SWITCHES, VALUED) {
        CliLaunch::Unread
    } else if matches!(command, "open" | "goto" | "navigate") {
        CliLaunch::Throwaway
    } else {
        CliLaunch::Continues
    }
}

fn call(command: &str, mut words: Words) -> Option<(&'static str, Map<String, Value>)> {
    match command {
        "find" => return found(words),
        "wait" => return wait(words),
        "eval" => return evaluate(words),
        "tab" => return tab(words),
        "storage" => return storage(words),
        "select" | "upload" => {
            let element = (!words.plain.is_empty()).then(|| words.plain.remove(0))?;
            if words.plain.is_empty() {
                return None;
            }
            let (tool, list) = if command == "select" {
                ("browser_select_option", "values")
            } else {
                ("browser_file_upload", "paths")
            };
            let mut arguments = words.arguments();
            arguments.insert("element".to_owned(), json!(element));
            arguments.insert(list.to_owned(), json!(words.plain));
            return Some((tool, arguments));
        }
        // `read <url>` fetches a page; `read` alone reads the open one.
        "read" => {
            let tool = if words.plain.is_empty() {
                "browser_get_dom"
            } else {
                "browser_navigate"
            };
            let mut arguments = words.arguments();
            place(&mut arguments, &["url"], &words.plain)?;
            return Some((tool, arguments));
        }
        "cookies" if words.plain.is_empty() => words.plain.push("get".to_owned()),
        // One plain word is a file, as in `screenshot page.png`, or a page part.
        "screenshot" if words.plain.len() == 1 => {
            let word = words.plain.remove(0);
            let image = [".png", ".jpg", ".jpeg", ".webp"]
                .iter()
                .any(|ending| word.to_ascii_lowercase().ends_with(ending));
            let name = if image { "filename" } else { "target" };
            let mut arguments = words.arguments();
            arguments.insert(name.to_owned(), json!(word));
            return Some(("browser_take_screenshot", arguments));
        }
        _ => {}
    }
    let nested = words.plain.first().and_then(|second| {
        NESTED
            .iter()
            .find(|(first, name, ..)| *first == command && name == second)
    });
    let (tool, names) = if let Some((_, _, tool, names)) = nested {
        words.plain.remove(0);
        (*tool, *names)
    } else {
        let (_, tool, names) = COMMANDS.iter().find(|(name, ..)| *name == command)?;
        (*tool, *names)
    };
    let mut arguments = words.arguments();
    place(&mut arguments, names, &words.plain)?;
    match command {
        // An `open` with no address opens a blank page.
        "open" | "goto" | "navigate" => {
            arguments
                .entry("url")
                .or_insert_with(|| json!("about:blank"));
        }
        "dblclick" => {
            arguments.insert("doubleClick".to_owned(), Value::Bool(true));
        }
        _ => {}
    }
    Some((tool, arguments))
}

/// `find <locator> <value> <action> [text]`, and `find nth <n> <selector> <action>`. The locator's
/// words name the element, so a word such as "Pay" in it is read as a button's label is.
fn found(mut words: Words) -> Option<(&'static str, Map<String, Value>)> {
    let kind = words.plain.first()?.clone();
    if !matches!(
        kind.as_str(),
        "role"
            | "text"
            | "label"
            | "placeholder"
            | "alt"
            | "title"
            | "testid"
            | "first"
            | "last"
            | "nth"
    ) {
        return None;
    }
    let locator_words = if kind == "nth" { 3 } else { 2 };
    if words.plain.len() <= locator_words {
        return None;
    }
    let mut element = words.plain[1..locator_words].join(" ");
    if let Some(name) = words.take(&["name"]) {
        element = format!("{element} {name}");
    }
    let mut rest = words.plain.split_off(locator_words);
    let action = rest.remove(0);
    if !matches!(
        action.as_str(),
        "click" | "dblclick" | "fill" | "type" | "check" | "uncheck" | "hover" | "focus" | "text"
    ) {
        return None;
    }
    words.plain = rest;
    let action = if action == "text" {
        words.plain.insert(0, "text".to_owned());
        words.plain.insert(1, element);
        "get"
    } else {
        words.plain.insert(0, element);
        action.as_str()
    };
    call(action, words)
}

/// `wait` for a part, a time, a text or an address. `--fn` runs a script in the page.
fn wait(mut words: Words) -> Option<(&'static str, Map<String, Value>)> {
    if let Some(script) = words.take(&["fn", "f"]) {
        words.plain.push(script);
        return evaluate(words);
    }
    let mut arguments = words.arguments();
    place(&mut arguments, &["target"], &words.plain)?;
    Some(("browser_wait_for", arguments))
}

/// `eval <script>`, and `eval -b <base64>`, which Guard decodes so the card shows the script.
fn evaluate(mut words: Words) -> Option<(&'static str, Map<String, Value>)> {
    let encoded = words.has(&["b", "base64"], SWITCHES);
    words.take(&["b"]);
    words.take(&["base64"]);
    let [script] = words.plain.as_slice() else {
        return None;
    };
    let script = if encoded {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(script)
            .ok()?;
        String::from_utf8(bytes).ok()?
    } else {
        script.clone()
    };
    let mut arguments = words.arguments();
    arguments.insert("function".to_owned(), json!(script));
    Some(("browser_evaluate", arguments))
}

/// `tab`, `tab new [url]`, `tab close [tab]`, `tab keep …` and `tab <tab>`.
fn tab(words: Words) -> Option<(&'static str, Map<String, Value>)> {
    let mut arguments = words.arguments();
    let (action, name, rest) = match words.plain.split_first() {
        None => ("list", "index", &[][..]),
        Some((first, rest)) => match first.as_str() {
            "list" => ("list", "index", rest),
            "new" => ("new", "url", rest),
            "close" => ("close", "index", rest),
            "keep" => return None,
            _ => ("select", "index", words.plain.as_slice()),
        },
    };
    place(&mut arguments, &[name], rest)?;
    arguments.insert("action".to_owned(), json!(action));
    Some(("browser_tabs", arguments))
}

/// `storage local|session [key]`, `… set <key> <value>` and `… clear`.
fn storage(words: Words) -> Option<(&'static str, Map<String, Value>)> {
    let (area, rest) = words.plain.split_first()?;
    let local = match area.as_str() {
        "local" => true,
        "session" => false,
        _ => return None,
    };
    let (tool, names, rest): (_, &[&str], _) = match rest.first().map(String::as_str) {
        Some("set") => (
            if local {
                "browser_localstorage_set"
            } else {
                "browser_sessionstorage_set"
            },
            &["key", "value"],
            &rest[1..],
        ),
        Some("clear") => (
            if local {
                "browser_localstorage_clear"
            } else {
                "browser_sessionstorage_clear"
            },
            &[],
            &rest[1..],
        ),
        Some(_) => (
            if local {
                "browser_localstorage_get"
            } else {
                "browser_sessionstorage_get"
            },
            &["key"],
            rest,
        ),
        None => (
            if local {
                "browser_localstorage_list"
            } else {
                "browser_sessionstorage_list"
            },
            &[],
            rest,
        ),
    };
    let mut arguments = words.arguments();
    place(&mut arguments, names, rest)?;
    Some((tool, arguments))
}
