//! `playwright-cli` subcommands as Playwright MCP calls.

use super::{
    place, plain_output, plain_sign_in_output, CliBrowserCall, CliDriver, CliLaunch, Words,
};
use serde_json::{json, Map, Value};

const SWITCHES: &[&str] = &[
    "all",
    "clear",
    "extension",
    "full-page",
    "headed",
    "headless",
    "httpOnly",
    "json",
    "persistent",
    "raw",
    "regex",
    "secure",
    "static",
    "submit",
];
const VALUED: &[&str] = &["browser", "config", "device", "profile", "s", "session"];
/// Launch options that use the person's own browser or a profile of theirs.
const OWN_BROWSER: &[&str] = &["cdp", "endpoint", "extension", "profile"];
/// Launch options that change nothing about whose browser opens.
const PLAIN_LAUNCH: &[&str] = &[
    "browser",
    "device",
    "headed",
    "headless",
    "idle-timeout",
    "json",
    "persistent",
    "raw",
    "viewport-size",
];

/// Each subcommand, the tool that does the same, and the argument name of each plain word.
const COMMANDS: &[(&str, &str, &[&str])] = &[
    ("open", "browser_navigate", &["url"]),
    ("goto", "browser_navigate", &["url"]),
    ("attach", "browser_raw_cdp", &["target"]),
    ("close", "browser_close", &[]),
    ("close-all", "browser_close", &[]),
    ("detach", "browser_close", &[]),
    ("list", "browser_list_pages", &[]),
    ("type", "browser_type", &["text"]),
    ("fill", "browser_type", &["element", "text"]),
    ("click", "browser_click", &["element", "button"]),
    ("dblclick", "browser_click", &["element", "button"]),
    ("check", "browser_click", &["element"]),
    ("uncheck", "browser_click", &["element"]),
    ("hover", "browser_hover", &["element"]),
    ("drag", "browser_drag", &["startElement", "endElement"]),
    ("select", "browser_select_option", &["element", "values"]),
    ("snapshot", "browser_snapshot", &["element"]),
    ("find", "browser_find", &["text"]),
    ("eval", "browser_evaluate", &["function", "element"]),
    ("run-code", "browser_run_code_unsafe", &["code"]),
    ("dialog-accept", "browser_dialog_accept", &["promptText"]),
    ("dialog-dismiss", "browser_dialog_dismiss", &[]),
    ("resize", "browser_resize", &["width", "height"]),
    ("go-back", "browser_navigate_back", &[]),
    ("go-forward", "browser_navigate_forward", &[]),
    ("reload", "browser_reload", &[]),
    ("press", "browser_press_key", &["key"]),
    ("keydown", "browser_press_key", &["key"]),
    ("keyup", "browser_press_key", &["key"]),
    ("mousemove", "browser_hover", &["x", "y"]),
    ("mousedown", "browser_click", &["button"]),
    ("mouseup", "browser_click", &["button"]),
    ("mousewheel", "browser_scroll", &["x", "y"]),
    ("screenshot", "browser_take_screenshot", &["element"]),
    ("pdf", "browser_pdf_save", &[]),
    ("state-save", "browser_storage_state", &["filename"]),
    ("state-load", "browser_set_storage_state", &["filename"]),
    ("cookie-list", "browser_cookie_list", &[]),
    ("cookie-get", "browser_cookie_get", &["name"]),
    ("cookie-set", "browser_cookie_set", &["name", "value"]),
    ("cookie-delete", "browser_cookie_delete", &["name"]),
    ("cookie-clear", "browser_cookie_clear", &[]),
    ("localstorage-list", "browser_localstorage_list", &[]),
    ("localstorage-get", "browser_localstorage_get", &["key"]),
    (
        "localstorage-set",
        "browser_localstorage_set",
        &["key", "value"],
    ),
    (
        "localstorage-delete",
        "browser_localstorage_delete",
        &["key"],
    ),
    ("localstorage-clear", "browser_localstorage_clear", &[]),
    ("sessionstorage-list", "browser_sessionstorage_list", &[]),
    ("sessionstorage-get", "browser_sessionstorage_get", &["key"]),
    (
        "sessionstorage-set",
        "browser_sessionstorage_set",
        &["key", "value"],
    ),
    (
        "sessionstorage-delete",
        "browser_sessionstorage_delete",
        &["key"],
    ),
    ("sessionstorage-clear", "browser_sessionstorage_clear", &[]),
    ("route", "browser_route", &["pattern"]),
    ("route-list", "browser_route_list", &[]),
    ("unroute", "browser_unroute", &["pattern"]),
    ("network-state-set", "browser_network_state_set", &["state"]),
    ("console", "browser_console_messages", &["level"]),
    ("requests", "browser_network_requests", &[]),
    ("request", "browser_network_request", &["index"]),
    ("tracing-start", "browser_start_tracing", &[]),
    ("tracing-stop", "browser_stop_tracing", &[]),
    ("video-start", "browser_start_video", &["filename"]),
    ("video-stop", "browser_stop_video", &[]),
    ("tab-list", "browser_tabs", &[]),
    ("tab-new", "browser_tabs", &["url"]),
    ("tab-close", "browser_tabs", &["index"]),
    ("tab-select", "browser_tabs", &["index"]),
];

pub(super) fn read(words: &[String]) -> Option<CliBrowserCall> {
    let mut words = Words::read(words, SWITCHES, VALUED)?;
    // The driver and this parser need not choose the same repeated flag.
    if words.repeated(&["s", "session"]) {
        return None;
    }
    let session = words.take(&["s", "session"]);
    if words.plain.is_empty() {
        return None;
    }
    let command = words.plain.remove(0);
    let launch = launch(&command, &words);
    if let "upload" | "drop" = command.as_str() {
        return files(&command, words, session);
    }
    let (_, tool, names) = COMMANDS.iter().find(|(name, ..)| *name == command)?;
    let mut arguments = words.arguments();
    place(&mut arguments, names, &words.plain)?;
    match command.as_str() {
        // An `open` with no address opens a blank page.
        "open" => {
            arguments
                .entry("url")
                .or_insert_with(|| json!("about:blank"));
        }
        "dblclick" => {
            arguments.insert("doubleClick".to_owned(), Value::Bool(true));
        }
        "tab-list" | "tab-new" | "tab-close" | "tab-select" => {
            arguments.insert("action".to_owned(), json!(&command["tab-".len()..]));
        }
        _ => {}
    }
    writes_plainly(&command, &arguments).then_some(CliBrowserCall {
        driver: CliDriver::PlaywrightCli,
        session,
        tool,
        arguments,
        launch,
    })
}

/// Whether the file a command writes, if it names one, is a plain output file. A sign-in file that
/// is loaded and a script file are only read, whatever folder they are in.
fn writes_plainly(command: &str, arguments: &Map<String, Value>) -> bool {
    if command == "state-save" {
        return arguments
            .get("filename")
            .and_then(Value::as_str)
            .is_some_and(plain_sign_in_output);
    }
    matches!(command, "state-load" | "run-code")
        || arguments
            .get("filename")
            .is_none_or(|file| file.as_str().is_some_and(plain_output))
}

fn launch(command: &str, words: &Words) -> CliLaunch {
    match command {
        "attach" => CliLaunch::Own,
        "open" if words.has(OWN_BROWSER, SWITCHES) => CliLaunch::Own,
        "open"
            if words
                .options
                .iter()
                .any(|(name, _)| !PLAIN_LAUNCH.contains(&name.as_str())) =>
        {
            CliLaunch::Unread
        }
        "open" if words.has(&["persistent"], SWITCHES) => CliLaunch::Kept,
        "open" => CliLaunch::Throwaway,
        _ => CliLaunch::Continues,
    }
}

/// `upload <files...>`, and `drop <ref> --path=<file>`, which may repeat.
fn files(command: &str, words: Words, session: Option<String>) -> Option<CliBrowserCall> {
    let mut paths = words.plain.clone();
    let mut arguments = Map::new();
    if command == "drop" {
        if paths.len() != 1 {
            return None;
        }
        arguments.insert("element".to_owned(), json!(paths.remove(0)));
    }
    for (name, value) in &words.options {
        match (name.as_str(), value) {
            ("path", Some(path)) if command == "drop" => paths.push(path.clone()),
            ("data", Some(data)) if command == "drop" => {
                arguments.insert("text".to_owned(), json!(data));
            }
            _ => return None,
        }
    }
    if paths.is_empty() && command == "upload" {
        return None;
    }
    arguments.insert("paths".to_owned(), json!(paths));
    Some(CliBrowserCall {
        driver: CliDriver::PlaywrightCli,
        session,
        tool: if command == "drop" {
            "browser_drop"
        } else {
            "browser_file_upload"
        },
        arguments,
        launch: CliLaunch::Continues,
    })
}
