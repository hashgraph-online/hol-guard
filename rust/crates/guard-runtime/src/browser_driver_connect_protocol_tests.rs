use serde_json::{json, Map, Value};

use super::{launch, of_entry, NotAvailable, Off, Protection};
use crate::browser_driver_connect::{driver, Driver};

fn playwright() -> &'static Driver {
    driver("playwright").unwrap()
}

/// The entry `hol-guard install` leaves for a server that ran `npx args`.
fn wrapped(args: &[String], env: Value) -> Map<String, Value> {
    let own = std::env::current_exe().unwrap();
    let mut argv: Vec<String> = [
        "mcp-relay",
        "python3",
        "-m",
        "codex_plugin_scanner.cli",
        "guard",
        "codex-mcp-proxy",
        "--guard-home",
        "/guard",
        "--server-name",
        "playwright",
        "--config-path",
        "/config.toml",
        "--command",
        "npx",
    ]
    .map(str::to_owned)
    .to_vec();
    argv.extend(args.iter().map(|arg| format!("--arg={arg}")));
    object(json!({"command": own.to_str().unwrap(), "args": argv, "env": env}))
}

fn object(value: Value) -> Map<String, Value> {
    value.as_object().unwrap().clone()
}

fn with(extra: &[&str]) -> Vec<String> {
    let mut args = playwright().args();
    args.extend(extra.iter().map(|arg| (*arg).to_owned()));
    args
}

#[test]
fn a_wrapped_entry_is_read_as_the_driver_it_starts() {
    let entry = wrapped(&playwright().args(), json!({}));
    assert_eq!(
        launch(&entry),
        Some(("npx".to_owned(), playwright().args()))
    );
    assert_eq!(
        playwright().pins(&entry).as_deref(),
        Some(playwright().version())
    );
    // Another program with the same arguments is not Guard's relay.
    let mut other = entry;
    other.insert("command".to_owned(), json!("/opt/example/runner"));
    assert_ne!(
        playwright().pins(&other).as_deref(),
        Some(playwright().version())
    );
}

#[test]
fn a_wrapped_entry_is_on_and_needs_chrome() {
    let entry = wrapped(&playwright().args(), json!({}));
    let read = of_entry("codex", &entry).unwrap();
    assert_eq!(read, Protection::Started);
    assert_eq!(read.given_chrome(true), Protection::Started);
    assert_eq!(
        read.given_chrome(false),
        Protection::Off(Off::ChromeMissing)
    );
    assert_eq!(read.to_json("codex")["state"], "on");
}

#[test]
fn the_switch_in_the_entry_turns_it_off() {
    for (value, expected) in [
        ("off", Protection::Off(Off::BySwitch)),
        (" OFF ", Protection::Off(Off::BySwitch)),
        ("offf", Protection::Started),
        ("managed", Protection::Started),
    ] {
        let entry = wrapped(
            &playwright().args(),
            json!({"HOL_GUARD_BROWSER_RELAY": value}),
        );
        assert_eq!(of_entry("codex", &entry), Some(expected), "{value}");
    }
}

#[test]
fn a_named_browser_is_on_only_when_the_switch_asks_for_it() {
    let args = with(&["--cdp-endpoint", "http://127.0.0.1:9222"]);
    let asked = wrapped(&args, json!({"HOL_GUARD_BROWSER_RELAY": "managed"}));
    let read = of_entry("codex", &asked).unwrap();
    assert_eq!(read, Protection::Attached);
    assert_eq!(read.given_chrome(false), Protection::Attached);
    assert_eq!(
        of_entry("codex", &wrapped(&args, json!({}))),
        Some(Protection::Off(Off::OtherLaunch))
    );
}

#[test]
fn an_entry_guard_does_not_start_is_off_or_not_available() {
    let plain = object(json!({"command": "npx", "args": playwright().args()}));
    assert_eq!(
        of_entry("codex", &plain),
        Some(Protection::Off(Off::StartsDirectly))
    );
    assert_eq!(
        of_entry("claude-code", &plain),
        Some(Protection::Off(Off::StartsDirectly))
    );
    assert_eq!(
        of_entry("zcode", &plain),
        Some(Protection::NotAvailable(NotAvailable::Tool))
    );
    assert_eq!(
        of_entry("codex", &wrapped(&with(&["--headless"]), json!({}))),
        Some(Protection::Off(Off::OtherLaunch))
    );
    for browser in [with(&["--browser", "firefox"]), with(&["--browser=webkit"])] {
        assert_eq!(
            of_entry("codex", &wrapped(&browser, json!({}))),
            Some(Protection::NotAvailable(NotAvailable::Browser))
        );
    }
    let row = |missing| Protection::NotAvailable(missing).to_json("codex");
    assert_eq!(row(NotAvailable::Browser)["missing_for"], "browser");
    assert!(row(NotAvailable::Tool).get("missing_for").is_none());
}

#[test]
fn one_unprotected_entry_decides_for_the_driver() {
    let off = Protection::Off(Off::StartsDirectly);
    assert_eq!(Protection::Started.and(off), off);
    assert_eq!(off.and(Protection::Started), off);
    assert_eq!(
        Protection::Started.and(Protection::Started),
        Protection::Started
    );
}

#[test]
fn combining_entries_keeps_the_local_chrome_requirement() {
    for protection in [
        Protection::Started.and(Protection::Attached),
        Protection::Attached.and(Protection::Started),
    ] {
        assert_eq!(protection.given_chrome(true), Protection::Started);
        assert_eq!(
            protection.given_chrome(false),
            Protection::Off(Off::ChromeMissing)
        );
    }
    assert_eq!(
        Protection::Attached
            .and(Protection::Attached)
            .given_chrome(false),
        Protection::Attached
    );
    assert_eq!(
        Protection::Started.and(Protection::Off(Off::BySwitch)),
        Protection::Off(Off::BySwitch)
    );
}
