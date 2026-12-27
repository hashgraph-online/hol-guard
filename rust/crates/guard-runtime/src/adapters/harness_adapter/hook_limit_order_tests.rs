//! Guard must answer a tool hook before the agent stops waiting for it. An
//! agent that gives up first may run the call with no verdict, so for every
//! tool its own limit has to be longer than Guard's.
//!
//! The rows read what an install really writes, at each approval wait a
//! person can set. A tool whose limits are fixed in its plugin text is read
//! from that text.

use std::fs;

use regex::Regex;
use serde_json::{json, Value};

use super::{after, shim, Home};
use crate::harness_adapter::{cline, copilot, hermes, kimi, openclaw, zcode};

/// Seconds Guard needs between its own answer and the agent's limit.
const MARGIN: i64 = 1;
/// Approval waits a person can set, from "never wait" to ten minutes.
const WAITS: [i64; 6] = [0, 3, 5, 30, 120, 600];

/// Guard's own limit for the tool's hook, as the install hands it over.
fn guard_limit(home: &Home, harness: &str) -> i64 {
    let spec = home.ask(harness, "hook_spec", json!({}));
    spec["timeout_seconds"]
        .as_i64()
        .unwrap_or_else(|| panic!("{harness} names no limit: {spec}"))
}

/// The settings text without Muse's session start and stop hooks. They only
/// report, so no call waits for them and their limit may be shorter. Its other
/// file is the hook command itself, which is not JSON.
fn holding_hooks(harness: &str, text: String) -> String {
    if harness != "muse" {
        return text;
    }
    let Ok(mut settings) = serde_json::from_str::<Value>(&text) else {
        return text;
    };
    let Some(hooks) = settings.get_mut("hooks").and_then(Value::as_object_mut) else {
        return text;
    };
    for event in ["SessionStart", "Stop"] {
        assert!(hooks.remove(event).is_some(), "Muse has no {event} hook");
    }
    serde_json::to_string_pretty(&settings).unwrap()
}

/// Every limit the install writes into the tool's own files.
fn host_limits(home: &Home, harness: &str) -> Vec<i64> {
    let answer = home.ask(
        harness,
        "prepare_install",
        json!({"shim": shim(), "hook_argv": ["/py", "hook"]}),
    );
    let limit = Regex::new(r#"(?m)^\s*"?timeout(?:Sec)?"?\s*[:=]\s*(\d+)"#).unwrap();
    let files = answer["files"]
        .as_array()
        .unwrap_or_else(|| panic!("{harness} planned no files: {answer}"));
    files
        .iter()
        .filter(|file| file["after"].is_string())
        .flat_map(|file: &Value| {
            let text = holding_hooks(harness, after(file));
            limit
                .captures_iter(&text)
                .map(|found| found[1].parse::<i64>().unwrap())
                .collect::<Vec<_>>()
        })
        .collect()
}

#[test]
fn an_installed_hook_outlasts_guards_own_limit_at_every_approval_wait() {
    for harness in ["devin", "muse", "qoder", "kimi", "zcode"] {
        for wait in WAITS {
            let home = Home::new();
            fs::write(
                home.guard().join("config.toml"),
                format!("approval_wait_timeout_seconds = {wait}\n"),
            )
            .unwrap();
            let guard = guard_limit(&home, harness);
            let hosts = host_limits(&home, harness);
            assert!(!hosts.is_empty(), "{harness} writes no limit");
            for host in hosts {
                assert!(
                    host >= guard + MARGIN,
                    "{harness} stops waiting after {host} s, Guard answers within {guard} s \
                     (approval wait {wait})"
                );
            }
        }
    }
}

/// Grok's observing hooks cannot stop a call, so only the hook before a tool
/// has to outlast Guard.
#[test]
fn groks_tool_hook_outlasts_guards_own_limit() {
    let home = Home::new();
    let guard = guard_limit(&home, "grok");
    let longest = host_limits(&home, "grok").into_iter().max().unwrap();
    assert_eq!(
        longest,
        crate::grok_user_config::GROK_PRETOOL_HOOK_TIMEOUT_SECONDS
    );
    assert!(longest >= guard + MARGIN, "{longest} against {guard}");
}

/// `const NAME = 30_000;` in a plugin Guard ships, in seconds.
fn plugin_seconds(text: &str, name: &str) -> i64 {
    let found = Regex::new(&format!(r"const {name} = ([\d_]+);"))
        .unwrap()
        .captures(text)
        .unwrap_or_else(|| panic!("no {name}"));
    found[1].replace('_', "").parse::<i64>().unwrap() / 1000
}

#[test]
fn a_fixed_limit_outlasts_guards_own_limit() {
    let cline_text = include_str!("../cline_plugin_render.v1.json");
    let opencode_text = include_str!("../opencode_plugin_render.ts.txt");
    let cursor = crate::cursor_hook_script::HOOK_ENTRY_TIMEOUT_SECONDS;
    let rows = [
        (
            "copilot",
            copilot::HOOK_HOST_TIMEOUT_SECONDS as i64,
            copilot::HOOK_TIMEOUT_SECONDS as i64,
        ),
        (
            "kimi",
            crate::kimi_hook_config::HOOK_HOST_TIMEOUT_SECONDS as i64,
            kimi::HOOK_TIMEOUT_SECONDS as i64,
        ),
        (
            "zcode",
            zcode::PRETOOL_TIMEOUT_SECONDS,
            zcode::HOOK_INTERNAL_TIMEOUT_SECONDS,
        ),
        (
            "hermes",
            hermes::HOOK_HOST_TIMEOUT_SECONDS,
            hermes::HOOK_INTERNAL_TIMEOUT_SECONDS as i64,
        ),
        (
            "openclaw",
            openclaw::HOOK_HOST_TIMEOUT_SECONDS,
            openclaw::HOOK_INTERNAL_TIMEOUT_SECONDS as i64,
        ),
        (
            "cursor",
            cursor as i64,
            crate::cursor_hook_script::hook_budget_seconds() as i64,
        ),
        (
            "cline",
            plugin_seconds(cline_text, "TIMEOUT_MS"),
            cline::HOOK_TIMEOUT_SECONDS as i64,
        ),
        (
            "opencode",
            plugin_seconds(opencode_text, "GUARD_HOOK_TIMEOUT_MS"),
            crate::bounded_hook_bridge::opencode::TIMEOUT,
        ),
    ];
    for (harness, host, guard) in rows {
        assert!(
            host >= guard + MARGIN,
            "{harness} stops waiting after {host} s, Guard answers within {guard} s"
        );
    }
}
