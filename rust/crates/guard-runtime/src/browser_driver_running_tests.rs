use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::time::Instant;

use serde_json::json;

use super::{environment_of, harness_of, stale, stale_spec, Proc, Scans, Stale, SCAN_TTL};
use crate::browser_driver_connect::{driver, Environment};

const PLAYWRIGHT: &str = "browser.playwright-mcp";

fn words(line: &str) -> Vec<String> {
    line.split(' ').map(str::to_owned).collect()
}

fn proc(pid: u32, parent: Option<u32>, line: &str) -> Proc {
    Proc {
        pid,
        parent,
        argv: words(line),
        cwd: None,
    }
}

/// A Claude Code session that started a server with `server`, through a shell.
fn session(server: &str) -> Vec<Proc> {
    vec![
        proc(1, None, "/sbin/launchd"),
        proc(10, Some(1), "claude --resume"),
        proc(11, Some(10), "/bin/sh -c npx"),
        proc(12, Some(11), server),
    ]
}

fn nowhere(_: &Path, _: &str) -> bool {
    false
}

fn pinned() -> String {
    driver(PLAYWRIGHT).unwrap().version().to_owned()
}

#[test]
fn package_runner_launches_name_the_spec_they_start() {
    let playwright = driver(PLAYWRIGHT).unwrap();
    for (line, spec) in [
        (
            "npx -y @playwright/mcp@0.0.70 --isolated",
            "@playwright/mcp@0.0.70",
        ),
        (
            "node /opt/tool/bin/npx -y @playwright/mcp@latest",
            "@playwright/mcp@latest",
        ),
        (
            "node /opt/tool/lib/npx-cli.js -y @playwright/mcp",
            "@playwright/mcp",
        ),
        ("npm exec @playwright/mcp@0.0.70", "@playwright/mcp@0.0.70"),
        ("bun x @playwright/mcp@0.0.70", "@playwright/mcp@0.0.70"),
    ] {
        assert_eq!(
            playwright.started_by(&words(line)).as_deref(),
            Some(spec),
            "{line}"
        );
    }
    // npm's process title overwrites the command line in place.
    let title = vec!["npm exec @playwright/mcp@0.0.70".to_owned(), String::new()];
    assert_eq!(
        playwright.started_by(&title).as_deref(),
        Some("@playwright/mcp@0.0.70")
    );
    for line in [
        "playwright-mcp --isolated",
        "node /opt/tool/server.js @playwright/mcp@0.0.70",
        "npx -y other-package@1.0.0 @playwright/mcp@0.0.70",
        "grep @playwright/mcp@0.0.70",
    ] {
        assert_eq!(playwright.started_by(&words(line)), None, "{line}");
    }
}

#[test]
fn ai_tools_are_read_from_their_command_line() {
    for (line, harness) in [
        ("claude", Some("claude-code")),
        (
            "/opt/home/.local/share/claude/versions/2.0.1 --resume",
            Some("claude-code"),
        ),
        (
            "node /opt/lib/node_modules/@anthropic-ai/claude-code/cli.js",
            Some("claude-code"),
        ),
        ("C:\\Tools\\Codex.exe exec", Some("codex")),
        (
            "node /opt/lib/node_modules/@openai/codex/bin/codex.js",
            Some("codex"),
        ),
        (
            "/Applications/Cursor.app/Contents/MacOS/Cursor",
            Some("cursor"),
        ),
        ("node /opt/tool/server.js", None),
        ("bash", None),
    ] {
        assert_eq!(harness_of(&words(line)), harness, "{line}");
    }
    let helper = vec!["/opt/Cursor Helper (Plugin)".to_owned()];
    assert_eq!(harness_of(&helper), Some("cursor"));
}

#[test]
fn a_server_from_before_connect_under_the_tool_is_stale() {
    let playwright = driver(PLAYWRIGHT).unwrap();
    let pinned = pinned();
    // An older pinned version and a floating spec both still run what the tool had before.
    for server in [
        "npx -y @playwright/mcp@0.0.70",
        "npx -y @playwright/mcp@latest",
    ] {
        let spec = stale_spec(
            &session(server),
            "claude-code",
            playwright,
            &[&pinned],
            &nowhere,
        );
        assert!(spec.is_some(), "{server}");
        assert_eq!(
            stale_spec(&session(server), "codex", playwright, &[&pinned], &nowhere),
            None
        );
    }
    // The pinned version is the connected server.
    let current = format!("npx -y @playwright/mcp@{pinned} --isolated");
    assert_eq!(
        stale_spec(
            &session(&current),
            "claude-code",
            playwright,
            &[&pinned],
            &nowhere
        ),
        None
    );
    // A server no AI tool started is not the tool's.
    let alone = vec![
        proc(1, None, "zsh"),
        proc(2, Some(1), "npx -y @playwright/mcp@0.0.70"),
    ];
    assert_eq!(
        stale_spec(&alone, "claude-code", playwright, &[&pinned], &nowhere),
        None
    );
    // A parent loop ends.
    let looped = vec![
        proc(5, Some(6), "sh"),
        proc(6, Some(5), "npx -y @playwright/mcp@0.0.70"),
    ];
    assert_eq!(
        stale_spec(&looped, "claude-code", playwright, &[&pinned], &nowhere),
        None
    );
}

fn environment(home: &std::path::Path) -> Environment {
    Environment {
        claude_commands: false,
        home: home.to_path_buf(),
        variables: HashMap::new(),
    }
}

fn connect_claude(home: &std::path::Path) {
    let args = driver(PLAYWRIGHT).unwrap().args();
    let settings = json!({"mcpServers": {"playwright": {"command": "npx", "args": args}}});
    fs::write(home.join(".claude.json"), settings.to_string()).unwrap();
}

#[test]
fn only_a_connected_tool_running_another_version_needs_a_restart() {
    let home = tempfile::tempdir().unwrap();
    let environment = environment(home.path());
    let old = session("npx -y @playwright/mcp@0.0.70");
    // Nothing connected yet: the old server is not a connect left half done.
    assert!(stale(&environment, &old).is_empty());
    connect_claude(home.path());
    let found = stale(&environment, &old);
    assert_eq!(
        found,
        vec![Stale {
            driver: PLAYWRIGHT,
            harness: "claude-code",
            running: "@playwright/mcp@0.0.70".to_owned(),
            pinned: pinned(),
        }]
    );
    assert_eq!(
        found[0].headline(),
        "Restart Claude Code to finish connecting."
    );
    assert!(found[0]
        .text()
        .starts_with("Restart Claude Code to finish connecting. "));
    assert!(found[0].text().contains("@playwright/mcp@0.0.70"));
    assert_eq!(found[0].to_json()["restart_required"], true);
    // After the restart the tool runs the pinned version.
    let restarted = session(&format!("npx -y @playwright/mcp@{}", pinned()));
    assert!(stale(&environment, &restarted).is_empty());
}

#[test]
fn a_server_one_of_several_connected_entries_starts_is_not_stale() {
    let home = tempfile::tempdir().unwrap();
    let environment = environment(home.path());
    let entry = |version: &str| json!({"command": "npx", "args": ["-y", format!("@playwright/mcp@{version}"), "--isolated"]});
    let settings =
        json!({"mcpServers": {"playwright": entry(&pinned()), "older": entry("0.0.70")}});
    fs::write(home.path().join(".claude.json"), settings.to_string()).unwrap();
    for version in [pinned().as_str(), "0.0.70"] {
        let running = session(&format!("npx -y @playwright/mcp@{version}"));
        assert!(stale(&environment, &running).is_empty(), "{version}");
    }
    let other = session("npx -y @playwright/mcp@0.0.69");
    assert_eq!(stale(&environment, &other).len(), 1);
}

#[test]
fn the_restart_is_read_from_the_home_the_hook_reports() {
    // The Desktop app or a service manager can start the resident with another home than the AI
    // tool's, so the resident's own settings say nothing about the tool's connection.
    let connected = tempfile::tempdir().unwrap();
    connect_claude(connected.path());
    let reported = environment_of(connected.path().to_str()).unwrap();
    assert_eq!(reported.home, connected.path());
    assert!(reported.variables.is_empty());
    for unusable in [None, Some("relative/home")] {
        assert_eq!(
            environment_of(unusable).map(|environment| environment.home),
            Environment::current().map(|environment| environment.home)
        );
    }

    // One process scan answers every home while it is fresh.
    let empty = tempfile::tempdir().unwrap();
    let old = || session("npx -y @playwright/mcp@0.0.70");
    let mut scans = Scans::default();
    let now = Instant::now();
    assert!(scans.stale(&environment(empty.path()), now, old).is_empty());
    assert_eq!(scans.stale(&reported, now, old).len(), 1);
    let unread = || -> Vec<Proc> { panic!("the processes were read again") };
    assert_eq!(scans.stale(&reported, now, unread).len(), 1);
    assert!(scans
        .stale(&environment(empty.path()), now, unread)
        .is_empty());
    assert!(scans.stale(&reported, now + SCAN_TTL, Vec::new).is_empty());
}

#[test]
fn an_entry_pinned_again_counts_before_the_next_process_scan() {
    let home = tempfile::tempdir().unwrap();
    let environment = environment(home.path());
    let write = |version: &str| {
        let args = ["-y", &format!("@playwright/mcp@{version}"), "--isolated"];
        let settings = json!({"mcpServers": {"playwright": {"command": "npx", "args": args}}});
        fs::write(home.path().join(".claude.json"), settings.to_string()).unwrap();
    };
    write("0.0.70");
    let mut scans = Scans::default();
    let now = Instant::now();
    let running = || session("npx -y @playwright/mcp@0.0.70");
    assert!(scans.stale(&environment, now, running).is_empty());
    write(&pinned());
    let unread = || -> Vec<Proc> { panic!("the processes were read again") };
    assert_eq!(scans.stale(&environment, now, unread).len(), 1);
}

#[test]
fn a_version_the_project_declares_needs_no_restart() {
    let args = ["-y", "@playwright/mcp@0.0.70", "--isolated"];
    let entry = json!({"command": "npx", "args": args});
    let home = tempfile::tempdir().unwrap();
    let project = tempfile::tempdir().unwrap();
    let folder = project.path().join("src");
    fs::create_dir(&folder).unwrap();
    connect_claude(home.path());
    let environment = environment(home.path());
    let mut procs = session("npx -y @playwright/mcp@0.0.70");
    procs[3].cwd = Some(folder);
    assert_eq!(stale(&environment, &procs).len(), 1);
    let settings = json!({"mcpServers": {"playwright": entry}});
    fs::write(project.path().join(".mcp.json"), settings.to_string()).unwrap();
    assert!(stale(&environment, &procs).is_empty());
    // Another version is still from before the connect.
    procs[3].argv = words("npx -y @playwright/mcp@0.0.69");
    assert_eq!(stale(&environment, &procs).len(), 1);
}
