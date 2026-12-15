use std::collections::HashMap;
use std::fs;
use std::path::Path;

use serde_json::json;

use super::{diagnose, healthy, render, Check, Probe, Section};
use crate::browser_driver_connect::{driver, Environment};
use crate::browser_driver_running::Proc;

const PLAYWRIGHT: &str = "browser.playwright-mcp";

fn environment(home: &Path) -> Environment {
    Environment {
        home: home.to_path_buf(),
        variables: HashMap::new(),
    }
}

fn pinned() -> String {
    driver(PLAYWRIGHT).unwrap().version().to_owned()
}

/// A Claude Code settings file whose `playwright` server runs `args`.
fn claude_entry(home: &Path, args: &[&str]) {
    let settings = json!({"mcpServers": {"playwright": {"command": "npx", "args": args}}});
    fs::write(home.join(".claude.json"), settings.to_string()).unwrap();
}

/// Guard's pre-tool hook in Claude Code's settings.
fn claude_hooks(home: &Path) {
    let folder = home.join(".claude");
    fs::create_dir_all(&folder).unwrap();
    let hook = json!({"type": "command", "command": "hol-guard __guard-bounded-hook --harness claude-code"});
    let settings = json!({"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [hook]}]}});
    fs::write(folder.join("settings.json"), settings.to_string()).unwrap();
}

fn session(server: &str) -> Vec<Proc> {
    let words = |line: &str| line.split(' ').map(str::to_owned).collect();
    vec![
        Proc {
            pid: 10,
            parent: None,
            argv: words("claude --resume"),
        },
        Proc {
            pid: 12,
            parent: Some(10),
            argv: words(server),
        },
    ]
}

fn run(home: &Path, procs: &[Proc], approval_center: bool, only: Option<&str>) -> Vec<Section> {
    let environment = environment(home);
    let probe = Probe {
        environment: &environment,
        procs,
        approval_center,
    };
    diagnose(&probe, only)
}

/// The failed check ids, in order, across every section.
fn failed(sections: &[Section]) -> Vec<&'static str> {
    sections
        .iter()
        .flat_map(|section| section.checks.iter())
        .filter(|check| !check.ok)
        .map(|check| check.id)
        .collect()
}

fn every_failure_names_a_fix(sections: &[Section]) {
    for check in sections.iter().flat_map(|section| section.checks.iter()) {
        let Check { ok, fix, .. } = check;
        assert_eq!(*ok, fix.is_none(), "{check:?}");
    }
}

#[test]
fn a_healthy_connection_passes_every_check() {
    let home = tempfile::tempdir().unwrap();
    let spec = format!("@playwright/mcp@{}", pinned());
    claude_entry(home.path(), &["-y", &spec, "--isolated"]);
    claude_hooks(home.path());
    let sections = run(home.path(), &session(&format!("npx -y {spec}")), true, None);
    assert_eq!(sections.len(), 1);
    assert!(healthy(&sections), "{sections:?}");
    let ids: Vec<_> = sections[0].checks.iter().map(|check| check.id).collect();
    assert_eq!(
        ids,
        [
            "entry",
            "pinned",
            "profile",
            "hooks",
            "restarted",
            "approval_center"
        ]
    );
    assert!(render(&sections).ends_with("All checks passed.\n"));
}

/// One broken state: the entry's arguments, whether Guard's hooks are
/// installed, the server the running tool started, whether the approval
/// center answers, and the one check that must fail.
struct Case {
    name: &'static str,
    args: Vec<String>,
    hooks: bool,
    server: &'static str,
    approval_center: bool,
    fails: &'static str,
}

#[test]
fn each_broken_state_fails_its_own_check_with_a_fix() {
    let spec = format!("@playwright/mcp@{}", pinned());
    let args = |words: &[&str]| {
        words
            .iter()
            .map(|word| (*word).to_owned())
            .collect::<Vec<_>>()
    };
    let good = args(&["-y", &spec, "--isolated"]);
    let case = |name, args: Vec<String>, hooks, server, approval_center, fails| Case {
        name,
        args,
        hooks,
        server,
        approval_center,
        fails,
    };
    let matrix = [
        case(
            "floating version",
            args(&["-y", "@playwright/mcp@latest", "--isolated"]),
            true,
            "npx -y @playwright/mcp@latest",
            true,
            "pinned",
        ),
        case(
            "shared profile",
            args(&["-y", &spec]),
            true,
            "sleep 1",
            true,
            "profile",
        ),
        case(
            "no Guard hooks",
            good.clone(),
            false,
            "sleep 1",
            true,
            "hooks",
        ),
        case(
            "not restarted",
            good.clone(),
            true,
            "npx -y @playwright/mcp@0.0.70",
            true,
            "restarted",
        ),
        case(
            "approval center down",
            good,
            true,
            "sleep 1",
            false,
            "approval_center",
        ),
    ];
    for case in matrix {
        let home = tempfile::tempdir().unwrap();
        let words: Vec<&str> = case.args.iter().map(String::as_str).collect();
        claude_entry(home.path(), &words);
        if case.hooks {
            claude_hooks(home.path());
        }
        let sections = run(
            home.path(),
            &session(case.server),
            case.approval_center,
            None,
        );
        assert_eq!(failed(&sections), [case.fails], "{}", case.name);
        assert!(!healthy(&sections), "{}", case.name);
        every_failure_names_a_fix(&sections);
        let text = render(&sections);
        assert!(text.contains("  FAIL  "), "{}", case.name);
        assert!(text.contains("        Fix: "), "{}", case.name);
    }
}

#[test]
fn a_missing_entry_names_the_connect_command() {
    let home = tempfile::tempdir().unwrap();
    let sections = run(home.path(), &[], true, None);
    assert_eq!(failed(&sections), ["entry"]);
    every_failure_names_a_fix(&sections);
    let only = run(home.path(), &[], true, Some("cursor"));
    assert_eq!(failed(&only), ["entry"]);
    let fix = only[0].checks[0].fix.as_deref().unwrap();
    assert!(
        fix.contains("hol-guard browser connect") && fix.contains("--harness cursor"),
        "{fix}"
    );
}

#[test]
fn an_entry_under_the_driver_name_that_runs_something_else_fails() {
    let home = tempfile::tempdir().unwrap();
    let settings =
        json!({"mcpServers": {"playwright": {"command": "node", "args": ["server.js"]}}});
    fs::write(home.path().join(".claude.json"), settings.to_string()).unwrap();
    let sections = run(home.path(), &[], true, Some("claude-code"));
    assert!(failed(&sections).contains(&"entry"), "{sections:?}");
    every_failure_names_a_fix(&sections);
}
