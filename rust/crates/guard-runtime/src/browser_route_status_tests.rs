use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;

use rusqlite::{params, Connection};
use serde_json::{json, Value};

use super::facts::Install;
use super::{routes, Facts, Route, State, Status};
use crate::browser_driver_connect::Environment;
use crate::browser_live::routes::Answered;
use crate::browser_live::words::OTHER_DRIVER;
use crate::local_store_read::STORE_FILE_NAME;

const PANE: &str = "browser.claude-browser-pane";

struct Home(tempfile::TempDir);

impl Home {
    fn new() -> Self {
        Self(tempfile::tempdir().unwrap())
    }

    fn path(&self) -> &Path {
        self.0.path()
    }

    fn environment(&self) -> Environment {
        Environment {
            home: self.path().to_path_buf(),
            variables: HashMap::new(),
            claude_commands: false,
        }
    }

    fn write(&self, file: &str, value: &Value) {
        let path = self.path().join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, value.to_string()).unwrap();
    }

    /// Claude Code settings with Guard's hook on both events it needs.
    fn claude_with_guard(self) -> Self {
        let group = json!([{"matcher": "mcp__.*", "hooks": [{
            "type": "command",
            "command": "hol-guard __guard-bounded-hook --harness claude-code",
        }]}]);
        self.write(
            ".claude/settings.json",
            &json!({"hooks": {"PreToolUse": group, "PermissionRequest": group}}),
        );
        self
    }

    fn status(&self, facts: &Facts, running: bool) -> Status {
        Status {
            running,
            unreadable: facts.unread(),
            routes: routes(&self.environment(), facts),
            direct: Vec::new(),
            direct_checked: true,
        }
    }
}

fn installed(rows: &[(&str, bool)]) -> Facts {
    let installs: BTreeMap<String, Install> = rows
        .iter()
        .map(|(harness, active)| {
            let install = Install {
                active: *active,
                manifest: Value::Null,
            };
            ((*harness).to_owned(), install)
        })
        .collect();
    Facts {
        installs: Some(installs),
        answered: Some(Vec::new()),
        ..Facts::default()
    }
}

/// A moment after the settings the test just wrote.
fn soon() -> i64 {
    chrono::Utc::now().timestamp() + 60
}

fn answer(harness: &str, driver: &str) -> Answered {
    Answered {
        harness: harness.to_owned(),
        driver: driver.to_owned(),
        lane: "hook".to_owned(),
        answered: 3,
        held: 0,
        made_safe: 0,
        last_unix: soon(),
        version: crate::daemon_edge::package_version().to_owned(),
    }
}

fn pane(status: &Status) -> &Route {
    status
        .routes
        .iter()
        .find(|route| route.driver == PANE)
        .expect("Claude Code's own browser is always listed")
}

#[test]
fn a_configured_route_with_an_unbound_answer_remains_ready() {
    let home = Home::new().claude_with_guard();
    let mut facts = installed(&[("claude-code", true)]);
    let ready = home.status(&facts, true);
    assert_eq!(pane(&ready).state, State::Ready);
    assert_eq!(ready.word(), "ready");
    assert!(!ready.headline().contains("is on"));

    facts.answered = Some(vec![answer("claude-code", PANE)]);
    let on = home.status(&facts, true);
    assert_eq!(pane(&on).state, State::Ready);
    let given = &facts.answered.as_ref().unwrap()[0];
    assert_eq!(
        pane(&on).last,
        Some((given.last_unix, given.version.clone())),
        "the date and the version come from the answer"
    );
    assert_eq!(on.word(), "ready");
    assert!(on.headline().contains("current route is not verified"));
    assert_eq!(
        pane(&on).reason.as_deref(),
        Some("A past answer is history; the current route identity is not verified.")
    );
    let out = on.to_json();
    assert_eq!(out["state"], "ready");
    assert_eq!(out["routes"][0]["state"], "ready");
    assert_eq!(out["routes"][0]["last_answered_unix"], given.last_unix);
    assert_eq!(out["routes"][0]["version"], given.version);
    // The other built-in browser was never answered, and says so.
    assert!(on.any(State::Ready));
}

/// An answer from before Guard or the hooks changed, or from long ago, is history. The route keeps
/// its date and version, and nothing says that protection is on.
#[test]
fn an_answer_that_no_longer_speaks_for_the_route_is_only_history() {
    let home = Home::new().claude_with_guard();
    let current = answer("claude-code", PANE);
    let now = chrono::Utc::now().timestamp();
    let day = 24 * 60 * 60;
    let other_version = Answered {
        version: "9.9.9".to_owned(),
        ..current.clone()
    };
    let before_the_hooks = Answered {
        last_unix: now - 60,
        ..current.clone()
    };
    let mut facts = installed(&[("claude-code", true)]);
    for old in [other_version, before_the_hooks] {
        facts.answered = Some(vec![old.clone()]);
        let status = home.status(&facts, true);
        assert_eq!(pane(&status).state, State::Ready, "{old:?}");
        assert_eq!(status.word(), "ready");
        assert_eq!(pane(&status).last, Some((old.last_unix, old.version)));
        let text = super::render(&status);
        assert!(text.starts_with("Browser protection is set up. Guard last checked"));
        assert!(text.contains("current route not verified") && !text.contains("Protected"));
    }

    // Old hook timestamps cannot bind even a recent answer to the current route.
    let settings = home.path().join(".claude/settings.json");
    let written = std::time::SystemTime::now() - std::time::Duration::from_secs(30 * 24 * 60 * 60);
    let file = fs::File::options().write(true).open(settings).unwrap();
    file.set_modified(written).unwrap();
    for age in [6 * day, 8 * day] {
        facts.answered = Some(vec![Answered {
            last_unix: now - age,
            ..current.clone()
        }]);
        assert_eq!(
            pane(&home.status(&facts, true)).state,
            State::Ready,
            "{age}"
        );
    }
}

/// Cursor keeps its browser connections apart from its hooks, and a new one has answered nothing.
#[test]
fn a_changed_cursor_connection_makes_an_answer_history() {
    let home = Home::new();
    let folder = home.path().join(".cursor");
    fs::create_dir_all(&folder).unwrap();
    home.write(
        ".cursor/hooks.json",
        &json!({"version": 1, "hooks": {"beforeMCPExecution": [{
            "type": "command",
            "command": "hol-guard __guard-bounded-hook --harness cursor",
        }]}}),
    );
    let mut facts = installed(&[("cursor", true)]);
    let mut given = answer("cursor", OTHER_DRIVER);
    given.last_unix = chrono::Utc::now().timestamp() - 60;
    facts.answered = Some(vec![given.clone()]);
    let check = || {
        let status = home.status(&facts, true);
        let route = status
            .routes
            .iter()
            .find(|route| route.harness == "cursor")
            .unwrap();
        assert_eq!(route.state, State::Ready);
        assert_eq!(route.last, Some((given.last_unix, given.version.clone())));
        assert_eq!(status.word(), "ready");
    };
    // The connection file is missing; that does not prove current identity.
    check();
    fs::write(folder.join("mcp.json"), "{}").unwrap();
    check();
}

#[test]
fn a_removed_hook_is_not_protected_even_after_guard_answered() {
    let home = Home::new();
    home.write(".claude/settings.json", &json!({"hooks": {}}));
    let mut facts = installed(&[("claude-code", true)]);
    facts.answered = Some(vec![answer("claude-code", PANE)]);
    let status = home.status(&facts, true);
    let route = pane(&status);
    assert_eq!(route.state, State::NotProtected);
    assert_eq!(
        route.fix.as_ref().and_then(|fix| fix.command.as_deref()),
        Some("hol-guard install claude-code")
    );
    assert_eq!(status.word(), "attention");
    assert_eq!(
        status.headline(),
        "Guard does not protect the browser in Claude Code."
    );
}

#[test]
fn a_switch_that_turns_hooks_off_is_named_and_the_fix_is_not_an_install() {
    let home = Home::new();
    home.write(".claude/settings.json", &json!({"disableAllHooks": true}));
    let status = home.status(&installed(&[("claude-code", true)]), true);
    let route = pane(&status);
    assert_eq!(route.state, State::NotProtected);
    assert!(route.reason.as_deref().unwrap().contains("disableAllHooks"));
    assert_eq!(route.fix.as_ref().unwrap().command, None);
}

#[test]
fn a_tool_the_person_turned_off_shows_no_warning() {
    let home = Home::new();
    home.write(".claude/settings.json", &json!({}));
    let status = home.status(&installed(&[("claude-code", false)]), true);
    assert!(status
        .routes
        .iter()
        .all(|route| route.state == State::Off && route.fix.is_none()));
    assert_eq!(status.word(), "off");
}

#[test]
fn a_tool_guard_was_never_set_up_in_is_not_protected() {
    let home = Home::new();
    home.write(".claude/settings.json", &json!({}));
    let status = home.status(&installed(&[]), true);
    assert_eq!(pane(&status).state, State::NotProtected);
    assert_eq!(
        pane(&status).reason.as_deref(),
        Some("Guard is not set up in Claude Code.")
    );
    // Hooks left behind where Guard is only set up elsewhere are answered with nothing.
    let leftover = Home::new().claude_with_guard();
    let status = leftover.status(&installed(&[("codex", true)]), true);
    assert_eq!(pane(&status).state, State::NotProtected);
}

#[test]
fn watch_mode_is_off_by_choice_and_a_tool_with_its_own_posture_is_not() {
    let home = Home::new().claude_with_guard();
    let mut facts = installed(&[("claude-code", true)]);
    facts.answered = Some(vec![answer("claude-code", PANE)]);
    facts.records = true;
    assert_eq!(pane(&home.status(&facts, true)).state, State::Off);
    facts.records_in.insert("claude-code".to_owned(), false);
    assert_eq!(pane(&home.status(&facts, true)).state, State::Ready);
}

#[test]
fn records_that_cannot_be_read_never_read_as_unused_or_protected() {
    let home = Home::new().claude_with_guard();
    let guard_home = home.path().join("guard");
    fs::create_dir_all(&guard_home).unwrap();
    fs::write(guard_home.join(STORE_FILE_NAME), "this is no database").unwrap();
    let facts = Facts::read(&guard_home);
    assert!(facts.unreadable());
    let status = home.status(&facts, true);
    assert_eq!(pane(&status).state, State::NotProtected);
    assert_eq!(status.word(), "attention");
}

#[test]
fn the_store_says_what_is_installed() {
    let home = Home::new().claude_with_guard();
    let guard_home = home.path().join("guard");
    fs::create_dir_all(&guard_home).unwrap();
    assert!(!Facts::read(&guard_home).unreadable(), "no store yet");
    let store = Connection::open(guard_home.join(STORE_FILE_NAME)).unwrap();
    store
        .execute_batch(
            "create table managed_installs (harness text primary key, active integer not null,
             workspace text, manifest_json text not null, updated_at text not null);",
        )
        .unwrap();
    for (harness, active) in [("claude-code", 1), ("codex", 0)] {
        store
            .execute(
                "insert into managed_installs values (?1, ?2, null, '{}', '')",
                params![harness, active],
            )
            .unwrap();
    }
    let facts = Facts::read(&guard_home);
    assert_eq!(facts.managed("claude-code"), Some(true));
    assert_eq!(facts.managed("codex"), Some(false));
    assert_eq!(facts.managed("cursor"), None);
}

#[test]
fn nothing_is_on_while_guard_does_not_run() {
    let home = Home::new().claude_with_guard();
    let mut facts = installed(&[("claude-code", true)]);
    facts.answered = Some(vec![answer("claude-code", PANE)]);
    let status = home.status(&facts, false);
    assert_eq!(status.word(), "stopped");
    assert!(status.headline().starts_with("Guard is not running."));
}

#[test]
fn a_home_without_an_ai_tool_has_no_route() {
    let status = Home::new().status(&installed(&[]), true);
    assert!(status.routes.is_empty());
    assert_eq!(status.word(), "none");
}

#[test]
fn another_tool_is_listed_before_and_after_guard_answered_it() {
    let home = Home::new();
    let mut facts = installed(&[("opencode", true)]);
    // Nobody used a browser there yet, and its hooks cannot be shown to stand.
    let unused = home.status(&facts, true);
    assert_eq!(unused.routes.len(), 1);
    assert_eq!(unused.routes[0].driver, OTHER_DRIVER);
    assert_eq!(unused.routes[0].state, State::NotProtected);
    let reason = unused.routes[0].reason.as_deref().unwrap();
    assert!(reason.contains("could not check"), "{reason}");
    facts.answered = Some(vec![answer("opencode", "browser.playwright-mcp")]);
    // Its install recorded no proof, so the hooks are not shown to stand.
    let status = home.status(&facts, true);
    assert_eq!(status.routes.len(), 1);
    assert_eq!(status.routes[0].state, State::NotProtected);
}

#[test]
fn the_text_has_one_line_for_each_route_and_the_fix_under_it() {
    let home = Home::new();
    home.write(".claude/settings.json", &json!({}));
    let text = super::render(&home.status(&installed(&[]), true));
    assert!(text.starts_with("Guard does not protect the browser in Claude Code.\n"));
    assert!(text.contains("Run `hol-guard install claude-code`."));
    let answer = home.status(&installed(&[]), true).to_json();
    assert_eq!(answer["routes"][0]["state"], "not_protected");
    assert_eq!(answer["routes"][0]["harness_name"], "Claude Code");
}

#[test]
fn a_browser_the_person_took_out_of_the_settings_is_gone() {
    let home = Home::new().claude_with_guard();
    let mut facts = installed(&[("claude-code", true)]);
    facts.answered = Some(vec![answer("claude-code", "browser.playwright-mcp")]);
    let status = home.status(&facts, true);
    assert!(status
        .routes
        .iter()
        .all(|route| route.driver != "browser.playwright-mcp"));
}

#[test]
fn settings_that_cannot_be_read_are_a_problem_to_name() {
    let home = Home::new().claude_with_guard();
    let mut facts = installed(&[("claude-code", true)]);
    facts.settings_unreadable = true;
    let status = home.status(&facts, true);
    assert_eq!(pane(&status).state, State::NotProtected);
    assert_eq!(
        pane(&status).reason.as_deref(),
        Some("Guard cannot read its own settings.")
    );
}

#[test]
fn a_store_that_cannot_be_read_is_named_even_with_no_ai_tool() {
    let home = Home::new();
    let guard_home = home.path().join("guard");
    fs::create_dir_all(&guard_home).unwrap();
    fs::write(guard_home.join(STORE_FILE_NAME), "this is no database").unwrap();
    let status = home.status(&Facts::read(&guard_home), true);
    assert!(status.routes.is_empty());
    assert_eq!(status.word(), "attention");
    assert_eq!(status.headline(), "Guard cannot read its own records.");
}

#[test]
fn settings_that_cannot_be_read_are_named_even_with_no_ai_tool() {
    let mut facts = installed(&[]);
    facts.settings_unreadable = true;
    let status = Home::new().status(&facts, true);
    assert!(status.routes.is_empty());
    assert_eq!(status.word(), "attention");
    assert_eq!(status.headline(), "Guard cannot read its own settings.");
}

#[test]
fn the_operation_reads_only_the_guard_home_that_was_checked() {
    let home = Home::new().claude_with_guard();
    let guard_home = home.path().join("guard").to_string_lossy().into_owned();
    let args = json!({
        "guard_home": guard_home,
        "home": home.path(),
        "cwd": home.path(),
        "environ": {"CLAUDE_CONFIG_DIR": ".claude"},
    });
    let status = super::dispatch(&args, &guard_home).unwrap();
    // The relative settings folder was found from where the command ran.
    assert_eq!(status["routes"][0]["driver"], PANE);
    assert!(super::dispatch(&args, "/another/home").is_err());
}

#[test]
fn a_browser_claude_code_starts_past_guard_is_named() {
    let home = Home::new().claude_with_guard();
    let guard_home = home.path().join(".hol-guard");
    let read = || Status::read(&home.environment(), &guard_home, true).to_json();
    assert_eq!(read().get("starts_directly"), None);

    home.write(
        ".claude.json",
        &json!({"projects": {"/work/example": {"mcpServers": {
            "playwright": {"command": "npx", "args": ["@playwright/mcp@latest"]},
            "notes": {"command": "notes-server"},
        }}}}),
    );
    let named = read()["starts_directly"].as_str().unwrap().to_owned();
    assert!(named.starts_with("playwright ("), "{named}");
    assert!(!named.contains("notes"), "{named}");
    assert_eq!(read()["starts_directly_checked"], true);
    let shown = super::render(&Status::read(&home.environment(), &guard_home, true));
    assert!(shown.contains("Guard's hooks check them."), "{shown}");

    home.write(".claude/settings.json", &json!({"disableAllHooks": true}));
    assert_eq!(read()["starts_directly_checked"], false);
    assert_eq!(read()["state"], "attention");
    let shown = super::render(&Status::read(&home.environment(), &guard_home, true));
    assert!(!shown.contains("hooks check them."), "{shown}");

    // Asked about another AI tool, what Claude Code starts is not part of the answer.
    let only = |harness: &str| {
        let status = Status::read(&home.environment(), &guard_home, true).only(harness);
        status.to_json()
    };
    assert_eq!(only("claude-code")["state"], "attention");
    assert_eq!(only("codex")["state"], "none");
    assert_eq!(only("codex").get("starts_directly"), None);
    assert!(
        shown.contains("does not protect the browser in Claude Code"),
        "{shown}"
    );
}

#[path = "browser_route_status_identity_tests.rs"]
mod identity_tests;
