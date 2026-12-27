//! Which browser routes Guard protects, in the four words every surface uses (SBP-T003).
//!
//! | State           | Means                                                             |
//! | --------------- | ----------------------------------------------------------------- |
//! | `protected`     | set up, and an answer from this route shows that it works now     |
//! | `ready`         | set up, and no such answer: none yet, or only an earlier one      |
//! | `not_protected` | something keeps the route's calls from Guard; names the one fix   |
//! | `off`           | the person turned Guard off for this AI tool, so nothing warns    |
//!
//! `hol-guard status`, `hol-guard doctor`, `hol-guard browser doctor` and the dashboard all read
//! this module, so they cannot disagree. A settings file alone never makes a route `protected`, nor
//! does an answer from before the last change to Guard or to the AI tool's hooks (`Facts::proves`),
//! and a store that cannot be read is a problem to name, not a route nobody used. Nothing here
//! writes.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde_json::{json, Value};

use crate::browser_doctor::hooks::{self, Gap};
use crate::browser_driver_connect::{plan, Environment, DRIVERS, HARNESSES, SETTINGS_VARIABLES};
use crate::browser_live::routes::Answered;
use crate::browser_live::words::OTHER_DRIVER;
use crate::claude_direct_browsers::{self, Direct};
use crate::runner_authority_op::{KindResult, ERR_INVALID};

#[path = "browser_route_status_facts.rs"]
mod facts;
#[cfg(test)]
#[path = "browser_route_status_tests.rs"]
mod tests;
#[path = "browser_route_status_text.rs"]
mod text;
pub(crate) use text::harness_name;

use facts::Facts;
pub(crate) use text::render;

/// The browsers Claude Code brings itself, and the server name their tools carry.
const BUILT_IN: [(&str, &str); 2] = [
    ("browser.claude-browser-pane", "Claude_Browser"),
    ("browser.claude-in-chrome", "claude-in-chrome"),
];
/// Tool names no profile lists, with nothing in common but the shape, to ask whether the hook
/// covers every browser server and not only the ones with a familiar name. The last two are names
/// nobody writes in a matcher, so a list of familiar servers or tools does not pass.
const ANY_BROWSER_TOOLS: [&str; 5] = [
    "mcp__browser__browser_navigate",
    "mcp__my-tabs__open",
    "mcp__x1__click",
    "mcp__guard-probe-7f3c__guard_probe_7f3c",
    "mcp__q9z__zq9_step",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum State {
    Protected,
    Ready,
    NotProtected,
    Off,
}

impl State {
    pub(crate) fn word(self) -> &'static str {
        match self {
            Self::Protected => "protected",
            Self::Ready => "ready",
            Self::NotProtected => "not_protected",
            Self::Off => "off",
        }
    }
}

/// The one thing that brings a route back: what a button says, and the command behind it when one
/// command is enough.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Fix {
    pub(crate) label: String,
    pub(crate) command: Option<String>,
}

/// One browser an AI tool can drive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Route {
    pub(crate) harness: String,
    pub(crate) driver: String,
    pub(crate) state: State,
    pub(crate) reason: Option<String>,
    pub(crate) fix: Option<Fix>,
    /// When Guard last answered a call from this route, and the version that did.
    pub(crate) last: Option<(i64, String)>,
}

/// The state of every route, and the one line that sums them up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Status {
    /// Whether Guard's daemon answers. While it does not, no browser step runs.
    pub(crate) running: bool,
    /// Guard's records or settings are there and cannot be read, so the routes may not be all.
    pub(crate) unreadable: Option<&'static str>,
    pub(crate) routes: Vec<Route>,
    /// Browser servers Claude Code starts outside Guard's connection. Only the hooks see them.
    pub(crate) direct: Vec<Direct>,
    /// Whether Guard's hooks stand in Claude Code for the tools of those servers.
    pub(crate) direct_checked: bool,
}

impl Status {
    /// The status of the home `environment` describes, whose Guard keeps its store in
    /// `guard_home`.
    pub(crate) fn read(environment: &Environment, guard_home: &Path, running: bool) -> Self {
        let facts = Facts::read(guard_home);
        Self {
            running,
            unreadable: facts.unread(),
            routes: routes(environment, &facts),
            direct: claude_direct_browsers::outside(
                &environment.home,
                environment
                    .variables
                    .get("CLAUDE_CONFIG_DIR")
                    .map(Path::new),
                environment.variables.get("PWD").map(Path::new),
            ),
            direct_checked: hooks::gap(
                environment,
                "claude-code",
                &ANY_BROWSER_TOOLS.map(str::to_owned),
            )
            .is_none(),
        }
    }

    /// The same status for one AI tool only.
    pub(crate) fn only(mut self, harness: &str) -> Self {
        self.routes.retain(|route| route.harness == harness);
        if harness != "claude-code" {
            self.direct.clear();
        }
        self
    }

    pub(crate) fn to_json(&self) -> Value {
        let mut status = json!({
            "state": self.word(),
            "headline": self.headline(),
            "running": self.running,
            "routes": self.routes.iter().map(Route::to_json).collect::<Vec<_>>(),
        });
        if !self.direct.is_empty() {
            status["starts_directly"] = json!(claude_direct_browsers::named(&self.direct));
            status["starts_directly_checked"] = json!(self.direct_checked);
        }
        status
    }

    fn any(&self, state: State) -> bool {
        self.routes.iter().any(|route| route.state == state)
    }

    /// Whether Claude Code starts a browser server that neither the relay nor a hook sees.
    pub(crate) fn has_open_direct(&self) -> bool {
        !self.direct.is_empty() && !self.direct_checked
    }

    /// `on` only when Guard runs, a current answer shows that a route works and none is open.
    pub(crate) fn word(&self) -> &'static str {
        if self.has_open_direct() {
            "attention"
        } else if self.routes.is_empty() {
            if self.unreadable.is_some() {
                "attention"
            } else {
                "none"
            }
        } else if self.any(State::NotProtected) {
            "attention"
        } else if !self.any(State::Protected) && !self.any(State::Ready) {
            "off"
        } else if !self.running {
            "stopped"
        } else if self.any(State::Protected) {
            "on"
        } else {
            "ready"
        }
    }
}

impl Route {
    fn to_json(&self) -> Value {
        let fix = self.fix.as_ref().map_or(
            Value::Null,
            |fix| json!({"label": fix.label, "command": fix.command}),
        );
        json!({
            "harness": self.harness,
            "harness_name": text::harness_name(&self.harness),
            "driver": self.driver,
            "driver_name": text::driver_name(&self.driver),
            "state": self.state.word(),
            "reason": self.reason,
            "fix": fix,
            "last_answered_unix": self.last.as_ref().map(|(at, _)| at),
            "version": self.last.as_ref().map(|(_, version)| version),
        })
    }
}

/// Every route of every AI tool that is here, in a fixed order.
fn routes(environment: &Environment, facts: &Facts) -> Vec<Route> {
    let mut routes = Vec::new();
    for (harness, _) in HARNESSES {
        if !hooks::settings_here(environment, harness) && facts.managed(harness).is_none() {
            continue;
        }
        let mut seen: BTreeSet<String> = BTreeSet::new();
        for (driver, tools) in drivers(environment, harness, facts) {
            let gap = hooks::gap(environment, harness, &tools);
            routes.push(route(environment, facts, harness, &driver, gap.as_ref()));
            seen.insert(driver);
        }
    }
    // Guard reads the hooks of the three tools above by itself. For another one, the proof its
    // install recorded says whether the hooks still stand.
    for harness in facts.installs.iter().flat_map(BTreeMap::keys) {
        if HARNESSES.iter().any(|(slug, _)| slug == harness) {
            continue;
        }
        let gap = match facts.hooks_stand(environment, harness) {
            Some(true) => None,
            Some(false) => Some(Gap::Event("tool call")),
            None => Some(Gap::Unknown),
        };
        let mut drivers: BTreeSet<&str> = facts
            .answered()
            .filter(|row| row.harness == *harness)
            .map(|row| row.driver.as_str())
            .collect();
        if drivers.is_empty() {
            drivers.insert(OTHER_DRIVER);
        }
        for driver in drivers {
            routes.push(route(environment, facts, harness, driver, gap.as_ref()));
        }
    }
    routes
}

/// The browsers `harness` can drive, with the names it gives their tools: the ones it brings, the
/// ones its settings start, and any other that Guard has answered. A driver whose entry the person
/// took out of the settings is gone, whatever Guard answered before.
fn drivers(environment: &Environment, harness: &str, facts: &Facts) -> Vec<(String, Vec<String>)> {
    let mut found: Vec<(String, Vec<String>)> = Vec::new();
    if harness == "claude-code" {
        for (driver, server) in BUILT_IN {
            found.push((driver.to_owned(), hooks::tool_names(driver, server)));
        }
    }
    let mut removed = Vec::new();
    for driver in &DRIVERS {
        let Ok(plan) = plan(driver.id, harness, environment) else {
            continue;
        };
        if plan.server.action != "already_connected" {
            removed.push(driver.id);
        } else {
            let tools = plan
                .server
                .connected_as
                .iter()
                .flat_map(|server| hooks::tool_names(driver.id, server))
                .collect();
            found.push((driver.id.to_owned(), tools));
        }
    }
    let any = || ANY_BROWSER_TOOLS.map(str::to_owned).to_vec();
    for answered in facts.answered().filter(|row| row.harness == harness) {
        let gone = removed.contains(&answered.driver.as_str());
        if !gone && !found.iter().any(|(driver, _)| *driver == answered.driver) {
            found.push((answered.driver.clone(), any()));
        }
    }
    if found.is_empty() {
        found.push((OTHER_DRIVER.to_owned(), any()));
    }
    found
}

/// The state of one route, from what stands between its calls and Guard and what Guard answered.
fn route(
    environment: &Environment,
    facts: &Facts,
    harness: &str,
    driver: &str,
    gap: Option<&Gap>,
) -> Route {
    let tool = text::harness_name(harness);
    let last = facts
        .answered()
        .filter(|row| row.harness == harness && row.driver == driver)
        .max_by_key(|row| row.last_unix)
        .map(|row| (row.last_unix, row.version.clone()));
    let install = || {
        Some(Fix {
            label: format!("Set up Guard in {tool}"),
            command: Some(format!("hol-guard install {harness}")),
        })
    };
    let (state, reason, fix) = if facts.managed(harness) == Some(false) {
        let reason = format!("You turned Guard off in {tool}.");
        (State::Off, Some(reason), None)
    } else if facts.leftover(harness) {
        let reason = format!("Guard is not set up in {tool}.");
        (State::NotProtected, Some(reason), install())
    } else if let Some(gap) = gap {
        let (reason, fix) = match gap {
            Gap::Event(_) if facts.managed(harness).is_none() => {
                (format!("Guard is not set up in {tool}."), install())
            }
            Gap::Event(event) => (
                format!("Guard's {event} hook in {tool} is missing, off or does not cover this browser."),
                install(),
            ),
            Gap::Unknown => (
                format!("Guard could not check its hooks in {tool}."),
                install(),
            ),
            Gap::Off(path, switch) => (
                format!("{switch} in {} turns off every hook in {tool}.", path.display()),
                Some(Fix {
                    label: format!("Remove {switch}, then restart {tool}"),
                    command: None,
                }),
            ),
        };
        (State::NotProtected, Some(reason), fix)
    } else if let Some(what) = facts.unread() {
        let fix = Fix {
            label: "Repair Guard".to_owned(),
            command: Some("hol-guard doctor --repair".to_owned()),
        };
        let reason = format!("Guard cannot read its own {what}.");
        (State::NotProtected, Some(reason), Some(fix))
    } else if facts.only_records(harness) {
        let reason = format!("Guard only records in {tool} (Watch mode).");
        (State::Off, Some(reason), None)
    } else if last.as_ref().is_some_and(|(at, version)| {
        let now = chrono::Utc::now().timestamp();
        facts.proves(environment, harness, (*at, version), now)
    }) {
        (State::Protected, None, None)
    } else {
        (State::Ready, None, None)
    };
    Route {
        harness: harness.to_owned(),
        driver: driver.to_owned(),
        state,
        reason,
        fix,
        last,
    }
}

/// The status of `environment`, whose Guard keeps its store in `guard_home`, as things stand now.
pub(crate) fn now(environment: &Environment, guard_home: &Path) -> Status {
    let running = crate::daemon_policy_authority::approval_center_daemon_url(guard_home).is_some();
    Status::read(environment, guard_home, running)
}

/// `browser_route_status`: the status for `hol-guard status` and `hol-guard doctor`. The caller
/// names the home, the folder it runs in and the settings variables, since a resident process can
/// have others. `guard_home` is the one the resident checked, and the arguments may name no other.
pub(crate) fn dispatch(args: &Value, guard_home: &str) -> KindResult {
    let named = |key: &str| args.get(key).and_then(Value::as_str).ok_or(ERR_INVALID);
    if named("guard_home")? != guard_home {
        return Err(ERR_INVALID);
    }
    let folder = args.get("cwd").and_then(Value::as_str).map(Path::new);
    let variables = args
        .get("environ")
        .and_then(Value::as_object)
        .ok_or(ERR_INVALID)?
        .iter()
        .filter_map(|(name, value)| {
            let value = value.as_str()?;
            // The AI tool reads a relative settings folder from where it runs.
            let value = match folder {
                Some(folder)
                    if SETTINGS_VARIABLES.contains(&name.as_str()) && !value.is_empty() =>
                {
                    folder.join(value).to_string_lossy().into_owned()
                }
                _ => value.to_owned(),
            };
            Some((name.clone(), value))
        })
        .collect();
    let mut variables: std::collections::HashMap<String, String> = variables;
    if let Some(folder) = folder {
        variables.insert("PWD".to_owned(), folder.to_string_lossy().into_owned());
    }
    let environment = Environment {
        claude_commands: false,
        home: named("home")?.into(),
        variables,
    };
    let status = now(&environment, Path::new(guard_home));
    let mut answer = status.to_json();
    answer["lines"] = json!(text::lines(&status));
    Ok(answer)
}

impl Facts {
    fn answered(&self) -> impl Iterator<Item = &Answered> {
        self.answered.iter().flatten()
    }
}
