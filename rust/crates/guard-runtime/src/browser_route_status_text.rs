//! The words of the route status, for the terminal and the dashboard alike.

use crate::claude_direct_browsers;
use guard_command::browser_first_party_drivers::first_party_browser_drivers;

use super::{Route, State, Status};
use crate::browser_live::words::OTHER_DRIVER;

pub(crate) fn harness_name(harness: &str) -> String {
    match crate::approval_browser_card::agent_name(harness) {
        "The agent" => harness.to_owned(),
        name => name.to_owned(),
    }
}

pub(super) fn driver_name(driver: &str) -> String {
    if driver == OTHER_DRIVER {
        return "Browser tools".to_owned();
    }
    first_party_browser_drivers()
        .iter()
        .find(|profile| profile.id == driver)
        .map_or_else(|| driver.to_owned(), |profile| profile.name.clone())
}

impl Status {
    /// The one line that sums the routes up. It says that protection is on only when it is.
    pub(crate) fn headline(&self) -> String {
        match self.word() {
            "on" => "Browser protection is on.".to_owned(),
            "ready" => {
                let last = self.routes.iter().filter_map(|route| route.last.as_ref());
                last.map(|(at, _)| *at).max().map_or_else(
                    || "Browser protection is ready. Guard has not seen a browser step yet.".into(),
                    |at| {
                        format!(
                            "Browser protection is set up. Guard last checked a browser step on {}.",
                            day(at)
                        )
                    },
                )
            }
            "stopped" => "Guard is not running. No browser step runs until it answers.".to_owned(),
            "off" => "Browser protection is off by your choice.".to_owned(),
            "none" => "No AI tool that can use a browser was found.".to_owned(),
            _ => {
                let mut tools: Vec<String> = self
                    .routes
                    .iter()
                    .filter(|route| route.state == State::NotProtected)
                    .map(|route| harness_name(&route.harness))
                    .collect();
                if self.has_open_direct() {
                    tools.insert(0, harness_name("claude-code"));
                }
                tools.sort();
                tools.dedup();
                if tools.is_empty() {
                    let what = self.unreadable.unwrap_or("records");
                    return format!("Guard cannot read its own {what}.");
                }
                format!("Guard does not protect the browser in {}.", listed(&tools))
            }
        }
    }
}

fn listed(names: &[String]) -> String {
    match names {
        [] => String::new(),
        [name] => name.clone(),
        [first @ .., last] => format!("{} and {last}", first.join(", ")),
    }
}

/// The day of `unix`, in universal time so two readers of one status agree.
fn day(unix: i64) -> String {
    chrono::DateTime::from_timestamp(unix, 0)
        .map_or_else(String::new, |at| at.format("%Y-%m-%d").to_string())
}

fn state_words(route: &Route) -> String {
    match (route.state, &route.last) {
        (State::Protected, Some((at, _))) => {
            format!("Protected, last checked a step on {}", day(*at))
        }
        (State::Protected, None) => "Protected".to_owned(),
        (State::Ready, Some((at, version))) => format!(
            "Set up, not checked since. Guard {version} last checked a step on {}",
            day(*at)
        ),
        (State::Ready, None) => "Ready, no browser step seen yet".to_owned(),
        (State::NotProtected, _) => "Not protected".to_owned(),
        (State::Off, _) => "Off by your choice".to_owned(),
    }
}

/// One line for each route, and a second one under a route that needs something done.
pub(super) fn lines(status: &Status) -> Vec<String> {
    let mut lines = Vec::new();
    for route in &status.routes {
        lines.push(format!(
            "{}, {}: {}",
            harness_name(&route.harness),
            driver_name(&route.driver),
            state_words(route)
        ));
        let reason = route.reason.clone().unwrap_or_default();
        match &route.fix {
            Some(fix) => {
                let step = fix.command.as_ref().map_or_else(
                    || format!("{}.", fix.label),
                    |command| format!("Run `{command}`."),
                );
                lines.push(format!("  {reason} {step}"));
            }
            None if !reason.is_empty() => lines.push(format!("  {reason}")),
            None => {}
        }
    }
    if !status.direct.is_empty() {
        lines.push(format!(
            "Claude Code starts these browser servers itself: {}. {}",
            claude_direct_browsers::named(&status.direct),
            if status.direct_checked {
                "Guard's hooks check them."
            } else {
                "Nothing checks them while Guard's hooks are off."
            }
        ));
    }
    lines
}

/// The status as text for the terminal.
pub(crate) fn render(status: &Status) -> String {
    let mut out = status.headline();
    out.push('\n');
    for line in lines(status) {
        out.push_str("  ");
        out.push_str(&line);
        out.push('\n');
    }
    out
}
