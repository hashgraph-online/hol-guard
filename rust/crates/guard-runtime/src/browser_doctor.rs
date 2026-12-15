//! `hol-guard browser doctor`: check each connected browser driver end to end
//! and name the fix for every check that fails.
//!
//! For each AI tool that has a driver entry (or the one `--harness` names) it
//! checks that the entry is there, that it pins an exact version, that it
//! keeps the driver's temporary browser profile, that Guard's hooks are
//! installed in the tool, that the tool was restarted after connect, and that
//! Guard's approval center is running so a review reaches the person.
//!
//! Browser calls reach Guard through the AI tool's hooks; a connected entry
//! does not route the driver through `hol-guard browser relay` yet, so the
//! hook check is the route this command can prove. Nothing here writes.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::browser_driver_connect::{
    driver as driver_by_id, harness_label, plan, Driver, Environment, Plan, DRIVERS, HARNESSES,
};
use crate::browser_driver_running::{stale, Proc};

#[cfg(test)]
#[path = "browser_doctor_tests.rs"]
mod tests;

/// The largest hook settings file read, in bytes.
const MAX_HOOK_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// What the checks read besides the settings files.
pub(crate) struct Probe<'a> {
    pub(crate) environment: &'a Environment,
    pub(crate) procs: &'a [Proc],
    /// Whether Guard's approval center answered for this Guard home.
    pub(crate) approval_center: bool,
}

/// One check and, when it failed, what to do about it.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Check {
    pub(crate) id: &'static str,
    pub(crate) ok: bool,
    pub(crate) text: String,
    pub(crate) fix: Option<String>,
}

fn pass(id: &'static str, text: String) -> Check {
    Check {
        id,
        ok: true,
        text,
        fix: None,
    }
}

fn fail(id: &'static str, text: String, fix: String) -> Check {
    Check {
        id,
        ok: false,
        text,
        fix: Some(fix),
    }
}

/// The checks for one driver in one AI tool.
#[derive(Debug)]
pub(crate) struct Section {
    pub(crate) driver: Option<&'static Driver>,
    pub(crate) harness: Option<&'static str>,
    pub(crate) checks: Vec<Check>,
}

impl Section {
    pub(crate) fn to_json(&self) -> Value {
        json!({
            "driver": self.driver.map(|driver| driver.id),
            "harness": self.harness,
            "checks": self.checks.iter().map(|check| json!({
                "id": check.id, "ok": check.ok, "text": check.text, "fix": check.fix,
            })).collect::<Vec<_>>(),
        })
    }
}

/// Whether every check in every section passed.
pub(crate) fn healthy(sections: &[Section]) -> bool {
    sections
        .iter()
        .all(|section| section.checks.iter().all(|check| check.ok))
}

fn connect_fix(driver: &Driver, harness: &str) -> String {
    format!(
        "Run `hol-guard browser connect {} --harness {harness}`.",
        driver.id
    )
}

/// Every section for `only`, or for each AI tool with a driver entry.
pub(crate) fn diagnose(probe: &Probe<'_>, only: Option<&str>) -> Vec<Section> {
    let restarts = stale(probe.environment, probe.procs);
    let mut sections = Vec::new();
    for (harness, _) in HARNESSES {
        if only.is_some_and(|only| only != harness) {
            continue;
        }
        let mut found = false;
        for driver in DRIVERS.iter().filter_map(|driver| driver_by_id(driver.id)) {
            match plan(driver.id, harness, probe.environment) {
                Ok(plan) if plan.server.action == "already_connected" => {
                    found = true;
                    let restart = restarts
                        .iter()
                        .find(|row| row.driver == driver.id && row.harness == harness);
                    let mut checks = entry_checks(&plan);
                    checks.push(hooks_check(probe.environment, harness));
                    checks.push(match restart {
                        Some(row) => fail("restarted", row.text(), row.headline()),
                        None => pass(
                            "restarted",
                            format!(
                                "{} is not running an older {} server.",
                                label(harness),
                                driver.label
                            ),
                        ),
                    });
                    checks.push(approval_center_check(probe.approval_center));
                    sections.push(Section {
                        driver: Some(driver),
                        harness: Some(harness),
                        checks,
                    });
                }
                Ok(plan) if plan.server.action == "conflict" => {
                    found = true;
                    let problem = plan.server.problem.clone().unwrap_or_default();
                    let text = format!(
                        "The {} entry in {} does not start {}. {problem}",
                        driver.server,
                        plan.path.display(),
                        driver.label
                    );
                    let checks = vec![fail(
                        "entry",
                        text.trim_end().to_owned(),
                        connect_fix(driver, harness),
                    )];
                    sections.push(Section {
                        driver: Some(driver),
                        harness: Some(harness),
                        checks,
                    });
                }
                Ok(_) => {}
                Err(failure) => {
                    found = true;
                    let checks = vec![fail(
                        "entry",
                        failure.message.clone(),
                        format!(
                            "Fix or restore the {} settings file, then run this again.",
                            label(harness)
                        ),
                    )];
                    sections.push(Section {
                        driver: Some(driver),
                        harness: Some(harness),
                        checks,
                    });
                }
            }
        }
        if !found && only.is_some() {
            let driver = &DRIVERS[0];
            let text = format!("No browser driver is connected to {}.", label(harness));
            let checks = vec![fail("entry", text, connect_fix(driver, harness))];
            sections.push(Section {
                driver: None,
                harness: Some(harness),
                checks,
            });
        }
    }
    if sections.is_empty() {
        let text = "No browser driver is connected to an AI tool.".to_owned();
        let fix = "Run `hol-guard browser connect browser.playwright-mcp --harness claude-code`, or name codex or cursor.".to_owned();
        sections.push(Section {
            driver: None,
            harness: None,
            checks: vec![fail("entry", text, fix)],
        });
    }
    sections
}

fn label(harness: &str) -> &'static str {
    harness_label(harness).unwrap_or("The AI tool")
}

/// Entry, pinned version and browser profile, read from the settings file.
fn entry_checks(plan: &Plan) -> Vec<Check> {
    let driver = plan.driver;
    let names = plan.server.connected_as.join(", ");
    let mut checks = vec![pass(
        "entry",
        format!(
            "{names} starts {} from {}.",
            driver.label,
            plan.path.display()
        ),
    )];
    checks.push(if !plan.floating.is_empty() {
        let floating = plan.floating.join(", ");
        fail(
            "pinned",
            format!(
                "{floating} starts {} at a version that can change between launches.",
                driver.package()
            ),
            connect_fix(driver, plan.harness),
        )
    } else if let Some(version) = &plan.pinned_launch {
        pass(
            "pinned",
            format!("The entry pins {}@{version}.", driver.package()),
        )
    } else {
        fail(
            "pinned",
            "The entry starts an installed program, so Guard cannot check which version runs."
                .to_owned(),
            connect_fix(driver, plan.harness),
        )
    });
    if driver.isolated() {
        checks.push(if plan.isolated_launch == Some(true) {
            pass("profile", "The driver uses its own temporary browser profile (--isolated).".to_owned())
        } else {
            fail("profile", "The entry runs the driver without --isolated, so it can use your everyday browser profile.".to_owned(), format!("Add --isolated after the package in the entry, or run `hol-guard browser connect {} --harness {}` to rewrite it.", driver.id, plan.harness))
        });
    }
    checks
}

/// The files the AI tool reads its hooks from.
fn hook_files(environment: &Environment, harness: &str) -> Vec<PathBuf> {
    let variable = |name: &str| {
        environment
            .variables
            .get(name)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    };
    match harness {
        "claude-code" => {
            let folder =
                variable("CLAUDE_CONFIG_DIR").unwrap_or_else(|| environment.home.join(".claude"));
            vec![folder.join("settings.json")]
        }
        "codex" => {
            let folder = variable("CODEX_HOME").unwrap_or_else(|| environment.home.join(".codex"));
            vec![folder.join("hooks.json"), folder.join("config.toml")]
        }
        "cursor" => vec![environment.home.join(".cursor").join("hooks.json")],
        _ => Vec::new(),
    }
}

fn has_guard_hooks(path: &Path) -> bool {
    let Ok(metadata) = fs::metadata(path) else {
        return false;
    };
    if !metadata.is_file() || metadata.len() > MAX_HOOK_FILE_BYTES {
        return false;
    }
    let Ok(text) = fs::read_to_string(path) else {
        return false;
    };
    if path
        .extension()
        .is_some_and(|extension| extension == "toml")
    {
        let Ok(document) = text.parse::<toml_edit::DocumentMut>() else {
            return false;
        };
        return document
            .get("hooks")
            .is_some_and(|hooks| crate::hook_removal_prune::text_is_guard(&hooks.to_string()));
    }
    crate::pyjson::parse(&text)
        .is_ok_and(|payload| crate::hook_removal_prune::prune_guard_hooks(&payload).is_some())
}

fn hooks_check(environment: &Environment, harness: &str) -> Check {
    let files = hook_files(environment, harness);
    if files.iter().any(|path| has_guard_hooks(path)) {
        pass(
            "hooks",
            format!(
                "Guard's hooks are installed in {}, so it reviews the driver's tool calls.",
                label(harness)
            ),
        )
    } else {
        fail("hooks", format!("Guard's hooks are not installed in {}, so the driver's tool calls are not reviewed.", label(harness)), format!("Run `hol-guard install {harness}`."))
    }
}

fn approval_center_check(running: bool) -> Check {
    if running {
        pass(
            "approval_center",
            "Guard's approval center is running, so browser reviews reach you.".to_owned(),
        )
    } else {
        fail(
            "approval_center",
            "Guard's approval center is not running, so a browser review cannot reach you."
                .to_owned(),
            "Start Guard with `hol-guard daemon ensure` or open the desktop app.".to_owned(),
        )
    }
}

/// The report as text: one line per check, and a fix line under each failure.
pub(crate) fn render(sections: &[Section]) -> String {
    let mut out = String::new();
    for section in sections {
        let title = match (section.driver, section.harness) {
            (Some(driver), Some(harness)) => format!("{} in {}", driver.label, label(harness)),
            (None, Some(harness)) => label(harness).to_owned(),
            _ => "Browser drivers".to_owned(),
        };
        out.push_str(&title);
        out.push('\n');
        for check in &section.checks {
            out.push_str(if check.ok { "  ok    " } else { "  FAIL  " });
            out.push_str(&check.text);
            out.push('\n');
            if let Some(fix) = &check.fix {
                out.push_str("        Fix: ");
                out.push_str(fix);
                out.push('\n');
            }
        }
    }
    out.push_str(if healthy(sections) {
        "All checks passed.\n"
    } else {
        "Some checks failed. Each fix is listed under its check.\n"
    });
    out
}
