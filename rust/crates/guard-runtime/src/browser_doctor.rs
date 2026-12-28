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

use serde_json::{json, Value};

use crate::browser_driver_connect::{
    driver as driver_by_id, harness_label, plan, Driver, Environment, Plan, DRIVERS, HARNESSES,
};
use crate::browser_driver_running::{stale, Proc};

#[path = "browser_doctor_hooks.rs"]
pub(crate) mod hooks;

#[cfg(test)]
#[path = "browser_doctor_tests.rs"]
mod tests;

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

fn settings_fix(harness: &str) -> String {
    format!(
        "Fix or restore the {} settings file, then run this again.",
        label(harness)
    )
}

/// What pins an entry: one command where Guard can change it, otherwise the
/// edit. Connecting again without a version keeps an entry the person wrote.
fn pin_fix(plan: &Plan, entries: &str) -> String {
    if plan.pin_command().is_some() {
        return plan.floating_note();
    }
    format!(
        "In {}, change {entries} to run `npx {}`, then connect again so Guard records that version.",
        plan.path.display(),
        plan.driver.args_for(plan.driver.version()).join(" ")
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
                    checks.push(hooks::check(
                        probe.environment,
                        harness,
                        driver,
                        &plan.server.connected_as,
                    ));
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
                        format!(
                            "Rename or remove that entry. {}",
                            connect_fix(driver, harness)
                        ),
                    )];
                    sections.push(Section {
                        driver: Some(driver),
                        harness: Some(harness),
                        checks,
                    });
                }
                Ok(plan) if plan.server.action == "unreadable" => {
                    found = true;
                    let problem = plan.server.problem.clone().unwrap_or_default();
                    let text = format!(
                        "Guard cannot read the servers in {}. {problem}",
                        plan.path.display()
                    );
                    sections.push(Section {
                        driver: Some(driver),
                        harness: Some(harness),
                        checks: vec![fail(
                            "entry",
                            text.trim_end().to_owned(),
                            settings_fix(harness),
                        )],
                    });
                }
                Ok(_) => {}
                Err(failure) => {
                    found = true;
                    let checks = vec![fail(
                        "entry",
                        failure.message.clone(),
                        settings_fix(harness),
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
    let unversioned = plan.unversioned().join(", ");
    checks.push(if !plan.floating.is_empty() {
        let floating = plan.floating.join(", ");
        fail(
            "pinned",
            format!(
                "{floating} starts {} at a version that can change between launches.",
                driver.package()
            ),
            pin_fix(plan, &floating),
        )
    } else if !unversioned.is_empty() {
        fail(
            "pinned",
            format!(
                "{unversioned} does not start {} at an exact version, so Guard cannot check which version runs.",
                driver.package()
            ),
            pin_fix(plan, &unversioned),
        )
    } else {
        let versions = plan.pinned_launches().join(", ");
        pass(
            "pinned",
            format!("The entry pins {}@{versions}.", driver.package()),
        )
    });
    if driver.isolated() {
        checks.push(if plan.isolated_launch() {
            pass("profile", "The driver uses its own temporary browser profile (--isolated).".to_owned())
        } else {
            fail("profile", "The entry runs the driver without --isolated, so it can use your everyday browser profile.".to_owned(), isolated_fix(plan))
        });
    }
    checks
}

/// How to give the driver its own browser profile. `npm exec` reads the options after the package
/// itself, up to a `--`.
fn isolated_fix(plan: &Plan) -> String {
    let path = plan.path.display();
    if plan.npm_keeps_options() {
        format!("Add `-- --isolated` after the package in the entry in {path}. npm keeps an option without the `--` for itself.")
    } else {
        format!("Add --isolated after the package in the entry in {path}, and remove any option that turns it off.")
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
