//! `hol-guard browser connect DRIVER --harness HARNESS [--pin VERSION]`:
//! preview the MCP entry that connects a browser driver to an AI tool and
//! print the signed HOL Guard link where the user confirms it. `--pin` names
//! an exact version in place of the one Guard ships with; the preview reads
//! it from the public registry and the link can pin only that version.
//!
//! Like `browser sites allow`, nothing is changed from the terminal: an agent
//! that runs this gets the link to hand to the user, never a connected driver.

use std::io::Write;
use std::path::Path;

use serde_json::{json, Value};

use crate::browser_driver_connect::{self as connect, Environment, Plan};
use crate::browser_driver_pin::{self as pin, Registry};

/// What the command line asks to connect.
pub(crate) struct Request<'a> {
    pub(crate) driver: &'a str,
    pub(crate) harness: &'a str,
    /// An exact version to pin instead of the one Guard ships with.
    pub(crate) pin: Option<&'a str>,
}

/// Run the command; the process exit code.
pub(crate) fn run(
    guard_home: Option<&str>,
    request: &Request<'_>,
    as_json: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let sources: (Option<Environment>, Registry<'_>) =
        (Environment::current(), &pin::registry_document);
    run_in(guard_home, request, as_json, sources, out, err)
}

/// [`run`] with the settings files read from the environment and the
/// package documents read from the registry function in `sources`.
pub(crate) fn run_in(
    guard_home: Option<&str>,
    request: &Request<'_>,
    as_json: bool,
    sources: (Option<Environment>, Registry<'_>),
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let (environment, registry) = sources;
    let fail = |code: &str, message: &str, out: &mut dyn Write, err: &mut dyn Write| {
        if as_json {
            let error = json!({"code": code, "message": message});
            let _ = writeln!(out, "{}", json!({"ok": false, "error": error}));
        } else {
            let _ = writeln!(err, "{code}: {message}");
        }
        2
    };
    let Some(guard_home) = guard_home else {
        return fail("guard_home_invalid", "Guard home is not set.", out, err);
    };
    let Some(environment) = environment else {
        return fail(
            "home_unavailable",
            "The home folder is not known.",
            out,
            err,
        );
    };
    let planned = pin::requested(request.driver, request.pin, registry)
        .and_then(|pin| connect::plan_pinned(request.driver, request.harness, &environment, pin));
    let plan = match planned {
        Ok(plan) => plan,
        Err(failure) => return fail(failure.code, &failure.message, out, err),
    };
    // Any version named on the command line stays in the link, the shipped
    // one too: naming it is what moves an entry Guard pinned elsewhere back.
    let pinned = request.pin.map(|_| plan.pin.version.as_str());
    let home = Path::new(guard_home);
    let records_only = plan.records_only(home);
    let link = if plan.writes() || records_only {
        Some(connect::pinned_connect_link(
            home,
            plan.driver,
            plan.harness,
            pinned,
        ))
    } else {
        None
    };
    let gap = match &link {
        Some(Err(gap)) => Some((gap.code(), gap.message(home))),
        _ => None,
    };
    let url = link.as_ref().and_then(|link| link.as_ref().ok());
    if as_json {
        let mut answer = plan.to_json();
        answer["ok"] = json!(true);
        answer["confirm_url"] = json!(url);
        answer["confirm_link_error"] = match &gap {
            Some((code, message)) => json!({"code": code, "message": message}),
            None => Value::Null,
        };
        answer["written"] = json!(false);
        answer["records_only"] = json!(records_only);
        answer["unrecorded_version"] = json!(plan.unrecorded_version(home));
        answer["unrecorded_note"] = json!(plan.unrecorded_note(home));
        let _ = writeln!(out, "{answer}");
        return 0;
    }
    let reason = gap.as_ref().map(|(_, message)| message.as_str());
    let _ = out.write_all(render(&plan, url.map(String::as_str), reason).as_bytes());
    if let Some(note) = plan.unrecorded_note(home) {
        let _ = writeln!(out, "\n{note}");
    }
    0
}

/// The preview and the link, as an agent relays them to the user.
/// `reason` says why `link` is missing, when it is.
pub(crate) fn render(plan: &Plan, link: Option<&str>, reason: Option<&str>) -> String {
    let driver = plan.driver.label;
    let harness = connect::harness_label(plan.harness).unwrap_or(plan.harness);
    let restart = connect::restart_note(plan.harness);
    match plan.server.action {
        // A link or a link failure here means the pinned version is not
        // recorded yet, so the AI tool's launch of it is still reviewed.
        "already_connected" if link.is_some() || reason.is_some() => {
            let confirm = match link {
                Some(link) => format!(
                    "Nothing was written. Give the user this link to confirm recording it in \
                     HOL Guard:\n\n  {link}\n"
                ),
                None => format!(
                    "No confirmation link could be made. {}\n",
                    reason.unwrap_or("HOL Guard did not answer.")
                ),
            };
            format!(
                "{driver} is already connected to {harness} as {}, but Guard has not recorded \
                 version {}, so starting it is still reviewed.\n\n{}{confirm}\n{restart}\n",
                plan.server.connected_as.join(", "),
                plan.pin.version,
                floating_note(plan),
            )
        }
        "already_connected" if !plan.floating.is_empty() => format!(
            "{driver} is already connected to {harness} as {}.\n{}\nSettings file: {}\n{restart}\n",
            plan.server.connected_as.join(", "),
            plan.floating_note(),
            plan.path.display(),
        ),
        "already_connected" => format!(
            "{driver} is already connected to {harness} as {}.\n{restart}\n",
            plan.server.connected_as.join(", ")
        ),
        "create_file" | "add" | "repin" => {
            let entry = serde_json::to_string_pretty(&plan.server.entry)
                .unwrap_or_else(|_| Value::Null.to_string());
            let confirm = match link {
                Some(link) => format!(
                    "Nothing was written. Give the user this link to review and confirm the change \
                     in HOL Guard:\n\n  {link}\n"
                ),
                None => format!(
                    "Nothing was written, and no confirmation link could be made. {}\n{}\n",
                    reason.unwrap_or("HOL Guard did not answer."),
                    fallback(plan)
                ),
            };
            let (entry, profile) = match &plan.pinned_entry {
                Some(pinned) => (pinned.words(), "Guard changes nothing else in it.\n\n"),
                None => (entry, isolated_note(plan)),
            };
            let heading = if plan.server.action == "repin" {
                format!(
                    "Change {driver} in {harness} to version {}",
                    plan.pin.version
                )
            } else {
                format!("Connect {driver} to {harness}")
            };
            let others = floating_note(plan);
            format!(
                "{heading}\n\nSettings file: {}\nServer {}:\n{entry}\n\n{profile}{others}{confirm}\n{restart}\n",
                plan.path.display(),
                plan.entry_name(),
            )
        }
        _ => format!(
            "Guard cannot add {driver} to {harness} automatically: {}\nSettings file: {}\n",
            plan.server
                .problem
                .as_deref()
                .unwrap_or("the settings file cannot be edited safely."),
            plan.path.display()
        ),
    }
}

/// The entries left starting the driver without an exact version.
fn floating_note(plan: &Plan) -> String {
    if plan.floating.is_empty() {
        return String::new();
    }
    format!(
        "Guard does not change {}, which also starts this driver.\n{}\n\n",
        plan.floating.join(", "),
        plan.floating_note()
    )
}

/// What the entry's browser can see, so nobody assumes it shares their tabs.
fn isolated_note(plan: &Plan) -> &'static str {
    if plan.driver.isolated() {
        "The entry Guard adds starts its own browser with an empty, temporary profile \
         (--isolated). The agent does not see your signed-in Chrome tabs, cookies or saved \
         logins. Guard does not change browser entries already in the settings file, so check \
         any of them for a persistent profile such as --user-data-dir.\n\n"
    } else {
        ""
    }
}

/// Where the person can finish without this link. The dashboard's Browser
/// area connects Playwright MCP only, so other drivers rerun the command.
fn fallback(plan: &Plan) -> &'static str {
    if plan.driver.id == "browser.playwright-mcp" {
        "Once a link is made, the person confirms the change on that page. Playwright MCP can \
         also be connected from Connect a driver under Browser sessions in the HOL Guard \
         dashboard's Browser area."
    } else {
        "Once HOL Guard is running, run this command again for the link; the person confirms \
         the change on that page."
    }
}
