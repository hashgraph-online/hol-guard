//! `hol-guard browser connect DRIVER --harness HARNESS`: preview the MCP entry
//! that connects a browser driver to an AI tool and print the signed HOL Guard
//! link where the user confirms it.
//!
//! Like `browser sites allow`, nothing is changed from the terminal: an agent
//! that runs this gets the link to hand to the user, never a connected driver.

use std::io::Write;
use std::path::Path;

use serde_json::{json, Value};

use crate::browser_driver_connect::{self as connect, Environment, Plan};

/// Run the command; the process exit code.
pub(crate) fn run(
    guard_home: Option<&str>,
    driver: &str,
    harness: &str,
    as_json: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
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
    let Some(environment) = Environment::current() else {
        return fail(
            "home_unavailable",
            "The home folder is not known.",
            out,
            err,
        );
    };
    let plan = match connect::plan(driver, harness, &environment) {
        Ok(plan) => plan,
        Err(failure) => return fail(failure.code, &failure.message, out, err),
    };
    let link = if plan.writes() {
        connect::connect_link(Path::new(guard_home), plan.driver, plan.harness)
    } else {
        None
    };
    if as_json {
        let mut answer = plan.to_json();
        answer["ok"] = json!(true);
        answer["confirm_url"] = json!(link);
        answer["written"] = json!(false);
        let _ = writeln!(out, "{answer}");
        return 0;
    }
    let _ = out.write_all(render(&plan, link.as_deref()).as_bytes());
    0
}

/// The preview and the link, as an agent relays them to the user.
pub(crate) fn render(plan: &Plan, link: Option<&str>) -> String {
    let driver = plan.driver.label;
    let harness = connect::harness_label(plan.harness).unwrap_or(plan.harness);
    let restart = connect::restart_note(plan.harness);
    match plan.server.action {
        "already_connected" => format!(
            "{driver} is already connected to {harness} as {}.\n{restart}\n",
            plan.server.connected_as.join(", ")
        ),
        "create_file" | "add" => {
            let entry = serde_json::to_string_pretty(&plan.server.entry)
                .unwrap_or_else(|_| Value::Null.to_string());
            let confirm = match link {
                Some(link) => format!(
                    "Nothing was written. Give the user this link to review and confirm the change \
                     in HOL Guard:\n\n  {link}\n"
                ),
                None => "Nothing was written, and no confirmation link could be made. Make sure \
                         HOL Guard is running, then run this command again, or open the Browser \
                         area in the HOL Guard dashboard and connect the driver there.\n"
                    .to_owned(),
            };
            format!(
                "Connect {driver} to {harness}\n\nSettings file: {}\nServer {}:\n{entry}\n\n{confirm}\n{restart}\n",
                plan.path.display(),
                plan.driver.server,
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
