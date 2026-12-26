//! `hol-guard browser`: explain a browser tool call, report a review that should not have asked,
//! say why a stored browser review asked (`why`), and the `status`, `sites`, `grants`,
//! `stop`, `state` and `forget-device` commands of `browser-state`, and `secret`. `why` reads one stored approval read-only, like `report-prompt`.
//!
//! The Python CLI finds this runtime, resolves the Guard home and hands every word here. `explain`
//! and `report-prompt` run in this process: `explain` projects the call through the named shipped
//! driver profile and evaluates it under the default policy, `report-prompt` reads one stored
//! approval and prints an anonymized case skeleton. Neither writes anything or reads a saved
//! approval, grant or setting as a decision. `status`, `sites`, `grants`,
//! `stop`, `state` and `forget-device` go to `browser-state`.

use std::io::Write;

use serde_json::{json, Map, Value};

use crate::{
    browser_connect_cli, browser_doctor, browser_explain_command, browser_relay_cli,
    browser_report_prompt_command, browser_secrets_cli, browser_state_cli, browser_why_command,
};

#[path = "browser_cli_args.rs"]
mod args;
#[cfg(test)]
#[path = "browser_cli_connect_tests.rs"]
mod connect_tests;
#[path = "browser_cli_render.rs"]
mod render;
#[cfg(test)]
#[path = "browser_cli_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "browser_cli_card_tests.rs"]
mod card_tests;

use args::{Action, Parsed};

pub(crate) const COMMAND: &str = "browser";

/// The words that belong to `browser-state`.
const STATE_COMMANDS: [&str; 8] = [
    "status",
    "asks",
    "sites",
    "grants",
    "stop",
    "state",
    "forget-device",
    "weekly-note",
];

/// A refusal shown as `code: message`, or as the JSON error object.
#[derive(Debug, PartialEq)]
struct Failure {
    code: String,
    message: String,
}

fn failure(code: &str, message: &str) -> Failure {
    Failure {
        code: code.to_owned(),
        message: message.to_owned(),
    }
}

/// Run `browser` with the arguments after it; the process exit code.
pub(crate) fn run(argv: &[String]) -> i32 {
    if state_command(argv) {
        return browser_state_cli::run(argv);
    }
    if browser_secrets_cli::is_secret(argv) {
        return browser_secrets_cli::run(argv);
    }
    if browser_relay_cli::is_relay(argv) {
        return browser_relay_cli::run(argv);
    }
    let stdout = std::io::stdout();
    let stderr = std::io::stderr();
    let mut out = stdout.lock();
    let mut err = stderr.lock();
    let code = execute(argv, &mut out, &mut err);
    // An answer that never reached its reader is not a success.
    match out.flush() {
        Ok(()) => code,
        Err(_) => 2,
    }
}

/// Whether the first word after any `--guard-home FOLDER` names a `browser-state` command.
fn state_command(argv: &[String]) -> bool {
    let mut words = argv.iter();
    while let Some(word) = words.next() {
        // `browser-state` reads these flags anywhere, so skip them to find the command word.
        if word == "--guard-home" {
            words.next();
        } else if !(word.starts_with("--guard-home=")
            || matches!(word.as_str(), "--json" | "--yes" | "--forget"))
        {
            return STATE_COMMANDS.contains(&word.as_str());
        }
    }
    false
}

fn execute(argv: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let command = match args::parse(argv) {
        Ok(Parsed::Help(text)) => {
            let _ = out.write_all(text.as_bytes());
            return 0;
        }
        Ok(Parsed::Run(command)) => command,
        Err((usage, message)) => {
            let _ = writeln!(err, "{usage}");
            let _ = writeln!(err, "hol-guard browser: error: {message}");
            return 2;
        }
    };
    if let Action::Connect {
        driver,
        harness,
        pin,
    } = &command.action
    {
        let home = command.guard_home.as_deref();
        let request = browser_connect_cli::Request {
            driver,
            harness,
            pin: pin.as_deref(),
        };
        return browser_connect_cli::run(home, &request, command.json, out, err);
    }
    if let Action::Doctor { harness } = &command.action {
        return doctor(
            command.guard_home.as_deref(),
            harness.as_deref(),
            command.json,
            out,
            err,
        );
    }
    let result = match &command.action {
        Action::Explain {
            driver,
            tool,
            arguments,
            card,
        } => explain(driver, tool, arguments, *card),
        Action::ReportPrompt { request_id } => {
            report_prompt(command.guard_home.as_deref(), request_id)
        }
        Action::Why { request_id } => why(command.guard_home.as_deref(), request_id),
        Action::Connect { .. } | Action::Doctor { .. } => return 2,
    };
    match result {
        Ok(answer) if command.json => {
            let _ = writeln!(out, "{}", Value::Object(answer));
            0
        }
        Ok(answer) => {
            let text = match command.action {
                Action::Explain { card: true, .. } => render::card(&answer),
                Action::Explain { .. } => render::explained(&answer),
                Action::Why { .. } => render::why(&answer),
                Action::ReportPrompt { .. } | Action::Connect { .. } | Action::Doctor { .. } => {
                    render::report(&answer)
                }
            };
            let _ = out.write_all(text.as_bytes());
            0
        }
        Err(refusal) => fail(&refusal, command.json, out, err),
    }
}

/// `doctor`: the checks for each connected driver; 1 when any failed.
fn doctor(
    guard_home: Option<&str>,
    harness: Option<&str>,
    json: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    if let Some(harness) = harness {
        if !crate::browser_driver_connect::HARNESSES
            .iter()
            .any(|(slug, _)| *slug == harness)
        {
            let refusal = failure("harness_unknown", "Name claude-code, codex or cursor.");
            return fail(&refusal, json, out, err);
        }
    }
    let Some(environment) = crate::browser_driver_connect::Environment::current() else {
        let refusal = failure("home_unavailable", "The home folder could not be found.");
        return fail(&refusal, json, out, err);
    };
    let procs = crate::browser_driver_running::processes();
    let approval_center = guard_home.is_some_and(|home| {
        crate::daemon_policy_authority::approval_center_daemon_url(std::path::Path::new(home))
            .is_some()
    });
    let probe = browser_doctor::Probe {
        environment: &environment,
        procs: &procs,
        approval_center,
    };
    let sections = browser_doctor::diagnose(&probe, harness);
    let healthy = browser_doctor::healthy(&sections);
    let routes = guard_home
        .map(|home| crate::browser_route_status::now(&environment, std::path::Path::new(home)))
        .map(|mut status| {
            // Asked about one AI tool, the answer sums up that one only.
            status
                .routes
                .retain(|route| harness.is_none_or(|harness| route.harness == harness));
            status
        });
    if json {
        let rows: Vec<Value> = sections
            .iter()
            .map(browser_doctor::Section::to_json)
            .collect();
        let _ = writeln!(
            out,
            "{}",
            json!({
                "ok": healthy,
                "sections": rows,
                "protection": routes.map(|routes| routes.to_json()),
            })
        );
    } else {
        if let Some(routes) = routes {
            let _ = writeln!(out, "{}", crate::browser_route_status::render(&routes));
        }
        let _ = out.write_all(browser_doctor::render(&sections).as_bytes());
    }
    i32::from(!healthy)
}

fn fail(refusal: &Failure, json: bool, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    if json {
        let error = json!({"code": refusal.code, "message": refusal.message});
        let _ = writeln!(out, "{}", json!({"ok": false, "error": error}));
    } else {
        let _ = writeln!(err, "{}: {}", refusal.code, refusal.message);
    }
    2
}

/// The longest `--args` value read, in bytes.
const MAX_ARGUMENTS_BYTES: usize = 64 * 1024;

fn explain(driver: &str, tool: &str, raw: &str, card: bool) -> Result<Map<String, Value>, Failure> {
    if raw.len() > MAX_ARGUMENTS_BYTES {
        return Err(failure("arguments_invalid", "--args is too long."));
    }
    let Ok(Value::Object(arguments)) = serde_json::from_str::<Value>(raw) else {
        return Err(failure(
            "arguments_invalid",
            "--args must be a JSON object.",
        ));
    };
    let request =
        json!({"driver": driver.trim(), "tool": tool.trim(), "arguments": arguments, "card": card});
    let reply = browser_explain_command::run_command(request.to_string().as_bytes());
    answer(reply, "browser_explain", "The call could not be explained.")
}

fn report_prompt(
    guard_home: Option<&str>,
    request_id: &str,
) -> Result<Map<String, Value>, Failure> {
    let Some(guard_home) = guard_home else {
        return Err(failure("guard_home_invalid", "Guard home is not set."));
    };
    let request = json!({"guard_home": guard_home, "request_id": request_id.trim()});
    let reply = browser_report_prompt_command::run_command(request.to_string().as_bytes());
    answer(
        reply,
        "browser_report_prompt",
        "The approval could not be reported.",
    )
}

fn why(guard_home: Option<&str>, request_id: &str) -> Result<Map<String, Value>, Failure> {
    let Some(guard_home) = guard_home else {
        return Err(failure("guard_home_invalid", "Guard home is not set."));
    };
    let request = json!({"guard_home": guard_home, "request_id": request_id.trim()});
    let reply = browser_why_command::run_command(request.to_string().as_bytes());
    answer(
        reply,
        "browser_why",
        "The browser review could not be explained.",
    )
}

/// The native answer without its `ok` field, or its refusal. A refusal that lists the shipped
/// driver profiles names them, so the person can pick one.
fn answer(reply: Value, code: &str, message: &str) -> Result<Map<String, Value>, Failure> {
    let Value::Object(mut reply) = reply else {
        return Err(failure(
            code,
            "The native runtime returned an invalid answer.",
        ));
    };
    if reply.remove("ok") == Some(Value::Bool(true)) {
        return Ok(reply);
    }
    let error = reply.get("error").and_then(Value::as_object);
    let text = |key: &str| {
        error
            .and_then(|error| error.get(key))
            .and_then(Value::as_str)
            .filter(|text| !text.is_empty())
    };
    let mut refusal = failure(
        text("code").unwrap_or(code),
        text("message").unwrap_or(message),
    );
    if let Some(Value::Array(drivers)) = reply.get("drivers") {
        if !drivers.is_empty() {
            let names: Vec<String> = drivers
                .iter()
                .map(|item| render::show(Some(item)))
                .collect();
            refusal.message = format!(
                "{} Shipped profiles: {}.",
                refusal.message,
                names.join(", ")
            );
        }
    }
    Err(refusal)
}
