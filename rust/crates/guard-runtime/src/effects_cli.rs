//! `hol-guard effects`: what sandboxed sessions reached outside the box, from
//! the egress broker's audit log (GSB-T153, GSB-T154, GSB-T156).
//!
//! `summary` counts each session's connections. `verify` checks the chain
//! that ties every record to the one before it. `export` prints one JSON
//! line per record for an organization's log sink, with sessions and named
//! hosts reduced to digests. `suggest` proposes rules and pins from what
//! keeps repeating, and changes nothing (GSB-T163). `policy` shows the
//! stored effect policy (GSB-T165). Nothing here prints a path, a command or
//! a request.

use std::io::Write;
use std::path::PathBuf;

use serde_json::Value;

use crate::{effects_policy, effects_report, effects_suggest};

pub(crate) const COMMAND: &str = "effects";

const USAGE: &str = "usage: hol-guard effects {summary,verify,export,suggest,policy} [-h] \
[--guard-home GUARD_HOME] [--session ID] [--json]";

const HELP: &str = "\n\nShow what sandboxed sessions reached outside the sandbox.\n\
Guard keeps one record for each connection a sandboxed command makes, in two \
logs of 4 MiB each; the oldest records go first.\n\n\
actions:\n\
  summary   count each session's connections, refusals, held changes and \
the files its contained calls changed, by class\n\
  verify    check that no record was edited, removed or reordered\n\
  export    print one JSON line per record for an organization's log sink\n\
  suggest   propose rules and pins from what repeats across sessions; \
changes nothing\n\
  policy    show the stored effect policy and what it does to each class\n\n\
options:\n\
  --guard-home DIR   Guard home that holds the log\n\
  --session ID       summarize only this session\n\
  --json             print the result as JSON\n";

#[derive(Debug, PartialEq, Eq)]
enum Action {
    Summary,
    Verify,
    Export,
    Suggest,
    Policy,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Options {
    action: Option<Action>,
    guard_home: Option<PathBuf>,
    session: Option<String>,
    json: bool,
    help: bool,
}

/// Run `effects` with the arguments after it; the process exit code.
pub(crate) fn run(argv: &[String]) -> i32 {
    let stdout = std::io::stdout();
    let stderr = std::io::stderr();
    let (mut out, mut err) = (stdout.lock(), stderr.lock());
    let code = match parse(argv) {
        Ok(options) if options.help => {
            let _ = out.write_all(format!("{USAGE}{HELP}").as_bytes());
            0
        }
        Ok(options) => execute(&options, &mut out),
        Err(message) => {
            let _ = writeln!(err, "{USAGE}");
            let _ = writeln!(err, "hol-guard effects: error: {message}");
            2
        }
    };
    let _ = out.flush();
    code
}

fn parse(argv: &[String]) -> Result<Options, String> {
    let mut options = Options::default();
    let mut items = argv.iter();
    while let Some(item) = items.next() {
        let (name, inline) = match item.split_once('=') {
            Some((name, value)) if name.starts_with("--") => (name, Some(value.to_owned())),
            _ => (item.as_str(), None),
        };
        let mut value = |label: &str| -> Result<String, String> {
            match inline.clone().or_else(|| items.next().cloned()) {
                Some(value) if !value.is_empty() && !value.starts_with("--") => Ok(value),
                _ => Err(format!("argument {label}: expected one argument")),
            }
        };
        let action = match name {
            "-h" | "--help" => {
                options.help = true;
                continue;
            }
            "--json" => {
                options.json = true;
                continue;
            }
            "--guard-home" => {
                options.guard_home = Some(PathBuf::from(value(name)?));
                continue;
            }
            "--session" => {
                options.session = Some(value(name)?);
                continue;
            }
            "summary" => Action::Summary,
            "verify" => Action::Verify,
            "export" => Action::Export,
            "suggest" => Action::Suggest,
            "policy" => Action::Policy,
            _ => return Err("unrecognized arguments".into()),
        };
        if options.action.replace(action).is_some() {
            return Err("choose one action".into());
        }
    }
    if options.help {
        return Ok(options);
    }
    match options.action {
        None => return Err("choose an action: summary, verify, export, suggest or policy".into()),
        Some(Action::Summary) => {}
        Some(_) if options.session.is_some() => return Err("only summary takes --session".into()),
        Some(_) => {}
    }
    if options.guard_home.is_none() {
        return Err("--guard-home is required".into());
    }
    Ok(options)
}

fn execute(options: &Options, out: &mut dyn Write) -> i32 {
    let (Some(home), Some(action)) = (options.guard_home.as_deref(), options.action.as_ref())
    else {
        return 2;
    };
    let (report, code) = match action {
        Action::Summary => (effects_report::summary(home, options.session.as_deref()), 0),
        Action::Verify => {
            let (report, held) = effects_report::verify(home);
            (report, if held { 0 } else { 1 })
        }
        Action::Suggest => {
            let report = effects_suggest::suggest(home);
            let _ = if options.json {
                writeln!(out, "{report}")
            } else {
                out.write_all(effects_suggest::render(&report).as_bytes())
            };
            return 0;
        }
        Action::Policy => {
            let view = effects_policy::view(home);
            let _ = if options.json {
                writeln!(out, "{view}")
            } else {
                out.write_all(effects_policy::render(&view).as_bytes())
            };
            return 0;
        }
        Action::Export => {
            for line in effects_report::export(home) {
                let _ = writeln!(out, "{line}");
            }
            return 0;
        }
    };
    let _ = if options.json {
        writeln!(out, "{report}")
    } else {
        out.write_all(render(&report).as_bytes())
    };
    code
}

fn counts(value: &Value) -> String {
    let Some(map) = value.as_object().filter(|map| !map.is_empty()) else {
        return "none".to_owned();
    };
    map.iter()
        .map(|(name, count)| format!("{name} {}", count.as_u64().unwrap_or(0)))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Paths by class, each split into created and replaced or removed.
fn classes(paths: &Value) -> String {
    let Some(map) = paths.as_object().filter(|map| !map.is_empty()) else {
        return "none".to_owned();
    };
    let number = |split: &Value, name: &str| split.get(name).and_then(Value::as_u64).unwrap_or(0);
    map.iter()
        .map(|(name, split)| {
            format!(
                "{name} {} created, {} replaced or removed",
                number(split, "created"),
                number(split, "replaced")
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn unsettled(indent: &str, count: u64) -> String {
    if count == 0 {
        return String::new();
    }
    format!(
        "{indent}unsettled: {count} paths kept before a run, not yet narrowed to what it changed\n"
    )
}

/// The lines naming what a session's contained calls changed on disk: the
/// session's totals, then each listed call.
fn changes(changes: &Value) -> String {
    let calls = changes.get("calls").and_then(Value::as_u64).unwrap_or(0);
    if calls == 0 {
        return "  changed: nothing journaled\n".to_owned();
    }
    let number = |value: &Value, name: &str| value.get(name).and_then(Value::as_u64).unwrap_or(0);
    let mut text = format!(
        "  changed in {calls} contained call{}: {}\n",
        if calls == 1 { "" } else { "s" },
        classes(&changes["paths"]),
    );
    text.push_str(&unsettled("  ", number(changes, "unsettled")));
    let listed = changes.get("listed").and_then(Value::as_array);
    for (index, call) in listed.into_iter().flatten().enumerate() {
        text.push_str(&format!(
            "    call {}: {}\n",
            index + 1,
            classes(&call["paths"])
        ));
        text.push_str(&unsettled("      ", number(call, "unsettled")));
    }
    let unlisted = number(changes, "unlisted");
    if unlisted > 0 {
        text.push_str(&format!("    {unlisted} more calls not listed\n"));
    }
    text
}

fn render(report: &Value) -> String {
    if let Some(sessions) = report.get("sessions").and_then(Value::as_array) {
        let lost = report.get("logs_lost").and_then(Value::as_u64).unwrap_or(0);
        let mut text = if lost > 0 {
            format!("The effect log was removed, replaced or cut {lost} time(s); earlier records are missing.\n")
        } else {
            String::new()
        };
        if sessions.is_empty() {
            text.push_str(
                "No sandboxed session has reached outside the sandbox or changed a file.\n",
            );
            return text;
        }
        for session in sessions {
            let id = session.get("session").and_then(Value::as_str).unwrap_or("");
            let journal = session.get("journal").and_then(Value::as_str);
            let number = |name: &str| session.get(name).and_then(Value::as_u64).unwrap_or(0);
            let name = match (id.is_empty(), journal) {
                (false, _) => id.to_owned(),
                (true, Some(journal)) => format!("(journal {journal})"),
                (true, None) => "(unidentified)".to_owned(),
            };
            text.push_str(&format!(
                "session {name}\n  reached: {}\n  refused: {}\n  held: {}\n  hosts: {}\n  {} bytes sent, {} received\n",
                counts(&session["crossings"]),
                counts(&session["refusals"]),
                counts(&session["effects"]),
                counts(&session["hosts"]),
                number("sent"),
                number("received"),
            ));
            text.push_str(&changes(&session["changes"]));
        }
        return text;
    }
    let records = report.get("records").and_then(Value::as_u64).unwrap_or(0);
    match report.get("broken") {
        Some(broken) if !broken.is_null() => format!(
            "The effect log is broken at {} line {} ({}); {records} records before it held.\n",
            broken.get("file").and_then(Value::as_str).unwrap_or(""),
            broken.get("line").and_then(Value::as_u64).unwrap_or(0),
            broken.get("reason").and_then(Value::as_str).unwrap_or(""),
        ),
        _ => format!("The effect log holds {records} records and its chain is intact.\n"),
    }
}

#[cfg(test)]
#[path = "effects_cli_tests.rs"]
mod tests;
