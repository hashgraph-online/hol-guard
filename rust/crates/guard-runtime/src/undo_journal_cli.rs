//! `hol-guard undo`: list what the undo journal kept, and restore it.
//!
//! Every change a contained run makes in the workspace is kept in the undo
//! journal before it lands (`guard_undo_journal`). `undo list` prints the
//! sessions and calls it holds, as counts. `undo restore` puts back one path,
//! every path one call changed, or every path a session changed. A restore
//! first keeps what it replaces, so it can itself be undone.
//!
//! Nothing here prints a path, a file's contents or a command.

use std::io::Write;
use std::path::PathBuf;

use serde_json::{json, Value};

pub(crate) const COMMAND: &str = "undo";

const SCHEMA: &str = "guard-undo-cli.v1";

const USAGE: &str = "usage: hol-guard undo {list,restore} [-h] [--guard-home GUARD_HOME] \
[--call ID | --session ID | --path PATH] [--json]";

const HELP: &str = "\n\nList and restore the changes sandboxed commands made in the workspace.\n\
Guard keeps the earlier state of everything a sandboxed command changes, for 14 days.\n\n\
actions:\n\
  list      print the sessions and calls the journal holds, with counts\n\
  restore   put back the earlier state of what one call, one session or one path changed\n\n\
options:\n\
  --guard-home DIR   Guard home that holds the journal\n\
  --call ID          restore every path this call changed, as it was before the call\n\
  --session ID       restore every path this session changed, as it was before its first change\n\
  --path PATH        restore this path, as it was before its last recorded change\n\
  --json             print the result as JSON\n";

#[derive(Debug, PartialEq, Eq)]
enum Action {
    List,
    Restore(Target),
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Target {
    Call(String),
    Session(String),
    Path(PathBuf),
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Options {
    action: Option<Action>,
    guard_home: Option<PathBuf>,
    json: bool,
    help: bool,
}

/// Run `undo` with the arguments after it; the process exit code.
pub(crate) fn run(argv: &[String]) -> i32 {
    let stdout = std::io::stdout();
    let stderr = std::io::stderr();
    let (mut out, mut err) = (stdout.lock(), stderr.lock());
    let cwd = std::env::current_dir().ok();
    let code = match parse(argv) {
        Ok(options) if options.help => {
            let _ = out.write_all(format!("{USAGE}{HELP}").as_bytes());
            0
        }
        Ok(options) => execute(&options, cwd.as_deref(), &mut out, &mut err),
        Err(message) => {
            let _ = writeln!(err, "{USAGE}");
            let _ = writeln!(err, "hol-guard undo: error: {message}");
            2
        }
    };
    let _ = out.flush();
    code
}

fn parse(argv: &[String]) -> Result<Options, String> {
    let mut options = Options::default();
    let mut verb: Option<&str> = None;
    let mut targets = Vec::new();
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
        match name {
            "-h" | "--help" => options.help = true,
            "--json" => options.json = true,
            "--guard-home" => options.guard_home = Some(PathBuf::from(value(name)?)),
            "--call" => targets.push(Target::Call(value(name)?)),
            "--session" => targets.push(Target::Session(value(name)?)),
            "--path" => targets.push(Target::Path(PathBuf::from(value(name)?))),
            "list" | "restore" if verb.is_none() => verb = Some(name),
            _ => return Err("unrecognized arguments".into()),
        }
    }
    if options.help {
        return Ok(options);
    }
    options.action = Some(match (verb, targets.len()) {
        (Some("list"), 0) => Action::List,
        (Some("list"), _) => return Err("list takes no --call, --session or --path".into()),
        (Some(_), 1) => Action::Restore(targets.remove(0)),
        (Some(_), _) => {
            return Err("restore needs exactly one of --call, --session or --path".into())
        }
        (None, _) => return Err("choose an action: list or restore".into()),
    });
    if options.guard_home.is_none() {
        return Err("--guard-home is required".into());
    }
    Ok(options)
}

fn execute(
    options: &Options,
    cwd: Option<&std::path::Path>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let (Some(home), Some(action)) = (options.guard_home.as_deref(), options.action.as_ref())
    else {
        return 2;
    };
    let result = match action {
        Action::List => journal::list(home, None),
        Action::Restore(target) => journal::restore(home, target, cwd),
    };
    match result {
        Ok(report) => {
            let _ = if options.json {
                writeln!(out, "{report}")
            } else {
                out.write_all(render(&report).as_bytes())
            };
            0
        }
        Err(code) => {
            let _ = if options.json {
                writeln!(
                    out,
                    "{}",
                    json!({"schema": SCHEMA, "status": "error", "code": code})
                )
            } else {
                writeln!(err, "hol-guard undo: {}", message(code))
            };
            1
        }
    }
}

fn message(code: &str) -> &'static str {
    match code {
        "undo_not_found" => "the journal holds no record of that call, session or path",
        "undo_path_relative" => "the path could not be resolved",
        "undo_workspace_required" => "run the restore in the workspace folder the command changed",
        "undo_path_unsupported" => "restoring one path is not available on this platform",
        "undo_not_restored" => "the workspace could not be read, so nothing was restored",
        "undo_partly_restored" => {
            "the restore stopped early; `hol-guard undo list` shows what it changed"
        }
        "undo_unsupported_platform" => "the undo journal is not available on this platform",
        _ => "the undo journal could not be read or written",
    }
}

fn render(report: &Value) -> String {
    let count = |name: &str| report.get(name).and_then(Value::as_u64).unwrap_or_default();
    if let Some(sessions) = report.get("sessions").and_then(Value::as_array) {
        if sessions.is_empty() {
            return "The undo journal is empty.\n".to_owned();
        }
        let mut text = String::new();
        for session in sessions {
            let field = |name: &str| session.get(name).and_then(Value::as_str).unwrap_or("");
            text.push_str(&format!("session {}\n", field("session")));
            for call in session
                .get("calls")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let text_of = |name: &str| call.get(name).and_then(Value::as_str).unwrap_or("");
                let number = |name: &str| call.get(name).and_then(Value::as_u64).unwrap_or(0);
                text.push_str(&format!(
                    "  call {}  {}  {} paths  {} bytes\n",
                    text_of("call"),
                    text_of("origin"),
                    number("paths"),
                    number("bytes"),
                ));
            }
        }
        return text;
    }
    let mut text = format!(
        "Restored {} paths ({} skipped).\n",
        count("restored"),
        count("skipped")
    );
    if let Some(undo) = report.get("undo").and_then(Value::as_str) {
        text.push_str(&format!(
            "To undo this restore: hol-guard undo restore --call {undo}\n"
        ));
    }
    text
}

#[cfg(unix)]
pub(crate) mod journal {
    use std::path::Path;

    use guard_undo_journal::locate::path_selection;
    use guard_undo_journal::record::Origin;
    use guard_undo_journal::restore::{restore as restore_selection, Selection};
    use guard_undo_journal::store::Journal;
    use guard_undo_journal::Budget;
    use serde_json::{json, Value};

    use super::{Target, SCHEMA};

    const FAILED: &str = "undo_journal_unavailable";

    /// How much of the journal a listing answers: `None` answers all of it.
    /// A bound keeps the newest sessions and, in each, the newest calls; each
    /// session still reports its totals over every call it holds, so a
    /// shortened list never hides a session restore.
    pub(crate) type Bound = Option<(usize, usize)>;

    pub(crate) fn list(home: &Path, bound: Bound) -> Result<Value, &'static str> {
        let journal = Journal::open(home).map_err(|_| FAILED)?;
        let mut sessions = journal.sessions().map_err(|_| FAILED)?;
        for session in &mut sessions {
            // Newest first. Ids lead with a sortable time finer than
            // `created_at`, so they break ties within a second.
            session
                .calls
                .sort_by(|a, b| (b.created_at, &b.call).cmp(&(a.created_at, &a.call)));
        }
        sessions.retain(|session| !session.calls.is_empty());
        sessions.sort_by(|a, b| {
            let newest = |session: &guard_undo_journal::store::Session| {
                (session.calls[0].created_at, session.calls[0].call.clone())
            };
            newest(b).cmp(&newest(a))
        });
        let (max_sessions, max_calls) = bound.unwrap_or((usize::MAX, usize::MAX));
        let sessions: Vec<Value> = sessions
            .iter()
            .take(max_sessions)
            .map(|session| {
                let runs = session
                    .calls
                    .iter()
                    .filter(|record| record.origin == Origin::Run);
                // Restoring one record of a group restores all of it, so a
                // confirmation counts the group's paths, not the record's.
                let mut grouped: std::collections::HashMap<&str, usize> =
                    std::collections::HashMap::new();
                for record in &session.calls {
                    if let Some(group) = &record.group {
                        *grouped.entry(group.as_str()).or_default() += record.entries.len();
                    }
                }
                let calls: Vec<Value> = session
                    .calls
                    .iter()
                    .take(max_calls)
                    .map(|record| {
                        let restore_paths = record
                            .group
                            .as_deref()
                            .and_then(|group| grouped.get(group).copied())
                            .unwrap_or(record.entries.len());
                        json!({
                            "call": record.call,
                            "created_at": record.created_at,
                            "origin": match record.origin {
                                Origin::Run => "run",
                                Origin::Restore => "restore",
                            },
                            "paths": record.entries.len(),
                            "restore_paths": restore_paths,
                            "bytes": record.total_bytes(),
                        })
                    })
                    .collect();
                json!({
                    "session": session.digest,
                    "started_at": session.calls.iter().map(|record| record.created_at).min(),
                    "call_count": session.calls.len(),
                    "run_paths": runs.clone().map(|record| record.entries.len()).sum::<usize>(),
                    "run_bytes": runs.map(|record| record.total_bytes()).sum::<u64>(),
                    "calls": calls,
                })
            })
            .collect();
        Ok(json!({"schema": SCHEMA, "status": "ok", "sessions": sessions}))
    }

    pub(crate) fn restore(
        home: &Path,
        target: &Target,
        cwd: Option<&Path>,
    ) -> Result<Value, &'static str> {
        let journal = Journal::open(home).map_err(|_| FAILED)?;
        let selection = match target {
            Target::Call(call) => Selection::Call(call.clone()),
            Target::Session(digest) => Selection::Session(digest.clone()),
            Target::Path(path) => {
                let absolute = match (path.is_absolute(), cwd) {
                    (true, _) => path.clone(),
                    (false, Some(cwd)) => cwd.join(path),
                    (false, None) => return Err("undo_path_relative"),
                };
                path_selection(&journal, &absolute)
                    .map_err(|_| FAILED)?
                    .ok_or("undo_not_found")?
            }
        };
        let known = match &selection {
            Selection::Call(call) => journal.find_call(call).map_err(|_| FAILED)?.is_some(),
            Selection::Session(digest) => journal
                .sessions()
                .map_err(|_| FAILED)?
                .iter()
                .any(|session| &session.digest == digest),
            Selection::Path { .. } => true,
        };
        if !known {
            return Err("undo_not_found");
        }
        let restored =
            restore_selection(&journal, &selection, Budget::default()).map_err(|_| FAILED)?;
        Ok(json!({
            "schema": SCHEMA,
            "status": "ok",
            "restored": restored.paths,
            "skipped": restored.skipped,
            "undo": restored.undo,
        }))
    }
}

#[cfg(windows)]
#[path = "undo_journal_windows.rs"]
pub(crate) mod journal;

#[cfg(not(any(unix, windows)))]
pub(crate) mod journal {
    use std::path::Path;

    use serde_json::Value;

    use super::Target;

    pub(crate) type Bound = Option<(usize, usize)>;

    pub(crate) fn list(_home: &Path, _bound: Bound) -> Result<Value, &'static str> {
        Err("undo_unsupported_platform")
    }

    pub(crate) fn restore(
        _home: &Path,
        _target: &Target,
        _cwd: Option<&Path>,
    ) -> Result<Value, &'static str> {
        Err("undo_unsupported_platform")
    }
}

#[cfg(test)]
#[path = "undo_journal_cli_tests.rs"]
mod tests;
