//! `hol-guard context usage` and `hol-guard context lean`: the usage meter
//! and the lean-session switches, reached through the resident's runner
//! authority like the dashboard reaches them.

use std::io::Write;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use super::args::{Lean, LeanApp};

const USAGE_SCHEMA: &str = "guard-context-usage-meter.v1";
/// `runner_authority`'s code for a request that got no usable answer.
const NO_ANSWER: &str = "native_runner_authority_unavailable";
/// The running Guard is older than this command and would ignore an option.
const OLDER_GUARD: &str = "claude_settings_older_guard";
const CALL_TIMEOUT: Duration = Duration::from_secs(5);
/// The first count of a long history runs in the background; ask again until it ends.
const POLL: Duration = Duration::from_millis(500);
const WAIT: Duration = Duration::from_secs(600);

/// A folder setting as the tools read it from this working folder: a
/// relative folder made absolute, a `~` folder left for the meter to expand.
fn folder_setting(name: &str) -> Option<String> {
    let raw = std::env::var(name).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('~') {
        return Some(raw);
    }
    std::path::absolute(trimmed)
        .ok()
        .map(|path| path.to_string_lossy().into_owned())
}

fn home_dir() -> Option<String> {
    crate::claude_hook_bridge::home_directory().map(|home| home.to_string_lossy().into_owned())
}

pub(super) fn usage(home: &str, as_json: bool, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let answer = home_dir().and_then(|home_dir| {
        let args = json!({
            "op": "read",
            "home_dir": home_dir,
            "codex_home": folder_setting("CODEX_HOME"),
            "claude_config_dir": folder_setting("CLAUDE_CONFIG_DIR"),
            "text": !as_json,
        });
        read_usage(home, &args, as_json, err)
    });
    let ready = answer.as_ref().and_then(|answer| {
        answer
            .get("usage")
            .filter(|state| state.get("state").and_then(Value::as_str) == Some("ready"))
            .and_then(Value::as_object)
            .map(|state| (answer, state))
    });
    let Some((answer, state)) = ready else {
        let _ = if as_json {
            writeln!(
                out,
                "{}",
                json!({"schema": USAGE_SCHEMA, "state": "unavailable"})
            )
        } else {
            writeln!(
                out,
                "Guard could not read the usage records on this computer."
            )
        };
        return 1;
    };
    if as_json {
        let mut shown = state.clone();
        shown.insert(
            "savings".into(),
            answer.get("savings").cloned().unwrap_or(Value::Null),
        );
        let _ = writeln!(out, "{}", Value::Object(shown));
    } else {
        let text = answer.get("text").and_then(Value::as_str).unwrap_or("");
        let _ = out.write_all(text.as_bytes());
    }
    0
}

fn read_usage(home: &str, args: &Value, as_json: bool, err: &mut dyn Write) -> Option<Value> {
    let deadline = Instant::now() + WAIT;
    let mut told = false;
    loop {
        let answer = crate::context_assistance_client::runner_authority(
            home,
            "context_usage",
            args.clone(),
            CALL_TIMEOUT,
        )
        .ok()?;
        let state = answer.get("usage").filter(|state| state.is_object())?;
        if state.get("state").and_then(Value::as_str) != Some("counting")
            || Instant::now() >= deadline
        {
            return Some(answer);
        }
        if !as_json && !told {
            let _ = writeln!(
                err,
                "Counting. The first count of a long history can take a minute."
            );
            told = true;
        }
        std::thread::sleep(POLL);
    }
}

impl LeanApp {
    fn schema(self) -> &'static str {
        match self {
            Self::Codex => "guard-codex-lean-sessions.v1",
            Self::ClaudeCode => "guard-claude-lean-sessions.v1",
        }
    }

    fn unavailable(self) -> &'static str {
        match self {
            Self::Codex => "codex_config_unavailable",
            Self::ClaudeCode => "claude_settings_unavailable",
        }
    }

    /// The request may have reached the resident, but no answer came back.
    fn unconfirmed(self) -> &'static str {
        match self {
            Self::Codex => "codex_config_unconfirmed",
            Self::ClaudeCode => "claude_settings_unconfirmed",
        }
    }

    fn file(self) -> &'static str {
        match self {
            Self::Codex => "the Codex config",
            Self::ClaudeCode => "Claude Code's settings",
        }
    }
}

fn lean_request(lean: &Lean, home_dir: &str, text: bool) -> Value {
    let mut args = json!({
        "action": lean.action, "home_dir": home_dir, "limit": lean.limit, "text": text,
    });
    match lean.app {
        LeanApp::Codex => {
            args["switch"] = "lean".into();
            args["codex_home"] = folder_setting("CODEX_HOME").into();
        }
        LeanApp::ClaudeCode => {
            args["switch"] = "claude".into();
            args["claude_home"] = folder_setting("CLAUDE_CONFIG_DIR").into();
            args["subagents"] = lean.subagents.into();
            args["workflows"] = lean.workflows.into();
        }
    }
    args
}

fn status_of(lean: &Lean) -> Lean {
    Lean {
        app: lean.app,
        action: "status",
        limit: None,
        subagents: true,
        workflows: true,
    }
}

/// The answer to give instead of the change, unless the running Guard's
/// status shows that it knows `workflows`. An older one would leave the tool
/// on, or even take back its own rule, and report success.
pub(super) fn workflows_stop(app: LeanApp, status: Option<Value>) -> Option<Value> {
    let code = match status {
        None => app.unavailable(),
        Some(status) if status["ok"] != Value::Bool(true) => return Some(status),
        Some(status) if status["state"]["workflows"].is_boolean() => return None,
        Some(_) => OLDER_GUARD,
    };
    Some(json!({"ok": false, "code": code, "text": null}))
}

pub(super) fn lean(home: &str, lean: &Lean, as_json: bool, out: &mut dyn Write) -> i32 {
    let app = lean.app;
    let answer = home_dir()
        .map(|home_dir| {
            let ask = |lean: &Lean| {
                crate::context_assistance_client::runner_authority(
                    home,
                    "codex_config",
                    lean_request(lean, &home_dir, !as_json),
                    CALL_TIMEOUT,
                )
            };
            // Asked before the change, so that an older Guard changes nothing.
            if !lean.workflows {
                if let Some(stop) = workflows_stop(app, ask(&status_of(lean)).ok()) {
                    return stop;
                }
            }
            // A lost answer does not show that the switch was left alone.
            ask(lean).unwrap_or_else(|code| {
                let code = if code == NO_ANSWER {
                    app.unconfirmed()
                } else {
                    app.unavailable()
                };
                json!({"ok": false, "code": code, "text": null})
            })
        })
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({"ok": false, "code": app.unavailable(), "text": null}));
    let text = answer
        .get("text")
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty());
    if answer.get("ok") == Some(&Value::Bool(true)) {
        let _ = if as_json {
            writeln!(out, "{}", answer.get("state").unwrap_or(&Value::Null))
        } else {
            out.write_all(text.unwrap_or("").as_bytes())
        };
        return 0;
    }
    let code = answer
        .get("code")
        .and_then(Value::as_str)
        .filter(|code| !code.is_empty())
        .unwrap_or(app.unavailable());
    let _ = if as_json {
        writeln!(
            out,
            "{}",
            json!({"schema": app.schema(), "status": "error", "code": code})
        )
    } else {
        writeln!(
            out,
            "{}",
            text.map_or_else(|| lean_failure(app, code), str::to_owned)
        )
    };
    1
}

/// What to tell a person when the switch gave no text of its own.
pub(super) fn lean_failure(app: LeanApp, code: &str) -> String {
    let file = app.file();
    if code == app.unconfirmed() {
        return format!(
            "Guard sent the change but got no answer, so it cannot tell whether {file} changed. \
             Check it before trying again."
        );
    }
    if code == OLDER_GUARD {
        return "The Guard that is running is older than this command and does not know \
                --no-workflows. Nothing was changed. Restart Guard, then try again."
            .to_owned();
    }
    format!("Guard could not change {file} ({code}). Nothing was changed.")
}
