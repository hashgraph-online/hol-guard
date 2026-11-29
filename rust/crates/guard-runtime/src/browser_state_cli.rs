//! `hol-guard browser status|sites|grants`: what Guard remembers about browser use, and removing
//! it (BP-T075).
//!
//! The Python CLI resolves the Guard home, makes sure the daemon is running and hands every
//! argument here. This module calls the daemon's browser routes (`/v1/browser/...`, BP-T073) and
//! writes the answer. The daemon owns every rule: which rows are live, what a site block or forget
//! covers, and the one-use proofs. Each change previews first, shows what it touches, asks, then
//! presents the preview's proof. Nothing here can produce an allow.

use std::io::{BufRead, IsTerminal, Write};
use std::path::Path;

use serde_json::{json, Map, Value};

use crate::daemon_client::exchange_json;
use crate::daemon_policy_authority::load_running_guard_daemon_identity;

#[path = "browser_state_cli_args.rs"]
mod args;
#[path = "browser_state_cli_render.rs"]
mod render;
#[cfg(test)]
#[path = "browser_state_cli_tests.rs"]
mod tests;

use args::{Action, Command, Parsed};

pub(crate) const COMMAND: &str = "browser-state";

const SESSIONS_PATH: &str = "/v1/browser/sessions";
const GRANTS_PATH: &str = "/v1/browser/grants";
const SITES_PATH: &str = "/v1/browser/sites";
const TIMEOUT_MS: u64 = 10_000;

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

/// A daemon answer row, or why there is none.
type Reply = Result<Map<String, Value>, Failure>;

/// The daemon's browser routes. The runtime uses the loopback client; tests use a fake.
trait Daemon {
    fn get(&mut self, path: &str) -> Reply;
    fn post(&mut self, path: &str, body: Value) -> Reply;
}

/// The person at the terminal.
trait Prompt {
    fn interactive(&self) -> bool;
    fn answer(&mut self) -> String;
}

/// Run `browser-state` with the arguments after it; the process exit code.
pub(crate) fn run(argv: &[String]) -> i32 {
    let stdout = std::io::stdout();
    let stderr = std::io::stderr();
    let mut out = stdout.lock();
    let mut err = stderr.lock();
    let code = match args::parse(argv) {
        Ok(Parsed::Help(text)) => {
            let _ = out.write_all(text.as_bytes());
            0
        }
        Ok(Parsed::Run(command)) => {
            let mut prompt = Terminal;
            match command.guard_home.as_deref().map(LoopbackDaemon::load) {
                Some(Ok(mut daemon)) => {
                    execute(&command, &mut daemon, &mut prompt, &mut out, &mut err)
                }
                Some(Err(refusal)) => fail(&refusal, command.json, &mut out, &mut err),
                None => fail(
                    &failure("daemon_unavailable", "Guard home is not set."),
                    command.json,
                    &mut out,
                    &mut err,
                ),
            }
        }
        Err(message) => {
            let _ = writeln!(err, "{}", args::usage_line());
            let _ = writeln!(err, "hol-guard browser: error: {message}");
            2
        }
    };
    // An answer that never reached its reader is not a success.
    match out.flush() {
        Ok(()) => code,
        Err(_) => 2,
    }
}

fn execute(
    command: &Command,
    daemon: &mut dyn Daemon,
    prompt: &mut dyn Prompt,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let mut session = Session {
        command,
        prompt,
        out,
        err,
    };
    match session.run(daemon) {
        Ok(()) => 0,
        Err(refusal) => fail(&refusal, command.json, session.out, session.err),
    }
}

fn fail(refusal: &Failure, json: bool, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    if json {
        let error = json!({"code": refusal.code, "message": refusal.message});
        let body = json!({"ok": false, "error": error});
        let _ = writeln!(out, "{body}");
    } else {
        let _ = writeln!(err, "{}: {}", refusal.code, refusal.message);
    }
    2
}

type Render = fn(&Map<String, Value>) -> String;

struct Session<'a> {
    command: &'a Command,
    prompt: &'a mut dyn Prompt,
    out: &'a mut dyn Write,
    err: &'a mut dyn Write,
}

impl Session<'_> {
    fn run(&mut self, daemon: &mut dyn Daemon) -> Result<(), Failure> {
        match &self.command.action {
            Action::Status => {
                let sessions = daemon.get(SESSIONS_PATH)?;
                let grants = daemon.get(GRANTS_PATH)?;
                let mut answer = Map::new();
                let sessions = sessions.get("sessions").cloned().unwrap_or(Value::Null);
                let grants = grants.get("grants").cloned().unwrap_or(Value::Null);
                answer.insert("sessions".to_owned(), sessions);
                answer.insert("grants".to_owned(), grants);
                self.emit(&answer, render::status)
            }
            Action::GrantsList => self.emit(&daemon.get(GRANTS_PATH)?, render::grants),
            Action::SitesList => self.emit(&daemon.get(SITES_PATH)?, render::sites),
            Action::GrantsRevoke(id) => self.revoke(daemon, *id),
            Action::SitesBlock(site) => self.block(daemon, site),
            Action::SitesForget(site) => self.forget(daemon, site),
        }
    }

    fn emit(&mut self, answer: &Map<String, Value>, render: Render) -> Result<(), Failure> {
        let text = if self.command.json {
            format!("{}\n", Value::Object(answer.clone()))
        } else {
            render(answer)
        };
        self.out
            .write_all(text.as_bytes())
            .map_err(|_| failure("output_failed", "Guard could not write the answer."))
    }

    /// With `--json` the preview and the question go to standard error, so standard output
    /// carries only the final answer.
    fn preview(&mut self, text: &str) {
        let stream: &mut dyn Write = if self.command.json {
            &mut *self.err
        } else {
            &mut *self.out
        };
        let _ = stream.write_all(text.as_bytes());
        let _ = stream.flush();
    }

    /// Every change shows its scope first; `--yes` skips only the question.
    fn confirm(&mut self, question: &str) -> Result<(), Failure> {
        if self.command.yes {
            return Ok(());
        }
        if !self.prompt.interactive() {
            return Err(failure(
                "confirmation_required",
                "Pass --yes to apply without a terminal prompt.",
            ));
        }
        self.preview(&format!("{question} [y/N] "));
        let answer = self.prompt.answer().trim().to_lowercase();
        if answer == "y" || answer == "yes" {
            Ok(())
        } else {
            Err(failure("cancelled", "Nothing was changed."))
        }
    }

    fn revoke(&mut self, daemon: &mut dyn Daemon, id: i64) -> Result<(), Failure> {
        let path = format!("{GRANTS_PATH}/revoke");
        let preview = daemon.post(&format!("{path}/preview"), json!({"decision_id": id}))?;
        let grant = preview
            .get("grant")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        self.preview(&format!("Revoking {}\n", render::grant_line(&grant)));
        self.confirm("Revoke this grant?")?;
        let proof = challenge(&preview)?;
        let answer = daemon.post(&path, json!({"decision_id": id, "proof": proof}))?;
        self.emit(&answer, render::revoked)
    }

    fn block(&mut self, daemon: &mut dyn Daemon, site: &str) -> Result<(), Failure> {
        let site = named_site(site)?;
        let path = format!("{SITES_PATH}/block");
        let preview = daemon.post(&format!("{path}/preview"), json!({"site": site}))?;
        if render::is_true(&preview, "already_blocked") {
            return self.emit(&preview, render::blocked);
        }
        self.preview(&render::block_preview(&preview));
        self.confirm("Block this site?")?;
        let proof = challenge(&preview)?;
        let answer = daemon.post(&path, json!({"site": site, "proof": proof}))?;
        self.emit(&answer, render::blocked)
    }

    fn forget(&mut self, daemon: &mut dyn Daemon, site: &str) -> Result<(), Failure> {
        let site = named_site(site)?;
        let path = format!("{SITES_PATH}/forget");
        let preview = daemon.post(&format!("{path}/preview"), json!({"site": site}))?;
        if render::is_true(&preview, "nothing_remembered") {
            return self.emit(&preview, render::forgotten);
        }
        self.preview(&render::forget_preview(&preview));
        self.confirm("Forget this site?")?;
        let proof = challenge(&preview)?;
        let answer = daemon.post(&path, json!({"site": site, "proof": proof}))?;
        self.emit(&answer, render::forgotten)
    }
}

fn named_site(site: &str) -> Result<&str, Failure> {
    let site = site.trim();
    if site.is_empty() {
        return Err(failure(
            "invalid_request",
            "Name a site, for example https://shop.example.test.",
        ));
    }
    Ok(site)
}

fn challenge(preview: &Map<String, Value>) -> Result<String, Failure> {
    match preview.get("challenge").and_then(Value::as_str) {
        Some(challenge) if !challenge.is_empty() => Ok(challenge.to_owned()),
        _ => Err(failure(
            "daemon_schema_invalid",
            "The daemon did not return a proof challenge.",
        )),
    }
}

/// A daemon client answer as a row, or the refusal it carries. An HTTP refusal keeps the daemon's
/// own code; a refusal with no reply means the daemon could not be reached.
fn daemon_answer(reply: &Value) -> Reply {
    if let Some(answer) = reply.get("ok").and_then(Value::as_object) {
        return Ok(answer.clone());
    }
    let message = reply
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("Guard daemon request failed");
    let code = match reply.get("code").and_then(Value::as_str) {
        Some(code) if !code.is_empty() => code,
        _ if reply.get("status").is_some_and(Value::is_u64) => "daemon_request_failed",
        _ => "daemon_unavailable",
    };
    Err(failure(code, message))
}

struct LoopbackDaemon {
    url: String,
    auth: String,
}

impl LoopbackDaemon {
    fn load(guard_home: &str) -> Result<Self, Failure> {
        let home = Path::new(guard_home);
        let Some(identity) = load_running_guard_daemon_identity(home) else {
            return Err(failure(
                "daemon_unavailable",
                "Guard daemon authority is unavailable",
            ));
        };
        let (url, auth) = identity.into_parts();
        Ok(Self { url, auth })
    }

    fn call(&self, method: &str, path: &str, body: Option<Value>) -> Reply {
        let reply = exchange_json(&self.url, &self.auth, method, path, body, TIMEOUT_MS);
        daemon_answer(&reply)
    }
}

impl Daemon for LoopbackDaemon {
    fn get(&mut self, path: &str) -> Reply {
        self.call("GET", path, None)
    }

    fn post(&mut self, path: &str, body: Value) -> Reply {
        self.call("POST", path, Some(body))
    }
}

struct Terminal;

impl Prompt for Terminal {
    fn interactive(&self) -> bool {
        std::io::stdin().is_terminal()
    }

    fn answer(&mut self) -> String {
        let mut line = String::new();
        let _ = std::io::stdin().lock().read_line(&mut line);
        line
    }
}
