//! `hol-guard browser status|asks|sites|grants|stop|state|forget-device`: what Guard remembers about browser use, and removing
//! it (BP-T075).
//!
//! The Python CLI resolves the Guard home, makes sure the daemon is running and hands every
//! argument here. This module calls the daemon's browser routes (`/v1/browser/...`, BP-T073) and
//! writes the answer. The daemon owns every rule: which rows are live, what a site block or forget
//! covers, and the one-use proofs. Each change previews first, shows what it touches, asks, then
//! presents the preview's proof. Nothing here can produce an allow: `sites allow` names a site and
//! says where it is allowed instead. An allow from a command line would let the agent Guard reviews
//! allow a site for itself, so a site is allowed only by the user, on the site's approval card.

use std::io::{BufRead, IsTerminal, Write};
use std::path::Path;

use serde_json::{json, Map, Value};

use crate::daemon_cli_reply::{daemon_answer, fail, failure, Failure, Reply};
use crate::daemon_client::exchange_json;
use crate::daemon_policy_authority::load_running_guard_daemon_identity;

#[path = "browser_state_cli_args.rs"]
mod args;
#[path = "browser_state_cli_asks.rs"]
mod asks;
#[path = "browser_state_cli_memory.rs"]
mod memory;
#[path = "browser_state_cli_render.rs"]
mod render;
#[cfg(test)]
#[path = "browser_state_cli_run_tests.rs"]
mod run_tests;
#[cfg(test)]
#[path = "browser_state_cli_stop_tests.rs"]
mod stop_tests;
#[cfg(test)]
#[path = "browser_state_cli_tests.rs"]
mod tests;

use args::{Action, Command, Parsed};

pub(crate) const COMMAND: &str = "browser-state";

const SESSIONS_PATH: &str = "/v1/browser/sessions";
const GRANTS_PATH: &str = "/v1/browser/grants";
const SITES_PATH: &str = "/v1/browser/sites";
const LIVE_PATH: &str = "/v1/browser/live";
const TIMEOUT_MS: u64 = 10_000;
/// The refusal `sites allow` answers with: a site is allowed on its approval card.
const SITE_ALLOW_ON_CARD: &str = "site_allow_needs_approval_card";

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
        Ok(Parsed::Run(command)) => run_command(
            &command,
            LoopbackDaemon::load,
            &mut Terminal,
            &mut out,
            &mut err,
        ),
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

/// Run one parsed command. A site allow is refused before the daemon is loaded, so its
/// guidance holds while Guard is stopped and the refusal sends nothing to the daemon.
fn run_command<D: Daemon>(
    command: &Command,
    load: impl FnOnce(&str) -> Result<D, Failure>,
    prompt: &mut dyn Prompt,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    if let Action::SitesAllow(site) = &command.action {
        return fail(&site_allow(site), command.json, out, err);
    }
    match command.guard_home.as_deref().map(load) {
        Some(Ok(mut daemon)) => execute(command, &mut daemon, prompt, out, err),
        Some(Err(refusal)) => fail(&refusal, command.json, out, err),
        None => fail(
            &failure("daemon_unavailable", "Guard home is not set."),
            command.json,
            out,
            err,
        ),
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
        answered: false,
    };
    match session.run(daemon) {
        Ok(()) => 0,
        Err(_) if session.answered => 2,
        Err(refusal) => fail(&refusal, command.json, session.out, session.err),
    }
}

type Render = fn(&Map<String, Value>) -> String;

struct Session<'a> {
    command: &'a Command,
    prompt: &'a mut dyn Prompt,
    out: &'a mut dyn Write,
    err: &'a mut dyn Write,
    /// The answer already names the refusal, so nothing more is written.
    answered: bool,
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
                let live = daemon.get(LIVE_PATH)?;
                let live = live.get("sessions").cloned().unwrap_or(Value::Null);
                answer.insert("live".to_owned(), live);
                // An older Guard has neither of these, which is not a failure: the reader shows no
                // status then, never a good one. The Desktop app reads the weekly note here.
                let extra = [
                    ("protection", crate::browser_driver_connect_routes::ROUTES),
                    ("weekly_note", crate::browser_weekly_note::PATH),
                ];
                for (name, path) in &extra[..if self.command.json { 2 } else { 1 }] {
                    let read = daemon.get(path).map_or(Value::Null, Value::Object);
                    answer.insert((*name).to_owned(), read);
                }
                self.emit(&answer, render::status)
            }
            Action::Asks => self.asks(daemon),
            Action::GrantsList => self.emit(&daemon.get(GRANTS_PATH)?, render::grants),
            Action::SitesList => self.emit(&daemon.get(SITES_PATH)?, render::sites),
            Action::GrantsRevoke(id) => self.revoke(daemon, *id),
            Action::SitesAllow(site) => Err(site_allow(site)),
            Action::SitesBlock(site) => self.block(daemon, site),
            Action::SitesForget(site) => self.forget(daemon, site),
            Action::History => self.history(daemon),
            Action::HistoryForget => self.forget_history(daemon),
            Action::ForgetDevice => self.forget_device(daemon),
            // A stop can only refuse, so it runs at once, without a preview.
            Action::Stop(session) => {
                let body = match session {
                    Some(session) => json!({"action": "stop", "session": session}),
                    None => json!({"action": "stop", "all": true}),
                };
                let answer = daemon.post(&format!("{LIVE_PATH}/control"), body)?;
                self.emit(&answer, render::stopped)
            }
            Action::WeeklyNote(change) => {
                let body = match change {
                    args::WeeklyNote::On => json!({"on": true}),
                    args::WeeklyNote::Off => json!({"on": false}),
                    args::WeeklyNote::Seen => json!({"seen": true}),
                };
                let answer = daemon.post(crate::browser_weekly_note::PATH, body)?;
                self.emit(&answer, render::weekly_note)
            }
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

/// Why `sites allow` files nothing, and where the user allows a site instead.
fn site_allow(site: &str) -> Failure {
    if let Err(refusal) = named_site(site) {
        return refusal;
    }
    failure(
        SITE_ALLOW_ON_CARD,
        "Guard allows a site only from its approval card, never from a command, because the \
         agent Guard reviews can run commands too. When Guard next asks about a browser action \
         on this site, choose a site grant or \"Always allow this action on this site\" on the \
         card. Remove a remembered allow with hol-guard browser sites forget SITE.",
    )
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
