//! `hol-guard integrations list|status|connect|disconnect|test|settings`: provider integrations
//! from the command line.
//!
//! The Python CLI resolves the Guard home and hands every argument here. This module calls the
//! daemon's provider routes (`/v1/integrations/providers`) and writes the answer. The daemon owns
//! every rule: which providers ship, what each one is sent, the one-use proofs, managed locks, key
//! storage and the lookup itself. Each change previews first, shows what it touches, asks, then
//! presents the preview's proof.
//!
//! The key is never an argument. It is read with echo off from a terminal, or as one line from a
//! pipe with `--key-stdin`, and it is sent only in the connect request body.

use std::io::{BufRead, IsTerminal, Write};
use std::path::Path;

use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use crate::daemon_cli_reply::{daemon_answer, fail, failure, Failure, Reply};
use crate::daemon_client::exchange_json;
use crate::daemon_policy_authority::load_running_guard_daemon_identity;

#[path = "integrations_providers_cli_args.rs"]
mod args;
#[path = "integrations_providers_cli_hidden.rs"]
pub(crate) mod hidden;
#[path = "integrations_providers_cli_render.rs"]
mod render;
#[path = "integrations_providers_cli_settings.rs"]
mod settings;
#[cfg(test)]
#[path = "integrations_providers_cli_tests.rs"]
mod tests;

use args::{Action, Command, Parsed, SettingsChange};

pub(crate) const COMMAND: &str = "integrations-providers";

const PROVIDERS_PATH: &str = "/v1/integrations/providers";
const READ_TIMEOUT_MS: u64 = 10_000;
/// Connect checks the key with the provider and test runs one lookup, so both wait on the network.
const PROVIDER_CALL_TIMEOUT_MS: u64 = 45_000;

/// The daemon's provider routes. The runtime uses the loopback client; tests use a fake.
trait Daemon {
    fn get(&mut self, path: &str) -> Reply;
    fn post(&mut self, path: &str, body: Value, timeout_ms: u64) -> Reply;
}

/// The person at the terminal, or the pipe standing in for them.
trait Prompt {
    fn interactive(&self) -> bool;
    fn line(&mut self) -> String;
    /// One line typed with echo off, or why the terminal cannot hide it.
    fn hidden_line(&mut self) -> Result<String, Failure>;
}

/// Run `integrations-providers` with the arguments after it; the process exit code.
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
            match command.guard_home.as_deref() {
                Some(home) => {
                    let mut daemon = LoopbackDaemon::new(home);
                    execute(&command, &mut daemon, &mut prompt, &mut out, &mut err)
                }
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
            let _ = writeln!(err, "hol-guard integrations: error: {message}");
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

type Render = fn(&Map<String, Value>) -> String;

struct Session<'a> {
    command: &'a Command,
    prompt: &'a mut dyn Prompt,
    out: &'a mut dyn Write,
    err: &'a mut dyn Write,
}

impl Session<'_> {
    fn run(&mut self, daemon: &mut dyn Daemon) -> Result<(), Failure> {
        let provider = match &self.command.action {
            Action::List => return self.emit(&daemon.get(PROVIDERS_PATH)?, render::list),
            Action::Status(provider)
            | Action::Connect { provider, .. }
            | Action::Disconnect(provider)
            | Action::Test { provider, .. }
            | Action::Settings { provider, .. } => provider_id(provider)?,
        };
        let base = format!("{PROVIDERS_PATH}/{provider}");
        match &self.command.action {
            Action::Connect {
                key_stdin, shares, ..
            } => self.connect(daemon, &base, *key_stdin, shares),
            Action::Disconnect(_) => self.disconnect(daemon, &base),
            Action::Test {
                origin, capability, ..
            } => {
                let body = json!({"capability": capability, "origin": origin.trim()});
                let path = format!("{base}/test");
                let answer = daemon.post(&path, body, PROVIDER_CALL_TIMEOUT_MS)?;
                self.emit(&answer, render::tested)
            }
            Action::Settings { change, .. } => self.settings(daemon, &base, change),
            Action::List | Action::Status(_) => self.emit(&daemon.get(&base)?, render::detail),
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

    /// A JSON caller that passes `--yes` reads the answer only; one that will be asked sees the
    /// preview first, on standard error, so standard output carries only the final answer.
    /// A preview that cannot be shown stops the change before it is applied.
    fn preview(&mut self, text: &str) -> Result<(), Failure> {
        if self.command.json && self.command.yes {
            return Ok(());
        }
        let stream: &mut dyn Write = if self.command.json {
            &mut *self.err
        } else {
            &mut *self.out
        };
        stream
            .write_all(text.as_bytes())
            .and_then(|()| stream.flush())
            .map_err(|_| failure("output_failed", "Guard could not show the preview."))
    }

    /// Every change shows its scope first; `--yes` skips only the question.
    fn confirm(&mut self, question: &str, stdin_used: bool) -> Result<(), Failure> {
        if self.command.yes {
            return Ok(());
        }
        // With --key-stdin the key used up standard input, so no answer can follow it there.
        if stdin_used || !self.prompt.interactive() {
            return Err(failure(
                "confirmation_required",
                "Pass --yes to apply without a terminal prompt.",
            ));
        }
        let stream: &mut dyn Write = if self.command.json {
            &mut *self.err
        } else {
            &mut *self.out
        };
        let _ = write!(stream, "{question} [y/N] ");
        let _ = stream.flush();
        let answer = self.prompt.line().trim().to_lowercase();
        if answer == "y" || answer == "yes" {
            Ok(())
        } else {
            Err(failure("cancelled", "Nothing was changed."))
        }
    }

    /// The key, read before any request so a refused read changes nothing.
    fn read_key(&mut self, key_stdin: bool) -> Result<Zeroizing<String>, Failure> {
        let key = if key_stdin {
            if self.prompt.interactive() {
                // A terminal would echo the key as it is typed; the prompt hides it.
                return Err(failure(
                    "key_stdin_needs_a_pipe",
                    "--key-stdin reads a piped key. In a terminal, leave it off and paste the key at the prompt.",
                ));
            }
            Zeroizing::new(self.prompt.line())
        } else {
            if !self.prompt.interactive() {
                return Err(failure(
                    "terminal_required",
                    "Run this in a terminal, or pass --key-stdin to read the key from standard input.",
                ));
            }
            let _ = write!(self.err, "Provider key (not shown): ");
            let _ = self.err.flush();
            let typed = self.prompt.hidden_line().map(Zeroizing::new);
            // The Enter that ended the key was not echoed either.
            let _ = writeln!(self.err);
            typed?
        };
        let key = Zeroizing::new(key.trim().to_owned());
        if key.is_empty() {
            return Err(failure("provider_key_missing", "No key was entered."));
        }
        Ok(key)
    }

    fn connect(
        &mut self,
        daemon: &mut dyn Daemon,
        base: &str,
        key_stdin: bool,
        shares: &[String],
    ) -> Result<(), Failure> {
        let key = self.read_key(key_stdin)?;
        let preview_path = format!("{base}/connect/preview");
        let preview = daemon.post(&preview_path, json!({}), READ_TIMEOUT_MS)?;
        let offered = render::strings(preview.get("opt_in_facts"));
        let mut unknown: Vec<&String> = shares.iter().filter(|f| !offered.contains(f)).collect();
        unknown.sort();
        unknown.dedup();
        if !unknown.is_empty() {
            let names: Vec<&str> = unknown.iter().map(|fact| fact.as_str()).collect();
            let message = format!(
                "The provider does not offer {} as an opt-in fact.",
                names.join(", ")
            );
            return Err(failure("invalid_request", &message));
        }
        self.preview(&render::connect_preview(&preview, shares))?;
        self.confirm("Connect this provider?", key_stdin)?;
        let body = json!({
            "key": key.as_str(),
            "proof": challenge(&preview)?,
            "enabled_opt_in_facts": shares,
        });
        let path = format!("{base}/connect");
        let answer = daemon.post(&path, body, PROVIDER_CALL_TIMEOUT_MS)?;
        self.emit(&answer, render::connected)
    }

    fn disconnect(&mut self, daemon: &mut dyn Daemon, base: &str) -> Result<(), Failure> {
        let path = format!("{base}/disconnect");
        let preview = daemon.post(&format!("{path}/preview"), json!({}), READ_TIMEOUT_MS)?;
        self.preview(&render::disconnect_preview(&preview))?;
        self.confirm("Disconnect this provider?", false)?;
        let body = json!({"proof": challenge(&preview)?});
        let answer = daemon.post(&path, body, READ_TIMEOUT_MS)?;
        self.emit(&answer, render::disconnected)
    }

    fn settings(
        &mut self,
        daemon: &mut dyn Daemon,
        base: &str,
        change: &SettingsChange,
    ) -> Result<(), Failure> {
        let detail = daemon.get(base)?;
        let requested = settings::requested(&detail, change)?;
        // The daemon refuses the preview if the stored settings moved since this read, and refuses
        // the apply if they move before it, so no other client's change is overwritten.
        let mut preview_body = requested.clone();
        if let Some(baseline) = detail.get("settings_baseline").and_then(Value::as_str) {
            if !baseline.is_empty() {
                preview_body.insert("baseline".to_owned(), json!(baseline));
            }
        }
        let path = format!("{base}/settings");
        let preview_path = format!("{path}/preview");
        let preview = daemon.post(&preview_path, Value::Object(preview_body), READ_TIMEOUT_MS)?;
        self.preview(&render::settings_preview(&preview))?;
        self.confirm("Apply these settings?", false)?;
        let mut apply = requested;
        apply.insert("proof".to_owned(), json!(challenge(&preview)?));
        let answer = daemon.post(&path, Value::Object(apply), READ_TIMEOUT_MS)?;
        self.emit(&answer, render::applied)
    }
}

/// A provider id as the daemon names it: `provider.` then letters, digits, dots and dashes.
fn provider_id(value: &str) -> Result<&str, Failure> {
    let provider = value.trim();
    let well_formed = provider.starts_with("provider.")
        && provider
            .chars()
            .all(|ch| ch.is_alphanumeric() || ch == '.' || ch == '-');
    if well_formed {
        Ok(provider)
    } else {
        Err(failure(
            "not_found",
            "Provider ids look like provider.<name>.",
        ))
    }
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

/// The running daemon for a Guard home, loaded on the first call so a refused key read or
/// argument never needs it.
struct LoopbackDaemon {
    guard_home: String,
    identity: Option<(String, String)>,
}

impl LoopbackDaemon {
    fn new(guard_home: &str) -> Self {
        Self {
            guard_home: guard_home.to_owned(),
            identity: None,
        }
    }

    fn call(&mut self, method: &str, path: &str, body: Option<Value>, timeout_ms: u64) -> Reply {
        if self.identity.is_none() {
            let home = Path::new(&self.guard_home);
            let Some(identity) = load_running_guard_daemon_identity(home) else {
                return Err(failure(
                    "daemon_unavailable",
                    "Guard daemon authority is unavailable",
                ));
            };
            self.identity = Some(identity.into_parts());
        }
        let Some((url, auth)) = &self.identity else {
            return Err(failure(
                "daemon_unavailable",
                "Guard daemon authority is unavailable",
            ));
        };
        let reply = exchange_json(url, auth, method, path, body, timeout_ms);
        daemon_answer(&reply)
    }
}

impl Daemon for LoopbackDaemon {
    fn get(&mut self, path: &str) -> Reply {
        self.call("GET", path, None, READ_TIMEOUT_MS)
    }

    fn post(&mut self, path: &str, body: Value, timeout_ms: u64) -> Reply {
        self.call("POST", path, Some(body), timeout_ms)
    }
}

struct Terminal;

impl Prompt for Terminal {
    fn interactive(&self) -> bool {
        std::io::stdin().is_terminal()
    }

    fn line(&mut self) -> String {
        let mut line = String::new();
        let _ = std::io::stdin().lock().read_line(&mut line);
        line
    }

    fn hidden_line(&mut self) -> Result<String, Failure> {
        hidden::read_line().map_err(|error| {
            if error.kind() == std::io::ErrorKind::Interrupted {
                return failure("cancelled", "Nothing was changed.");
            }
            failure(
                "terminal_required",
                "This terminal cannot hide the key. Pipe it in with --key-stdin.",
            )
        })
    }
}
