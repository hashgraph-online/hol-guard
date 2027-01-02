//! The Guard MCP server's CIGAR context tools.
//!
//! The Python MCP server starts one `context-mcp` process per MCP connection
//! and keeps it for the connection's life. Each step is one JSON line on
//! stdin, answered by one JSON line on stdout:
//!
//! - `{"op":"catalog"}`: every context tool's definition.
//! - `{"op":"tools"}`: the tools this connection may use now.
//! - `{"op":"watch_tools"}`: inspect the existing tool grant without starting a pairing.
//! - `{"op":"call","name":…,"arguments":{…}}`: one tool call's text result.
//! - `{"op":"close"}`: end the connection's pairing and exit.
//!
//! The pairing session lives only in this process: the private credential the
//! resident issues is never sent to Python, a tool argument or a result. The
//! process holds a resident lease while it runs, so the resident and its
//! memory-only pairing stay up between calls. A begin whose outcome is
//! unknown is not retried: a lost pairing needs a fresh MCP process and a
//! person to pair it again. End of input closes the pairing like `close`.

use std::io::{BufRead, Read, Write};
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

use crate::managed_resident::HeldLease;

#[cfg(all(test, feature = "agent_network_mls"))]
#[path = "context_mcp_ask_tests.rs"]
mod ask_tests;
#[path = "context_mcp_catalog.rs"]
mod catalog;
#[cfg(test)]
#[path = "context_mcp_tests.rs"]
mod tests;

pub(crate) const COMMAND: &str = "context-mcp";

const MAX_LINE_BYTES: u64 = 256 * 1024;
/// One answer call waits this long, inside the MCP server's 30-second limit.
const ANSWER_WAIT: Duration = Duration::from_secs(18);
const UNAVAILABLE: &str = "native_context_assistance_unavailable";
const INVALID: &str = "native_context_assistance_payload_invalid";
const ERROR_MESSAGE: &str = "Context is unavailable or this connection needs current \
human-approved workspace access. Guard approvals remain independent.";

/// The resident's `context_agent` request, replaceable in tests.
pub(crate) type Ask<'a> = dyn FnMut(Value) -> Result<Value, String> + 'a;

/// `context-mcp --guard-home HOME`: answer requests until `close` or the end
/// of input; the exit code.
pub(crate) fn run(argv: &[String]) -> i32 {
    let home = match argv {
        [flag, home] if flag == "--guard-home" => home.clone(),
        _ => {
            eprintln!("usage: hol-guard-runtime context-mcp --guard-home GUARD_HOME");
            return 2;
        }
    };
    let mut held: Option<HeldLease> = None;
    let mut ask = |message: Value| {
        if held.is_none() && message.get("action").and_then(Value::as_str) != Some("watch") {
            held = crate::context_assistance_client::state_dir(&home)
                .and_then(|dir| HeldLease::acquire(&dir).ok());
        }
        crate::context_assistance_client::agent(&home, message, held.as_ref())
    };
    let stdin = std::io::stdin();
    let mut input = stdin.lock();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    // `held` outlives `serve`, so the lease is released only after the
    // pairing is closed.
    let clusters_enabled = || crate::guard_config_load::agent_networks_enabled(home.as_ref());
    serve_with_tool_updates(&mut input, &mut out, &mut ask, &clusters_enabled)
}

/// Answer each line of `input` on `out` with one session.
#[cfg(test)]
pub(crate) fn serve(input: &mut dyn BufRead, out: &mut dyn Write, ask: &mut Ask<'_>) -> i32 {
    serve_with_tool_updates(input, out, ask, &|| false)
}

fn serve_with_tool_updates(
    input: &mut dyn BufRead,
    out: &mut dyn Write,
    ask: &mut Ask<'_>,
    clusters_enabled: &dyn Fn() -> bool,
) -> i32 {
    let mut session = Session {
        clusters_enabled: Some(clusters_enabled),
        answer_wait: ANSWER_WAIT,
        asker: asker(),
        ..Session::default()
    };
    loop {
        let mut line = Vec::new();
        let read = Read::take(&mut *input, MAX_LINE_BYTES + 1).read_until(b'\n', &mut line);
        let request = match read {
            Ok(0) | Err(_) => break,
            Ok(_) if line.len() as u64 > MAX_LINE_BYTES => break,
            Ok(_) if line.iter().all(u8::is_ascii_whitespace) => continue,
            Ok(_) => serde_json::from_slice::<Value>(&line).unwrap_or(Value::Null),
        };
        let reply = if request.get("op").and_then(Value::as_str) == Some("watch_tools") {
            ready_tool_names(&session, ask)
        } else {
            answer(&request, &mut session, ask)
        };
        if writeln!(out, "{reply}").and_then(|()| out.flush()).is_err() {
            break;
        }
        if request.get("op").and_then(Value::as_str) == Some("close") {
            return 0;
        }
    }
    session.close(ask);
    0
}

/// The private pairing state of one MCP process.
#[derive(Default)]
pub(crate) struct Session<'a> {
    credential: Option<String>,
    started: bool,
    clusters_enabled: Option<&'a dyn Fn() -> bool>,
    answer_wait: Duration,
    /// Sent with each Cluster question and never shown to the app.
    asker: String,
}

/// A random name for this process. The resident refuses a question without one.
fn asker() -> String {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_or_else(|_| String::new(), |()| hex::encode(bytes))
}

impl Session<'_> {
    fn clusters_enabled(&self) -> bool {
        self.clusters_enabled.is_some_and(|enabled| enabled())
    }

    fn available(ask: &mut Ask<'_>) -> Result<bool, String> {
        Self::discover(ask).map(|(available, _)| available)
    }

    /// Whether context is available, and whether apps may ask the Cluster.
    fn discover(ask: &mut Ask<'_>) -> Result<(bool, bool), String> {
        let discovery = ask(json!({"action": "discover"}))?;
        Ok((discovery["available"] == true, discovery["asks"] == true))
    }

    /// Pair once when context is available: discover, then begin at most once.
    fn ensure(&mut self, ask: &mut Ask<'_>) -> Result<(), String> {
        if !Self::available(ask)? {
            self.credential = None;
            return Ok(());
        }
        if self.credential.is_none() && !self.started {
            self.started = true;
            let private = ask(json!({"action": "begin"}))?;
            match private.get("credential").and_then(Value::as_str) {
                Some(credential) if credential.len() == 64 => {
                    self.credential = Some(credential.to_owned());
                }
                _ => return Err(INVALID.to_owned()),
            }
        }
        Ok(())
    }

    /// The tool names this connection may use now.
    fn allowed(&mut self, ask: &mut Ask<'_>) -> Result<Vec<String>, String> {
        if !self.clusters_enabled() {
            self.ensure(ask)?;
            return self.current_tools(ask);
        }
        let (available, asks) = Self::discover(ask)?;
        let mut tools = if self.credential.is_some() {
            let paired = self.ensure(ask).and_then(|()| self.current_tools(ask));
            // An ended pairing must not take the question tools with it.
            if asks {
                paired.unwrap_or_default()
            } else {
                paired?
            }
        } else if available && !self.started {
            // An app can list the check tool without starting a pairing.
            vec![catalog::STATUS_TOOL.to_owned()]
        } else {
            Vec::new()
        };
        if asks {
            tools.extend(catalog::ASK_TOOLS.map(str::to_owned));
        }
        Ok(tools)
    }

    /// A Cluster question carries no credential. The resident checks the
    /// person's saved choice on every call.
    fn ask_cluster(
        &self,
        action: &str,
        arguments: &Value,
        ask: &mut Ask<'_>,
    ) -> Result<Value, String> {
        let deadline = Instant::now() + self.answer_wait;
        let mut message = json!({"action": action, "arguments": arguments});
        if action != catalog::ANSWER_TOOL {
            message["asker"] = json!(self.asker);
        }
        loop {
            let reply = ask(message.clone())?;
            let waiting = action == catalog::ANSWER_TOOL && reply["status"] == "answering";
            if !waiting || Instant::now() >= deadline {
                return Ok(reply);
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    }

    fn current_tools(&self, ask: &mut Ask<'_>) -> Result<Vec<String>, String> {
        let Some(credential) = self.credential.clone() else {
            return Ok(Vec::new());
        };
        let state = ask(json!({"action": "status", "credential": credential, "arguments": {}}))?;
        let names = state
            .get("tools")
            .and_then(Value::as_array)
            .ok_or_else(|| INVALID.to_owned())?;
        names
            .iter()
            .map(|name| match name.as_str() {
                Some(name) if catalog::action(name).is_some() => Ok(name.to_owned()),
                _ => Err(INVALID.to_owned()),
            })
            .collect()
    }

    /// End the pairing, if any. Finite native leases still expire after
    /// process loss.
    pub(crate) fn close(&mut self, ask: &mut Ask<'_>) {
        if let Some(credential) = self.credential.take() {
            let _ = ask(json!({"action": "close", "credential": credential}));
        }
    }
}

fn ready_tool_names(session: &Session<'_>, ask: &mut Ask<'_>) -> Value {
    let Some(credential) = &session.credential else {
        return json!({"tool_names": null});
    };
    if !crate::guard_config_load::network_alpha_eligible() {
        return json!({"tool_names": null});
    }
    // An existing context grant can outlive the Clusters setting.
    match ask(json!({"action": "watch", "credential": credential})) {
        Ok(mut state) => {
            // The same names `tools` lists, or every check reports a change.
            if state["asks"] == true && session.clusters_enabled() {
                if let Some(names) = state["tools"].as_array_mut() {
                    names.extend(catalog::ASK_TOOLS.map(Value::from));
                }
            }
            json!({"tool_names": state["tools"]})
        }
        Err(code) if code == "native_context_assistance_context_scope_denied" => {
            json!({"tool_names": []})
        }
        Err(code) if code == UNAVAILABLE => json!({"tool_names": [], "retry": true}),
        Err(_) => json!({"retry": true}),
    }
}

/// The answer to one request.
pub(crate) fn answer(request: &Value, session: &mut Session<'_>, ask: &mut Ask<'_>) -> Value {
    match request.get("op").and_then(Value::as_str) {
        Some("catalog") => json!({"tools": catalog::definitions()}),
        Some("tools") => {
            let allowed = session.allowed(ask).unwrap_or_default();
            let tools: Vec<Value> = catalog::definitions()
                .into_iter()
                .filter(|tool| {
                    tool.get("name")
                        .and_then(Value::as_str)
                        .is_some_and(|name| allowed.iter().any(|allowed| allowed == name))
                })
                .collect();
            json!({"tools": tools})
        }
        Some("call") => {
            let name = request.get("name").and_then(Value::as_str).unwrap_or("");
            let Some(action) = catalog::action(name) else {
                return json!({"known": false});
            };
            let arguments = request
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| Value::Object(Map::new()));
            if catalog::ASK_TOOLS.contains(&name) && session.clusters_enabled() {
                let result = session.ask_cluster(action, &arguments, ask);
                return json!({"known": true, "text": envelope(result)});
            }
            if name != catalog::STATUS_TOOL
                && session.credential.is_none()
                && session.clusters_enabled()
            {
                let refusal = Err("native_context_assistance_context_scope_denied".to_owned());
                return json!({"known": true, "text": envelope(refusal)});
            }
            let result = session.ensure(ask).and_then(|()| {
                ask(json!({
                    "action": action,
                    "credential": session.credential.clone().unwrap_or_default(),
                    "arguments": arguments,
                }))
            });
            json!({"known": true, "text": envelope(result)})
        }
        Some("close") => {
            session.close(ask);
            json!({"closed": true})
        }
        _ => json!({"error": "unknown_op"}),
    }
}

/// A tool call's text result: the data, or the refusal code and a fixed
/// message that grants nothing.
fn envelope(result: Result<Value, String>) -> String {
    match result {
        Ok(data) => json!({"ok": true, "data_role": true, "data": data}).to_string(),
        Err(code) => {
            let code = if code.is_empty() {
                UNAVAILABLE.to_owned()
            } else {
                code
            };
            json!({
                "ok": false,
                "data_role": true,
                "error": {"code": code, "message": ERROR_MESSAGE},
            })
            .to_string()
        }
    }
}
