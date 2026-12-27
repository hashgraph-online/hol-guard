//! The pure parts of admitting a runtime hook: its event, deadline, lane and
//! client, and the directories it named, settled in process.

use std::time::Duration;

use guard_command::harness_identity::canonical_harness_id;
use guard_command::hook_adapter_envelope::is_shell_tool;
use guard_command::package_intent_parser::shell_tool_name;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use super::{ReadConfig, Request};
use crate::claude_hook_bridge_render::py_strip;
use crate::directory_trust::{
    evaluate, DirectoryTrustCandidateV1, DirectoryTrustRequestV1, DIRECTORY_TRUST_REQUEST_SCHEMA,
};
use crate::hook_payload_facts_op::{hook_budget_seconds, tool_name, UNNAMED_TOOL};
use crate::hook_watch_posture::harness_in_watch;

/// A tool hook's admission window, and the longer one a prompt gets: the
/// first prompt in a new workspace waits for its policy overlay to publish.
const TOOL_ADMISSION_SECONDS: f64 = 3.0;
const PROMPT_ADMISSION_SECONDS: f64 = 10.0;
const MAX_TOOL_BUDGET_SECONDS: f64 = 4.0;
/// Oh My Pi stops an extension's `tool_call` handler only after 30 s
/// (`extensionHandlers.toolCallTimeoutMs`), and its extension hints up to
/// 7.35 s for a tool hook, so a loaded host may take that long to review one.
/// Claude Code gives Guard's `PreToolUse` and `PostToolUse` hooks 30 s, and
/// its bridge waits up to 17.5 s for the daemon on them and hints what is
/// left of that. Codex gives each tool hook 125 s, and its bridge waits up to
/// 8.5 s for the daemon. Each client's hint, not this cap, sets how long a
/// review may run; the cap only bounds a hint no bridge would send.
const HINTED_MAX_TOOL_BUDGET_SECONDS: f64 = 20.0;
/// How long past its deadline a hook still waits for a review to finish.
pub(super) const LATE_ANSWER_GRACE: Duration = Duration::from_millis(400);

/// Whether a tool hook on this route may use the whole time its client
/// hinted, up to [`HINTED_MAX_TOOL_BUDGET_SECONDS`]: Oh My Pi, Claude Code,
/// Codex and Grok, whose hosts wait far longer than the client does, and
/// Qoder, whose host waits 310 s for a hook that carries an approval request.
/// Other routes keep the 3 s window, so their clients' shorter waits stay
/// covered.
pub(super) fn uses_hinted_tool_budget(harness: &str) -> bool {
    matches!(harness, "omp" | "claude-code" | "codex" | "qoder" | "grok")
}
/// `native_directory_trust.UNAVAILABLE_REASON`.
const DIRECTORY_TRUST_UNAVAILABLE: &str = "native_directory_trust_unavailable";

/// `runtime_hook_event_name`: the hook's event, normalized to the four the
/// daemon tells apart, or as the hook spelled it.
pub(super) fn runtime_event(payload: &Map<String, Value>) -> String {
    crate::hook_payload_facts_op::runtime_event(payload)
}

/// The event name a fail-safe answer carries: `hook_event_name`, else
/// `event`, as the hook spelled it.
pub(super) fn reply_event(payload: &Map<String, Value>) -> String {
    payload
        .get("hook_event_name")
        .or_else(|| payload.get("event"))
        .and_then(Value::as_str)
        .map(py_strip)
        .filter(|event| !event.is_empty())
        .unwrap_or("PreToolUse")
        .to_owned()
}

/// The scheduler lane: decisions ahead of content-security work.
pub(super) fn lane(event: &str) -> &'static str {
    let compact: String = event
        .to_lowercase()
        .chars()
        .filter(|character| *character != '_' && *character != '-')
        .collect();
    match compact.as_str() {
        "pretooluse" | "permissionrequest" | "userpromptsubmit" | "userpromptsubmitted" => {
            "decision"
        }
        _ => "content-security",
    }
}

/// Takes the harness's remaining-time hint out of the payload: the seconds
/// hint, else the milliseconds one. Booleans and non-finite numbers are not
/// hints. The flag says whether the payload carried either key at all.
pub(super) fn take_hint(payload: &mut Map<String, Value>) -> (Option<f64>, bool) {
    crate::hook_payload_facts_op::take_remaining_hint(payload)
}

/// `RuntimeHookDeadline.for_admission`: the hint bounded to the event's
/// budget, less the transport reserve, and never past the admission window.
/// A tool hook on a route [`uses_hinted_tool_budget`] names may use its whole
/// hinted budget.
pub(super) fn expires_at(
    now: f64,
    hint: Option<f64>,
    missing: bool,
    prompt: bool,
    hinted_route: bool,
) -> f64 {
    let hinted = hint.unwrap_or(TOOL_ADMISSION_SECONDS);
    let (admission, value, maximum) = if prompt {
        let value = if missing {
            PROMPT_ADMISSION_SECONDS
        } else {
            hinted
        };
        (PROMPT_ADMISSION_SECONDS, value, PROMPT_ADMISSION_SECONDS)
    } else if hinted_route {
        // The client stops waiting when its hint runs out, so the late-answer
        // grace has to fit inside the hint too.
        let value = hint.map_or(hinted, |hint| hint - LATE_ANSWER_GRACE.as_secs_f64());
        (
            HINTED_MAX_TOOL_BUDGET_SECONDS,
            value,
            HINTED_MAX_TOOL_BUDGET_SECONDS,
        )
    } else {
        (TOOL_ADMISSION_SECONDS, hinted, MAX_TOOL_BUDGET_SECONDS)
    };
    let budget = hook_budget_seconds(value, maximum);
    (now + budget).min(now + admission)
}

/// The fair-share key: the workspace and the hook's session, digested.
pub(super) fn client_key(payload: &Map<String, Value>, workspace: Option<&str>) -> String {
    let session = ["session_id", "conversation_id", "thread_id"]
        .iter()
        .find_map(|key| {
            payload
                .get(*key)
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
        })
        .unwrap_or("");
    let digest = Sha256::digest(format!("{}\0{session}", workspace.unwrap_or("")).as_bytes());
    let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    hex[..32].to_owned()
}

/// Whether an `exec_command` call named a working directory, and how.
pub(super) fn exec_workdir(payload: &Map<String, Value>) -> (bool, Option<String>) {
    let exec = payload
        .get("tool_name")
        .and_then(Value::as_str)
        .is_some_and(|name| py_strip(name).to_lowercase() == "exec_command");
    match payload.get("tool_input").and_then(Value::as_object) {
        Some(input) if exec && input.contains_key("workdir") => (
            true,
            input
                .get("workdir")
                .and_then(Value::as_str)
                .map(str::to_owned),
        ),
        _ => (false, None),
    }
}

/// The code a tool call gets when the working directory it named does not
/// exist.
pub(super) const MISSING_WORKDIR_CODE: &str = "hook_workdir_missing";

/// The working directory a refused tool call named, when that directory does
/// not exist, with the message that says so.
///
/// A directory outside the trusted roots is refused, and the review then runs
/// with no workspace, so a test command that would have run contained asks a
/// person instead and the agent waits out the approval window. When the
/// directory is missing, usually a mistyped path, the command cannot start
/// anywhere, so answering at once with what is wrong costs nothing and lets
/// the agent fix the path. `named` lists the directories the hook named in the
/// order the route settles them (`exec_command` workdir, payload `cwd`, query
/// `workspace`); the first one present is the one that was refused. A call
/// that starts no command, such as a file read or a connector's tool, needs no
/// working directory and is reviewed as usual.
pub(super) fn missing_workdir(
    event: &str,
    payload: &Map<String, Value>,
    rejection: &Rejection,
    named: &[Option<&str>],
) -> Option<String> {
    if event != "PreToolUse"
        || rejection.parameter != "workspace"
        || rejection.reason != "unexpected_root"
        || !starts_a_command(payload)
    {
        return None;
    }
    let path = py_strip(
        named
            .iter()
            .flatten()
            .find(|value| !py_strip(value).is_empty())?,
    );
    if !std::path::Path::new(path).is_absolute() {
        return None;
    }
    let missing = std::fs::symlink_metadata(path)
        .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound);
    missing.then(|| {
        format!(
            "HOL Guard stopped this command because its working directory does not exist: \
             {path}. Check the path and run the command again from a folder that exists."
        )
    })
}

/// Whether a tool call runs a shell command. A call that names no tool counts
/// as one.
fn starts_a_command(payload: &Map<String, Value>) -> bool {
    let name = tool_name(payload);
    is_shell_tool(Some(&name))
        || shell_tool_name(&name)
        || matches!(
            name.to_lowercase().as_str(),
            "exec" | "exec_command" | "functions.exec_command" | UNNAMED_TOOL
        )
}

/// Whether a call from a folder that is gone goes to the ordinary review
/// instead of being refused at once. `app` is the app that made the call,
/// which is not always the one whose route carried it: Cursor uses Claude
/// Code's.
///
/// Claude Code does not run such a command. It moves to a folder that exists
/// and tells the agent, and the next call works. A refusal here comes before
/// that, so the app never moves and every later command is refused too. An
/// app in Watch is recorded and never stopped.
pub(super) fn app_carries_on(config: &ReadConfig, app: &str) -> bool {
    let app = canonical_harness_id(app).unwrap_or(app);
    app == "claude-code" || harness_in_watch(std::path::Path::new(&config.guard_home), app)
}

/// The reservation a referenced payload takes before it is read.
pub(super) const MAX_PAYLOAD_REFERENCE_BYTES: u64 = 5 * 1024 * 1024;
pub(super) const PAYLOAD_REFERENCE_KEY: &str = "guard_payload_ref";

/// The path an out-of-band payload reference names, once its metadata reads
/// as Guard's writer left it: version 1, a path, and a sha256 digest. `None`
/// for an inline payload; `Err` for a reference the daemon must refuse.
pub(super) fn payload_reference(payload: &Map<String, Value>) -> Result<Option<String>, ()> {
    let Some(reference) = payload
        .get(PAYLOAD_REFERENCE_KEY)
        .and_then(Value::as_object)
    else {
        return Ok(None);
    };
    let version_one = match reference.get("version") {
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Number(number)) => number.as_f64() == Some(1.0),
        _ => false,
    };
    let (Some(path), Some(digest)) = (
        reference.get("path").and_then(Value::as_str),
        reference.get("sha256").and_then(Value::as_str),
    ) else {
        return Err(());
    };
    let digest = py_strip(digest).to_lowercase();
    if !version_one
        || digest.len() != 64
        || !digest
            .chars()
            .all(|character| character.is_ascii_hexdigit())
    {
        return Err(());
    }
    Ok(Some(path.to_owned()))
}

/// Python truthiness for a JSON value.
pub(super) fn truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Number(number)) => number.as_f64().is_some_and(|value| value != 0.0),
        Some(Value::String(text)) => !text.is_empty(),
        Some(Value::Array(items)) => !items.is_empty(),
        Some(Value::Object(map)) => !map.is_empty(),
    }
}

/// Why a directory the hook named was refused, under the parameter the
/// route reports it as.
#[derive(Debug, PartialEq)]
pub(super) struct Rejection {
    pub parameter: String,
    pub reason: String,
}

impl Rejection {
    pub(super) fn to_value(&self) -> Value {
        json!({ "parameter": self.parameter, "reason": self.reason })
    }
}

/// The parameter a rejection of this candidate is reported under.
fn reported(parameter: &str) -> &str {
    match parameter {
        "exec-workdir" | "workspace-payload" | "workspace-query" => "workspace",
        other => other,
    }
}

/// The verdicts for every directory one request named.
pub(super) struct Directories {
    verdicts: Vec<Value>,
    unavailable: Option<String>,
}

impl Directories {
    /// Settles each `(parameter, spelling, rule)` that named something.
    pub(super) fn settle(
        guard_home: &str,
        home_dir: &str,
        candidates: &[(&str, Option<String>, Option<&str>)],
    ) -> Self {
        let asked: Vec<DirectoryTrustCandidateV1> = candidates
            .iter()
            .filter_map(|(parameter, value, rule)| {
                value.as_ref().map(|value| DirectoryTrustCandidateV1 {
                    parameter: (*parameter).to_owned(),
                    value: value.clone(),
                    rule: rule.map(str::to_owned),
                })
            })
            .collect();
        let Some(first) = asked.first().map(|candidate| candidate.parameter.clone()) else {
            return Self {
                verdicts: Vec::new(),
                unavailable: None,
            };
        };
        let temp_dir = std::env::temp_dir();
        let temp_dir = temp_dir.to_string_lossy();
        let temp_dir = match temp_dir.trim_end_matches('/') {
            "" => "/",
            trimmed => trimmed,
        };
        let request = DirectoryTrustRequestV1 {
            schema: DIRECTORY_TRUST_REQUEST_SCHEMA.to_owned(),
            request_id: "daemon-hook".to_owned(),
            guard_home: guard_home.to_owned(),
            home_dir: home_dir.to_owned(),
            temp_dir: temp_dir.to_owned(),
            candidates: asked,
        };
        let result = evaluate(&request);
        match result.get("results").and_then(Value::as_array) {
            Some(verdicts) if result["status"] == "ok" => Self {
                verdicts: verdicts.clone(),
                unavailable: None,
            },
            _ => Self {
                verdicts: Vec::new(),
                unavailable: Some(first),
            },
        }
    }

    /// The settled path for one candidate, `None` where it named none.
    pub(super) fn require(&self, parameter: &str) -> Result<Option<String>, Rejection> {
        if let Some(first) = &self.unavailable {
            return Err(Rejection {
                parameter: reported(first).to_owned(),
                reason: DIRECTORY_TRUST_UNAVAILABLE.to_owned(),
            });
        }
        let Some(verdict) = self
            .verdicts
            .iter()
            .find(|verdict| verdict["parameter"] == parameter)
        else {
            return Ok(None);
        };
        if let Some(reason) = verdict.get("reason").and_then(Value::as_str) {
            return Err(Rejection {
                parameter: reported(parameter).to_owned(),
                reason: reason.to_owned(),
            });
        }
        Ok(verdict
            .get("path")
            .and_then(Value::as_str)
            .map(str::to_owned))
    }
}

/// The request body as the daemon's handler reads it, or `None` for a body it
/// reads some other way.
pub(super) fn payload(
    request: &Request<'_>,
    body: &[u8],
) -> Option<Result<Map<String, Value>, ()>> {
    if body.is_empty() {
        return Some(Ok(Map::new()));
    }
    if !request
        .single_header("Content-Type")?
        .contains("application/json")
    {
        return None;
    }
    let text = std::str::from_utf8(body).ok()?;
    // A body serde rejects may still be one `json.loads` reads (`NaN`, a lone
    // surrogate escape); only a body neither reads is refused here.
    Some(match serde_json::from_str::<Value>(text) {
        Ok(Value::Object(payload)) => Ok(payload),
        Ok(_) => Ok(Map::new()),
        Err(_) => Err(()),
    })
}

#[cfg(test)]
#[path = "daemon_edge_hook_admission_tests.rs"]
mod tests;
