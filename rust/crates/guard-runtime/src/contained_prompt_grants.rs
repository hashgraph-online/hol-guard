//! The resident's half of prompt read grants: it records the paths an
//! allowed prompt names, and the contained sink reads them back for the same
//! session. The grant rules live in `guard_command::contained_prompt_reads`.
//!
//! Grants are recorded only while contained entry is on for the harness, so
//! with it off nothing is written and every contained run reads what it read
//! before.

use std::path::Path;

use guard_command::contained_prompt_reads;
use guard_contracts::GuardHookEnvelopeV2;
use serde_json::Value;

/// The keys a harness spells its prompt with, as the prompt review reads it.
const PROMPT_KEYS: [&str; 3] = ["prompt", "user_prompt", "userPrompt"];

/// The session `payload` belongs to in `harness`, if it names one.
pub(crate) fn session_of<'a>(harness: &str, payload: &'a Value) -> Option<&'a str> {
    crate::edge::session_identity_keys(harness)
        .iter()
        .find_map(|key| payload.get(*key).and_then(Value::as_str))
        .filter(|session| !session.is_empty())
}

/// Record what an allowed `UserPromptSubmit` names. A prompt Guard did not
/// send grants nothing, and a failed write only leaves the run without the
/// grant: the read then fails inside the sandbox with an ordinary error.
pub(crate) fn record(
    envelope: &GuardHookEnvelopeV2,
    harness: &str,
    event: &str,
    result: &Value,
    guard_home: Option<&Path>,
) {
    let Some(guard_home) = guard_home else {
        return;
    };
    if event != "UserPromptSubmit"
        || result.get("minimum_action").and_then(Value::as_str) != Some("allow")
        || !guard_command::contained_entry::enabled(Some(guard_home), harness)
    {
        return;
    }
    let payload = &envelope.raw_payload;
    let Some(session) = session_of(harness, payload) else {
        return;
    };
    let Some(prompt) = PROMPT_KEYS
        .iter()
        .find_map(|key| payload.get(*key).and_then(Value::as_str))
    else {
        return;
    };
    let Some(cwd) =
        (envelope.source.cwd.as_deref()).or_else(|| payload.get("cwd").and_then(Value::as_str))
    else {
        return;
    };
    let home = Path::new(&envelope.source.home_dir);
    let roots =
        contained_prompt_reads::roots_in(prompt, Path::new(cwd), Some(home), Some(guard_home));
    let _ = contained_prompt_reads::record(guard_home, harness, session, &roots);
}

/// What the user's prompts granted the session `payload` belongs to.
pub(crate) fn granted(guard_home: &Path, harness: &str, payload: &Value) -> Vec<String> {
    session_of(harness, payload)
        .map(|session| contained_prompt_reads::granted(guard_home, harness, session))
        .unwrap_or_default()
        .into_iter()
        .filter_map(|root| root.to_str().map(str::to_owned))
        .collect()
}

/// What a contained run of the session `payload` belongs to shares with
/// the session while contained entry is on: the paths the user's own prompts
/// named, read-only, and one `$TMPDIR`, so a file one call leaves there is
/// still there for the next. The backends check each again. With entry off,
/// or with no session to name, the run shares nothing. Under the strict
/// broker profile (GSB-T162) there is no shared `$TMPDIR`: each run keeps
/// its temporary files in its own private directory, so nothing one call
/// leaves there reaches the next.
pub(crate) fn session_inputs(
    entry: bool,
    guard_home: &Path,
    harness: &str,
    payload: &serde_json::Map<String, Value>,
) -> (Vec<String>, Option<String>) {
    if !entry {
        return (Vec::new(), None);
    }
    let payload = Value::Object(payload.clone());
    let tmp = (!strict_profile(guard_home, harness))
        .then(|| session_of(harness, &payload))
        .flatten()
        .and_then(|session| guard_command::contained_session_tmp::create(harness, session))
        .and_then(|tmp| tmp.to_str().map(str::to_owned));
    (granted(guard_home, harness, &payload), tmp)
}

/// Whether the broker gate runs `harness` under the strict profile.
fn strict_profile(guard_home: &Path, harness: &str) -> bool {
    guard_egress_broker::gate::enabled(guard_home, harness)
        .is_some_and(|(profile, _)| profile == guard_egress_broker::Profile::Strict)
}

#[cfg(test)]
#[path = "contained_prompt_grants_tests.rs"]
mod tests;
