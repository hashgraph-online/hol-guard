//! Delivers CIGAR prompt context on the first allowed tool hook for harnesses
//! whose allowing `UserPromptSubmit` hook discards stdout (Grok, Copilot CLI).
//!
//! Copilot CLI ignores everything but a decision on `preToolUse`, and appends
//! a `postToolUse` hook's top-level `additionalContext` to the tool result the
//! model reads, so its note waits for the turn's first allowed `PostToolUse`.
//!
//! Grok drops stdout and `additionalContext` on an allowing `UserPromptSubmit`,
//! but delivers `hookSpecificOutput.additionalContext` on `PreToolUse` directly
//! to the model. When Grok submits an allowed prompt, CIGAR computes the prompt
//! note as usual and stages it here keyed by `(guard_home, harness, session)`.
//! Once the turn's first allowed `PreToolUse` has a finalized response, this
//! module pops the staged note once, rechecks that project context is still
//! enabled for the note's original project, attaches it to
//! `hookSpecificOutput.additionalContext`, records the shown excerpts as seen,
//! and records savings.
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);

use serde_json::{json, Value};

use super::response::add_context;
use super::seen::{self, Session, Span};
use crate::context_assistance_savings as savings;

const MAX_PENDING: usize = 64;
const PENDING_TTL: Duration = Duration::from_secs(180);
/// Copilot CLI's note waits for the first tool call to finish, which can be a
/// long build or test run. Each new prompt still clears the turn's note.
const POST_TOOL_PENDING_TTL: Duration = Duration::from_secs(30 * 60);

/// How long a staged note for `harness` waits for its tool hook.
fn pending_ttl(harness: &str) -> Duration {
    if handoff_event(harness) == "PostToolUse" {
        POST_TOOL_PENDING_TTL
    } else {
        PENDING_TTL
    }
}

/// Harnesses whose allowing `UserPromptSubmit` discards `additionalContext`,
/// so CIGAR stages the prompt note and delivers it on the first allowed tool
/// hook of the turn instead.
pub(crate) fn uses_handoff(harness: &str) -> bool {
    matches!(harness, "grok" | "copilot")
}

/// The tool hook whose reply reaches the model for `harness`: Copilot CLI
/// reads context only from `PostToolUse`, Grok from `PreToolUse`.
pub(crate) fn handoff_event(harness: &str) -> &'static str {
    if harness == "copilot" {
        "PostToolUse"
    } else {
        "PreToolUse"
    }
}

/// Synthetic allowed `UserPromptSubmit` response used to run CIGAR's prompt
/// pipeline without altering the harness's own `UserPromptSubmit` stdout.
pub(super) fn staging_response() -> Value {
    json!({
        "decision": "allow",
        "hookSpecificOutput": { "hookEventName": "UserPromptSubmit" }
    })
}

/// Whether a `UserPromptSubmit` response allowed the prompt (so CIGAR may
/// stage its note for the turn's first `PreToolUse`).
pub(super) fn allows_prompt_staging(response: &Value) -> bool {
    response.get("decision").and_then(Value::as_str) != Some("block")
        && response.get("continue").and_then(Value::as_bool) != Some(false)
}

/// Whether a finalized Grok `PreToolUse` response allows the tool call and can
/// carry `hookSpecificOutput.additionalContext` to the model. In Watch mode, a
/// non-benign tool allow arrives as top-level `decision: "allow"` without
/// `hookSpecificOutput`; `deliver` opens the nested `PreToolUse` allow slot for
/// Grok only when attaching a staged note.
pub(super) fn allows_pretool_context(response: &Value, recording_only: bool) -> bool {
    let top = response.get("decision").and_then(Value::as_str);
    let blocked = matches!(top, Some("block" | "deny"))
        || response.get("continue").and_then(Value::as_bool) == Some(false);
    if blocked {
        return false;
    }
    if response.pointer("/hookSpecificOutput/hookEventName") == Some(&json!("PostToolUse")) {
        // A completed call; only an allow or warn verdict lets the note ride
        // along with the tool's result.
        let action = response.get("policy_action").and_then(Value::as_str);
        return matches!(action, Some("allow" | "warn")) || (recording_only && action.is_none());
    }
    let nested = response
        .pointer("/hookSpecificOutput/permissionDecision")
        .and_then(Value::as_str);
    nested == Some("allow")
        || (recording_only && top == Some("allow") && response.get("hookSpecificOutput").is_none())
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PendingKey {
    guard_home: PathBuf,
    harness: String,
    scope: String,
}

#[derive(Clone, Debug)]
pub(super) struct StagedContext {
    pub(super) project_root: Option<PathBuf>,
    pub(super) session: Option<Session>,
    pub(super) spans: Vec<Span>,
    pub(super) shown: Vec<String>,
}

#[derive(Clone, Debug)]
struct PendingNote {
    generation: u64,
    text: String,
    added: usize,
    context: StagedContext,
    staged_at: Instant,
}

type PendingQueue = Mutex<VecDeque<(PendingKey, PendingNote)>>;

fn pending() -> &'static PendingQueue {
    static PENDING: OnceLock<PendingQueue> = OnceLock::new();
    PENDING.get_or_init(Default::default)
}

fn resolved_session_id(raw: &Value) -> Option<&str> {
    for field in ["session_id", "sessionId", "conversation_id"] {
        if let Some(id) = raw.get(field).and_then(Value::as_str).map(str::trim) {
            if !id.is_empty() {
                return Some(id);
            }
        }
    }
    None
}

/// Use the pending-note session identity for Grok seen history as well.
/// Keep other harnesses' existing session field behavior.
pub(super) fn session_for_prompt(raw: &Value, root: &Path, harness: &str) -> Option<Session> {
    let id = if uses_handoff(harness) {
        resolved_session_id(raw)?
    } else {
        raw.get("session_id")
            .or_else(|| raw.get("sessionId"))?
            .as_str()?
            .trim()
    };
    (!id.is_empty()).then(|| Session {
        root: root.to_path_buf(),
        app: harness.to_owned(),
        id: id.to_owned(),
    })
}

fn scope_key(raw: &Value, cwd: Option<&str>) -> Option<String> {
    if let Some(id) = resolved_session_id(raw) {
        return Some(format!("session:{id}"));
    }
    cwd.map(str::trim)
        .filter(|path| !path.is_empty())
        .map(|path| format!("cwd:{path}"))
}

/// Ensures `savings::noted` sees `session_id` even when Grok sends `sessionId`
/// or `conversation_id`.
pub(super) fn savings_payload(raw: &Value) -> Value {
    let has_session_id = raw
        .get("session_id")
        .and_then(Value::as_str)
        .is_some_and(|id| !id.trim().is_empty());
    if has_session_id {
        return raw.clone();
    }
    let Some(id) = resolved_session_id(raw) else {
        return raw.clone();
    };
    let mut normalized = raw.clone();
    if let Some(object) = normalized.as_object_mut() {
        object.insert("session_id".to_owned(), Value::String(id.to_owned()));
    }
    normalized
}

fn prune_expired(queue: &mut VecDeque<(PendingKey, PendingNote)>, now: Instant) {
    queue.retain(|(key, note)| {
        now.saturating_duration_since(note.staged_at) <= pending_ttl(&key.harness)
    });
}

/// Drops any unconsumed note for this session/workspace scope at the start of
/// a new prompt turn, even if the new prompt is blocked, disabled, or empty.
pub(super) fn clear_scope(guard_home: &Path, raw: &Value, harness: &str, cwd: Option<&str>) {
    if !uses_handoff(harness) {
        return;
    }
    let Some(scope) = scope_key(raw, cwd) else {
        return;
    };
    let key = PendingKey {
        guard_home: guard_home.to_path_buf(),
        harness: harness.to_owned(),
        scope,
    };
    let Ok(mut queue) = pending().lock() else {
        return;
    };
    queue.retain(|(existing, _)| existing != &key);
}

/// Stages a rendered CIGAR note for the next allowed `PreToolUse` of this
/// session, replacing any unconsumed note from an earlier prompt.
pub(super) fn stage(
    guard_home: &Path,
    raw: &Value,
    harness: &str,
    cwd: Option<&str>,
    text: String,
    added: usize,
    context: StagedContext,
) {
    if text.is_empty() || !uses_handoff(harness) {
        return;
    }
    let Some(scope) = scope_key(raw, cwd) else {
        return;
    };
    let key = PendingKey {
        guard_home: guard_home.to_path_buf(),
        harness: harness.to_owned(),
        scope,
    };
    let Ok(mut queue) = pending().lock() else {
        return;
    };
    let now = Instant::now();
    prune_expired(&mut queue, now);
    queue.retain(|(existing, _)| existing != &key);
    while queue.len() >= MAX_PENDING {
        queue.pop_front();
    }
    let generation = NEXT_GENERATION.fetch_add(1, Ordering::Relaxed);
    queue.push_back((
        key,
        PendingNote {
            generation,
            text,
            added,
            context,
            staged_at: now,
        },
    ));
}

/// Stages any `additionalContext` written into `staged` for the turn's first
/// allowed `PreToolUse`.
pub(super) fn stage_from(
    staged: &Value,
    guard_home: &Path,
    raw: &Value,
    harness: &str,
    cwd: Option<&str>,
    context: StagedContext,
) {
    if let Some(text) = staged
        .pointer("/hookSpecificOutput/additionalContext")
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
    {
        stage(
            guard_home,
            raw,
            harness,
            cwd,
            text.to_owned(),
            text.len(),
            context,
        );
    }
}

/// Peeks any staged CIGAR note for this scope without popping it, runs
/// `still_allowed` while the caller's deadline is still active, and discards
/// that exact note generation if project context was revoked. Returns
/// `Some(generation)` only when that eligible note remains staged for [`commit`].
pub(super) fn prepare(
    response: &Value,
    raw: &Value,
    harness: &str,
    guard_home: &Path,
    cwd: Option<&str>,
    recording_only: bool,
    still_allowed: impl FnOnce(Option<&Path>) -> bool,
) -> Option<u64> {
    if !uses_handoff(harness) || !allows_pretool_context(response, recording_only) {
        return None;
    }
    let scope = scope_key(raw, cwd)?;
    let key = PendingKey {
        guard_home: guard_home.to_path_buf(),
        harness: harness.to_owned(),
        scope,
    };
    let (generation, root) = {
        let Ok(mut queue) = pending().lock() else {
            return None;
        };
        prune_expired(&mut queue, Instant::now());
        let (_, note) = queue.iter().find(|(existing, _)| existing == &key)?;
        (note.generation, note.context.project_root.clone())
    };
    if !still_allowed(root.as_deref()) {
        if let Ok(mut queue) = pending().lock() {
            queue.retain(|(existing, note)| existing != &key || note.generation != generation);
        }
        return None;
    }
    Some(generation)
}

/// Pops the already-prepared staged note matching `expected_generation` and
/// attaches it strictly in memory (leaving any replacement note staged),
/// persisting CIGAR savings on a detached background thread.
pub(super) fn commit(
    response: &mut Value,
    raw: &Value,
    harness: &str,
    guard_home: &Path,
    cwd: Option<&str>,
    recording_only: bool,
    expected_generation: u64,
) {
    if !uses_handoff(harness) || !allows_pretool_context(response, recording_only) {
        return;
    }
    let Some(scope) = scope_key(raw, cwd) else {
        return;
    };
    let key = PendingKey {
        guard_home: guard_home.to_path_buf(),
        harness: harness.to_owned(),
        scope,
    };
    let note = {
        let Ok(mut queue) = pending().lock() else {
            return;
        };
        prune_expired(&mut queue, Instant::now());
        queue
            .iter()
            .position(|(existing, note)| existing == &key && note.generation == expected_generation)
            .and_then(|index| queue.remove(index))
            .map(|(_, note)| note)
    };
    if let Some(note) = note {
        attach_note(response, raw, harness, guard_home, note, true);
    }
}

/// Pops the staged CIGAR note for this session, verifies project context is
/// still permitted for the note's original project, and attaches it to a
/// finalized allowed `PreToolUse` response while marking shown excerpts seen
/// and recording CIGAR savings.
pub(super) fn deliver(
    response: &mut Value,
    raw: &Value,
    harness: &str,
    guard_home: &Path,
    cwd: Option<&str>,
    recording_only: bool,
    still_allowed: impl FnOnce(Option<&Path>) -> bool,
) {
    if !uses_handoff(harness) || !allows_pretool_context(response, recording_only) {
        return;
    }
    let Some(scope) = scope_key(raw, cwd) else {
        return;
    };
    let key = PendingKey {
        guard_home: guard_home.to_path_buf(),
        harness: harness.to_owned(),
        scope,
    };
    let note = {
        let Ok(mut queue) = pending().lock() else {
            return;
        };
        prune_expired(&mut queue, Instant::now());
        queue
            .iter()
            .position(|(existing, _)| existing == &key)
            .and_then(|index| queue.remove(index))
            .map(|(_, note)| note)
    };
    let Some(note) = note else {
        return;
    };
    if !still_allowed(note.context.project_root.as_deref()) {
        return;
    }
    attach_note(response, raw, harness, guard_home, note, false);
}

fn attach_note(
    response: &mut Value,
    raw: &Value,
    harness: &str,
    guard_home: &Path,
    note: PendingNote,
    async_savings: bool,
) {
    if harness == "copilot" {
        add_top_level_context(response, &note.text);
    } else if response.get("hookSpecificOutput").is_none() {
        if let Some(object) = response.as_object_mut() {
            object.insert(
                "hookSpecificOutput".to_owned(),
                json!({
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "allow",
                }),
            );
        }
    }
    if harness != "copilot" {
        add_context(response, &note.text);
    }
    if let Some(session) = note.context.session.as_ref() {
        seen::remember(session, &note.context.spans);
    }
    let payload = savings_payload(raw);
    if async_savings {
        let home = guard_home.to_path_buf();
        let app = harness.to_owned();
        let added = note.added;
        let shown = note.context.shown;
        let _ = std::thread::Builder::new()
            .name("hol-guard-cigar-savings".to_owned())
            .spawn(move || savings::noted(&home, &payload, &app, added, shown));
    } else {
        savings::noted(
            guard_home,
            &payload,
            harness,
            note.added,
            note.context.shown,
        );
    }
}

/// Copilot CLI reads a `postToolUse` hook's context from the top-level
/// `additionalContext` field only.
fn add_top_level_context(response: &mut Value, text: &str) {
    let Some(object) = response.as_object_mut() else {
        return;
    };
    let joined = match object.get("additionalContext").and_then(Value::as_str) {
        Some(existing) if !existing.is_empty() => format!("{existing}\n\n{text}"),
        _ => text.to_owned(),
    };
    object.insert("additionalContext".to_owned(), Value::String(joined));
}

/// Drops any staged note for `harness`'s session `id` when the session resets.
pub(super) fn clear(harness: &str, id: &str) {
    if !uses_handoff(harness) || id.trim().is_empty() {
        return;
    }
    let scope = format!("session:{}", id.trim());
    let Ok(mut queue) = pending().lock() else {
        return;
    };
    queue.retain(|(key, _)| key.harness != harness || key.scope != scope);
}

#[cfg(test)]
#[path = "context_assistance_prompt_pretool_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "context_assistance_prompt_pretool_copilot_tests.rs"]
mod copilot_tests;
