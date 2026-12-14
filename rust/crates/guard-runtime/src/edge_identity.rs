use guard_contracts::GuardHookEnvelopeV2;
use guard_policy_snapshot::PolicySnapshotV3;
use serde_json::Value;
use sha2::{Digest, Sha256};

pub(super) const MAX_HARNESS_BYTES: usize = 64;
pub(super) const MAX_EVENT_BYTES: usize = 64;
pub(super) const MAX_PATH_BYTES: usize = 32 * 1024;

/// The edge echoes the envelope's request id verbatim on the result and on
/// the receipt, so a caller that mints an id can tell this request's answer
/// from another request's. A caller sees the guarantee through this feature.
pub(crate) const REQUEST_BINDING_FEATURE: &str = "edge-request-binding-v1";

pub(super) fn request_id_is_safe(value: &str) -> bool {
    let opaque_token = !value.is_empty()
        && value.len() <= 256
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_' | b'.')
        });
    let compact_uuid = value.len() == 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    let dashed_uuid = value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            matches!(index, 8 | 13 | 18 | 23)
                .then_some(byte == b'-')
                .unwrap_or_else(|| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        });
    opaque_token || compact_uuid || dashed_uuid
}

pub(super) fn request_payload_identity(
    payload: &Value,
    harness: &str,
    event: &str,
) -> Result<Value, String> {
    let Some(record) = payload.as_object() else {
        return Err("native_hook_payload_invalid".to_owned());
    };
    // Event aliases, adapter timestamps and the HTTP deadline hint are
    // transport metadata, not request semantics. Event aliases are validated by
    // `authoritative_event`, then omitted here so a harness spelling change
    // cannot change an otherwise identical request. Timestamps are removed
    // only at the envelope root: a nested timestamp may be an actual tool
    // argument and must remain part of the action commitment.
    let mut identity = record.clone();
    for key in [
        "event",
        "eventName",
        "hook_event_name",
        "hookEventName",
        "hook_name",
        "hookName",
        "timestamp",
        "timestamp_ms",
        "timestampMs",
        "created_at",
        "createdAt",
        "received_at",
        "receivedAt",
        "guard_remaining_ms",
        // A transition probe only asks Guard to echo the receipt it produced,
        // and its operation id is minted per call. Committing it gave every
        // probed retry a new anchor, so an approval never reached the retry.
        // The request id it carries reaches the envelope on its own.
        "guard_transition_probe",
    ] {
        identity.remove(key);
    }
    // Each Codex hook bridge stamps its own process and wait budget. A retry
    // starts another bridge, and live-decision revalidates the prepared input
    // without the HTTP hint. None of these fields changes the reviewed action.
    // Keep nested tool arguments and other harnesses' fields committed.
    if harness == "codex" && event == "PreToolUse" {
        identity.remove(crate::codex_hook_bridge::BROWSER_WAIT_PROCESS_KEY);
        identity.remove(crate::codex_hook_bridge::BROWSER_WAIT_TIMEOUT_KEY);
    }
    // A retry of an unchanged action mints a new transport call ID: Pi's
    // `tool_call_id`, and the `tool_use_id` Claude Code, Codex and Cursor stamp
    // on each tool-use block the model emits. Claude Code also stamps the user
    // turn as `prompt_id` and Codex as `turn_id`, Cursor stamps every attempt
    // with a fresh `generation_id`, the request id its own adapter documents,
    // and ZCode moves `tool_use_id`, `toolCallId` and `turnId` together; the
    // retry an approval unblocks comes in the turn after the user answers. Dropping them
    // lets an Allow once approval reach the agent's own retry. Nested tool
    // arguments and session identity stay in the commitment, and a request
    // without a session keeps the IDs.
    let session_bound = session_identity_keys(harness).iter().any(|key| {
        identity
            .get(*key)
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty())
    });
    if event == "PreToolUse" && session_bound {
        for key in transport_call_id_keys(harness) {
            identity.remove(*key);
        }
        drop_retry_label(&mut identity, harness);
    }
    Ok(Value::Object(identity))
}

/// Claude Code's shell tools: `Bash`, and `PowerShell`, which Claude Code uses
/// on Windows (always when Git Bash is not installed). Both take the same
/// model-written `description` next to `command`.
const CLAUDE_LABELLED_SHELL_TOOLS: [&str; 2] = ["Bash", "PowerShell"];

/// Claude Code's shell tools carry a `description`: a label the model writes
/// for the person watching, which the shell never sees. The agent often words
/// it differently on the retry an approval unblocks, so committing it sent an
/// unchanged command back to review. On Windows that made every Allow once
/// miss its PowerShell retry and queue a new review in a loop (#9416). Only
/// that one field of those tools is dropped; `command`, `timeout`,
/// `run_in_background` and the sandbox switch stay in the commitment.
fn drop_retry_label(identity: &mut serde_json::Map<String, Value>, harness: &str) {
    if harness != "claude-code"
        || !identity
            .get("tool_name")
            .and_then(Value::as_str)
            .is_some_and(|tool| CLAUDE_LABELLED_SHELL_TOOLS.contains(&tool))
    {
        return;
    }
    if let Some(input) = identity
        .get_mut("tool_input")
        .and_then(Value::as_object_mut)
    {
        if input.get("description").is_some_and(Value::is_string) {
            input.remove("description");
        }
    }
}

/// The root payload keys that carry a harness's own session identity.
///
/// Cursor never sends `session_id`: its hook payload spells the session
/// `conversation_id`, the field `hook_authority_state_op` already keys Cursor
/// pending and allow state by, and stamps every attempt with a fresh
/// `generation_id`. Reading only `session_id` left the Cursor retry guard
/// unreachable, so a Cursor retry kept its moving `generation_id` and could
/// never reach the approval the user had just given.
pub(crate) fn session_identity_keys(harness: &str) -> &'static [&'static str] {
    match harness {
        "cursor" => &["session_id", "conversation_id", "conversationId"],
        _ => &["session_id"],
    }
}

/// The root payload keys a harness's retry replaces for the same action.
fn transport_call_id_keys(harness: &str) -> &'static [&'static str] {
    match harness {
        "pi" | "omp" => &["tool_call_id"],
        "claude-code" => &["tool_use_id", "prompt_id"],
        // Codex names the turn `turn_id`. A request whose hook stopped
        // waiting is retried in a later turn, after the user answers, so
        // keeping it stranded every Allow once given after the agent moved on.
        "codex" => &["tool_use_id", "turn_id"],
        // Cursor's own request id, the field `PROVEN_REQUEST_ID_FIELDS` pairs
        // its pre- and post-execution evidence by. It moves on every attempt,
        // so an identical retry never reached the approval the user gave.
        "cursor" => &["generation_id", "tool_use_id"],
        // ZCode spells the same tool call twice, `tool_use_id` and
        // `toolCallId`, and stamps the surrounding turn as `turnId`. All three
        // move on every attempt, so no ZCode approval could be reused and an
        // unchanged retry asked again as a reapproval.
        "zcode" => &["tool_use_id", "toolCallId", "turnId"],
        _ => &[],
    }
}

/// True when the snapshot's own `generation` agrees with the claimed one.
pub(crate) fn policy_generation_matches(snapshot: &Value, generation: u64) -> bool {
    generation != 0 && snapshot.get("generation").and_then(Value::as_u64) == Some(generation)
}

fn claimed_field(snapshot: &Value, key: &str) -> Value {
    snapshot
        .as_object()
        .and_then(|value| value.get(key))
        .cloned()
        .unwrap_or(Value::Null)
}

fn claimed_scope_digest(snapshot: &Value) -> Value {
    snapshot
        .as_object()
        .and_then(|value| value.get("scope_contract"))
        .and_then(Value::as_object)
        .and_then(|scope| scope.get("scope_digest"))
        .cloned()
        .unwrap_or(Value::Null)
}

pub(crate) fn stable_policy_identity(snapshot: &Value, generation: u64) -> Value {
    serde_json::json!({
        "generation": generation,
        "policy_digest": claimed_field(snapshot, "policy_digest"),
        "rule_digest": claimed_field(snapshot, "rule_digest"),
        "runtime_identity": claimed_field(snapshot, "runtime_identity"),
        "scope_digest": claimed_scope_digest(snapshot),
    })
}

/// Effective-policy entries the publisher merges from what the agent has been
/// observed doing rather than from configuration. They accumulate while the
/// agent works, so they republish the snapshot on their own, and the publisher
/// merges them with a stricter-wins rule: they can only tighten an action, and
/// a tightening that matters is already applied by the fresh evaluation that
/// precedes any approval lookup.
const OBSERVED_POLICY_KEYS: [&str; 3] = [
    "mcp_provider_actions",
    "mcp_provider_catalog_hash",
    "mcp_tool_actions",
];

const ANCHOR_DIGEST_FAILED: &str = "native_hook_review_anchor_digest_failed";

/// The part of a policy snapshot that can decide a verdict, without the
/// snapshot bookkeeping that moves on its own. `request_identity` keeps the
/// whole snapshot identity; only a one-time review approval is anchored to
/// this narrower identity, so an identical retry still matches after a
/// republish that changed nothing a verdict depends on.
pub(crate) fn verdict_policy_identity(
    snapshot: Option<&PolicySnapshotV3>,
    claimed: &Value,
) -> Result<Value, String> {
    let Some(snapshot) = snapshot else {
        // Nothing authenticated to read: keep the whole published identity
        // rather than widen what a retry may be matched against.
        return Ok(serde_json::json!({
            "authority": "claimed",
            "policy_digest": claimed_field(claimed, "policy_digest"),
            "rule_digest": claimed_field(claimed, "rule_digest"),
            "runtime_identity": claimed_field(claimed, "runtime_identity"),
            "scope_digest": claimed_scope_digest(claimed),
        }));
    };
    let mut configured_policy = serde_json::to_value(&snapshot.effective_policy)
        .map_err(|_| ANCHOR_DIGEST_FAILED.to_owned())?;
    let entries = configured_policy
        .as_object_mut()
        .ok_or_else(|| ANCHOR_DIGEST_FAILED.to_owned())?;
    for key in OBSERVED_POLICY_KEYS {
        entries.remove(key);
    }
    let business_policy = serde_json::to_value(&snapshot.business_policy)
        .map_err(|_| ANCHOR_DIGEST_FAILED.to_owned())?;
    Ok(serde_json::json!({
        "authority": "snapshot",
        "business_policy": business_policy,
        // The extension set's own content digest, not its revision counters:
        // the counters move when the set is republished unchanged.
        "command_extensions": snapshot
            .command_extensions
            .as_ref()
            .map(|binding| binding.effective_digest.as_str()),
        "configured_policy": configured_policy,
        "mode": snapshot.mode,
        "rule_digest": snapshot.rule_digest,
        "runtime_identity": snapshot.runtime_identity,
        "scope_digest": snapshot.scope_contract.scope_digest,
    }))
}

pub(super) fn canonical_identity_digest(value: &Value, error_code: &str) -> Result<String, String> {
    let canonical =
        guard_policy_snapshot::canonical_json_bytes(value).map_err(|_| error_code.to_owned())?;
    Ok(hex::encode(Sha256::digest(&canonical)))
}

/// Fence a one-time review approval to the action, its full source and the
/// part of policy that can decide a verdict. The snapshot `generation` and
/// `policy_digest` are deliberately absent: both move whenever the publisher
/// republishes, including for observed state that cannot weaken a verdict, and
/// a moved anchor strands the approval the identical retry was meant to find.
pub(crate) fn review_anchor_digest(
    envelope: &GuardHookEnvelopeV2,
    snapshot: Option<&PolicySnapshotV3>,
) -> Result<String, String> {
    const FAILED: &str = "native_hook_review_anchor_digest_failed";
    let harness = super::canonical_harness(&envelope.harness)?;
    let event = super::authoritative_event(envelope)?;
    let payload = request_payload_identity(&envelope.raw_payload, &harness, &event)?;
    let value = serde_json::json!({
        "schema": "guard-native-review-anchor.v1",
        "version": 1,
        "event": event,
        "harness": harness,
        "payload": payload,
        "policy": verdict_policy_identity(snapshot, &envelope.policy_snapshot)?,
        "source": super::request_source(envelope, FAILED)?,
    });
    canonical_identity_digest(&value, FAILED)
}
