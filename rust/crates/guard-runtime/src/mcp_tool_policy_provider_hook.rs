//! BP-T127: cached provider answers for a browser MCP call that reaches the hook without the relay.
//!
//! The relay and the in-process MCP policy pass apply the provider floor to a browser call's target
//! origin. A harness that calls the same browser tool through its own hook skipped it, so a site a
//! connected provider flagged was reviewed on one route and not on the other. The hook chain now
//! asks the same floor ([`super::floor`]) after its own layers:
//! - It reads the provider signal cache in the Guard store and nothing else. With no shipped
//!   provider it returns before it opens anything, and every failure to read keeps the result.
//! - A provider review raises the result to `review`, which keeps Allow once and Always allow, and
//!   a saved allow for the exact call keeps answering it. An enforced provider block makes it
//!   `block`. Provider evidence only tightens: an allow, a review or a block Guard already holds is
//!   never loosened, and a call Guard already blocks is not asked about.
//! - The call's noise session is the harness session, hashed to a session id, so a verified
//!   `caution` stops asking past the session cap as on the relay. A payload with no session id
//!   asks on every call, as a relayed call with none does.
//! - The session counts a review only once it is shown. The floor holds the call's count under
//!   its session, and the count is committed ([`count_shown`]) only when a provider review for
//!   that call is queued for the user: by the direct hook, or by the daemon's queue write when
//!   the direct hook defers to the native edge route. A review a saved decision or an
//!   approve-once spend answers, and an approval request that re-evaluates the call, never
//!   commit, so a review the user never saw does not use up the cap. A held count is keyed by the
//!   session and the harness's tool call id, so parallel calls and other tools in the session
//!   keep each other's counts; a call with no id shares one slot in its session.
//! - The held call also keeps the provider signals that raised its review ([`held_signals`]), so
//!   the queued row names the provider the way a relayed row does. Allowing that row then counts
//!   as an allow-through of the provider's reason, which is what the card's quiet offer reads.
//! - The hook route reads the provider cache through the Guard store. It opens a store that
//!   exists and never creates one. The floor then queues a lookup for an origin with no fresh
//!   answer and records the decision's provider effect for the noise view, as the relay does.

use guard_command::effect_decision::GuardAction;
use guard_command::provider_integration_compile::CompiledProviderIntegrationV1;
use guard_contracts::{GuardHookEnvelopeV2, PreToolResultV1};
use rusqlite::Connection;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;

use super::{floor, managed_policy_source, now_ms, Floor, PROVIDER_REVIEW_SOURCE};
use crate::local_store_read::STORE_FILE_NAME;
use crate::managed_policy_load::load_managed_policy;
use crate::mcp_tool_policy_decision::Current;
use crate::policy_decision_lookup_op::open_lookup_connection;
use crate::policy_enforcement::ActionFloor;
use crate::provider_integration_fixture::served_providers;
use crate::provider_integration_managed::{managed_settings, ManagedProviderSettings};
use crate::provider_noise_session::{NoiseCall, MAX_SESSIONS};

/// The payload fields a harness names its session in, in the order they are read.
const SESSION_FIELDS: [&str; 2] = ["session_id", "conversation_id"];
/// The payload fields a harness names one tool call in, in the order they are read.
const CALL_FIELDS: [&str; 3] = ["tool_use_id", "call_id", "tool_call_id"];

/// One held count's key: the noise session and the harness's id for the call, when it sends one.
type Held = (String, Option<String>);

/// What a call's provider review left until it is queued: the session count to commit and the
/// provider signals that raised it.
struct HeldReview {
    noise: Option<NoiseCall>,
    signals: Vec<String>,
}

/// The provider review each call raised, held until that review is queued for the user. A review
/// is held only for a call that names its session.
static PENDING: Mutex<BTreeMap<Held, HeldReview>> = Mutex::new(BTreeMap::new());

/// Holds `review` for the call, replacing what an earlier evaluation of the same call held.
/// `None` drops it.
fn hold(session: Option<&str>, call: Option<&str>, review: Option<HeldReview>) {
    let (Some(session), Ok(mut pending)) = (session, PENDING.lock()) else {
        return;
    };
    let key = (session.to_owned(), call.map(str::to_owned));
    pending.remove(&key);
    if let Some(review) = review {
        while pending.len() >= MAX_SESSIONS {
            pending.pop_first();
        }
        pending.insert(key, review);
    }
}

/// Holds `signals` for a call as its floor would, for a queue test that has no provider store.
#[cfg(test)]
pub(crate) fn hold_signals_for_test(session: &str, call: Option<&str>, signals: Vec<String>) {
    hold(
        Some(session),
        call,
        Some(HeldReview {
            noise: None,
            signals,
        }),
    );
}

/// The provider signals (`provider-integration-review:<provider id>`) behind the review the call
/// holds, for the queued row's `risk_signals`. Empty for a call that holds none. Reading them
/// leaves the held review in place for [`count_shown`].
pub(crate) fn held_signals(session: Option<&str>, call: Option<&str>) -> Vec<String> {
    let Some(session) = session else {
        return Vec::new();
    };
    let key = (session.to_owned(), call.map(str::to_owned));
    PENDING
        .lock()
        .ok()
        .and_then(|pending| pending.get(&key).map(|held| held.signals.clone()))
        .unwrap_or_default()
}

/// Commits the count the call held, once a provider review is queued for the user:
/// `reason_code` is the queued review's. Any other review, and a call with no held count, writes
/// nothing.
pub(crate) fn count_shown(session: Option<&str>, call: Option<&str>, reason_code: Option<&str>) {
    if reason_code != Some(PROVIDER_REVIEW_SOURCE) {
        return;
    }
    let Some(session) = session else {
        return;
    };
    let key = (session.to_owned(), call.map(str::to_owned));
    let held = PENDING
        .lock()
        .ok()
        .and_then(|mut pending| pending.remove(&key));
    if let Some(noise) = held.and_then(|held| held.noise) {
        noise.commit();
    }
}

/// `result` with the cached provider answers for the hook call's browser target applied.
pub(crate) fn apply_to_envelope(
    envelope: &GuardHookEnvelopeV2,
    harness: &str,
    result: PreToolResultV1,
) -> PreToolResultV1 {
    let session = session_id(harness, &envelope.raw_payload);
    let providers = served_providers();
    if providers.is_empty() || !asked(&result) {
        return result;
    }
    let Some(origin) = target_origin(harness, &envelope.raw_payload) else {
        return result;
    };
    let store = Path::new(&envelope.source.guard_home).join(STORE_FILE_NAME);
    // A Guard home with no store has no cached answer, and this route never creates one.
    if !store.is_file() {
        return result;
    }
    let Some(connection) = store
        .to_str()
        .and_then(|store| open_lookup_connection(store).ok())
    else {
        return result;
    };
    let managed = managed_settings(&load_managed_policy(&managed_policy_source()));
    let call = HookCall {
        connection: &connection,
        providers,
        managed: managed.as_ref(),
        origin: &origin,
        session,
        call_id: call_id(&envelope.raw_payload),
        now_ms: now_ms(),
    };
    with_floor(&call, result)
}

/// One hook call's provider question.
pub(crate) struct HookCall<'a> {
    pub(crate) connection: &'a Connection,
    pub(crate) providers: &'a [CompiledProviderIntegrationV1],
    pub(crate) managed: Option<&'a ManagedProviderSettings>,
    pub(crate) origin: &'a str,
    pub(crate) session: Option<String>,
    /// The harness's id for this tool call, which keys its held count.
    pub(crate) call_id: Option<String>,
    pub(crate) now_ms: u64,
}

/// `result` with the floor applied. The call's provider review count is held, not written: the
/// hook writes it through [`count_shown`] once it shows the review.
pub(crate) fn with_floor(call: &HookCall<'_>, result: PreToolResultV1) -> PreToolResultV1 {
    let session = call.session.as_deref();
    let call_id = call.call_id.as_deref();
    hold(session, call_id, None);
    let Some(action) = guard_action(&result.minimum_action) else {
        return result;
    };
    if !asked(&result) {
        return result;
    }
    let noise = NoiseCall::open(call.session.as_deref());
    let floored = floor(&Floor {
        connection: call.connection,
        providers: call.providers,
        managed: call.managed,
        origin: call.origin,
        // The hook holds no page inventory; the script question is the relay's (BP-T086).
        scripts: &[],
        now_ms: call.now_ms,
        current: Current {
            action,
            source: result.reason_code.clone(),
            signals: Vec::new(),
            summary: result.reason.clone(),
            risk_categories: Vec::new(),
        },
        noise: noise.as_ref(),
    });
    let signals: Vec<String> = floored
        .signals
        .iter()
        .filter(|signal| signal.starts_with("provider-integration-"))
        .cloned()
        .collect();
    let raised = raise(result, &floored);
    if ActionFloor::parse(&raised.minimum_action) == Some(ActionFloor::Review) {
        hold(session, call_id, Some(HeldReview { noise, signals }));
    }
    raised
}

/// Whether the floor is asked about `result`: a submitted prompt is not a browser call, and a
/// call Guard already blocks gains nothing from a provider.
fn asked(result: &PreToolResultV1) -> bool {
    result.action.event != "UserPromptSubmit"
        && ActionFloor::parse(&result.minimum_action)
            .is_some_and(|action| action < ActionFloor::Block)
}

/// The origin a browser MCP call acts on, read the way the hook's browser review reads it.
fn target_origin(harness: &str, payload: &Value) -> Option<String> {
    let call = guard_command::browser_hook_mcp::hook_browser_mcp_call(harness, payload)?;
    let Value::Object(arguments) = &call.arguments else {
        return None;
    };
    let intent = crate::mcp_proxy_projection::browser_intent(call.artifact, arguments)?;
    intent
        .get("target_origin")
        .and_then(Value::as_str)
        .map(str::to_owned)
}

/// The call's noise session: the harness and its session id, hashed to the 32 lowercase hex
/// characters a session id takes. A blank or missing session id names none.
pub(crate) fn session_id(harness: &str, payload: &Value) -> Option<String> {
    session_id_of(harness, payload.as_object()?)
}

/// [`session_id`] for a payload already read as an object.
pub(crate) fn session_id_of(harness: &str, payload: &Map<String, Value>) -> Option<String> {
    let session = SESSION_FIELDS.iter().find_map(|field| {
        payload
            .get(*field)
            .and_then(Value::as_str)
            .filter(|session| !session.trim().is_empty())
    })?;
    let mut digest = Sha256::new();
    digest.update(b"guard.hook-provider-noise-session.v1\0");
    digest.update(harness.as_bytes());
    digest.update([0]);
    digest.update(session.as_bytes());
    Some(hex::encode(&digest.finalize()[..16]))
}

/// The harness's id for one tool call, when the payload names one.
pub(crate) fn call_id(payload: &Value) -> Option<String> {
    call_id_of(payload.as_object()?)
}

/// [`call_id`] for a payload already read as an object.
pub(crate) fn call_id_of(payload: &Map<String, Value>) -> Option<String> {
    CALL_FIELDS.iter().find_map(|field| {
        payload
            .get(*field)
            .and_then(Value::as_str)
            .filter(|call| !call.trim().is_empty())
            .map(str::to_owned)
    })
}

fn guard_action(action: &str) -> Option<GuardAction> {
    Some(match ActionFloor::parse(action)? {
        ActionFloor::Allow => GuardAction::Allow,
        ActionFloor::Warn => GuardAction::Warn,
        ActionFloor::Review => GuardAction::Review,
        ActionFloor::RequireReapproval => GuardAction::RequireReapproval,
        ActionFloor::SandboxRequired => GuardAction::SandboxRequired,
        ActionFloor::Block => GuardAction::Block,
    })
}

fn wire(action: GuardAction) -> &'static str {
    match action {
        GuardAction::Allow => "allow",
        GuardAction::Warn => "warn",
        GuardAction::Review => "review",
        GuardAction::RequireReapproval => "require-reapproval",
        GuardAction::SandboxRequired => "sandbox-required",
        GuardAction::Block => "block",
    }
}

/// `result` raised to the floored action with the provider's reason. A floor that raised nothing
/// leaves `result` as it was.
fn raise(mut result: PreToolResultV1, floored: &Current) -> PreToolResultV1 {
    let raised = wire(floored.action);
    let (Some(to), Some(minimum)) = (
        ActionFloor::parse(raised),
        ActionFloor::parse(&result.minimum_action),
    ) else {
        return result;
    };
    if to <= minimum {
        return result;
    }
    result.minimum_action = raised.into();
    if ActionFloor::parse(&result.policy_action).is_none_or(|policy| policy < to) {
        result.policy_action = raised.into();
    }
    result.decision = "deny".into();
    result.explicitly_benign = false;
    result.reason_code = floored.source.clone();
    result.reason = floored.summary.clone();
    result
}
