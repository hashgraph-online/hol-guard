//! Cached provider answers on an MCP browser call (BP-T123, PRD 6.6).
//!
//! The MCP tool-call policy pass asks this module for the provider floor of a browser call that
//! names a target origin. It reads the provider signal cache in the Guard store and nothing else:
//! no lookup, no network and no wait on the worker (BP-T124). With no shipped provider it returns
//! the recommendation unchanged before it opens anything.
//!
//! The floor is applied to the current recommendation before saved authority is composed:
//! - A provider review raises the recommendation to `review`. A review still offers Allow once and
//!   Always allow, and a saved allow for the exact call keeps answering it, as the approval
//!   invariant requires (`docs/guard/approval-invariant.md`).
//! - An enforced provider block makes the recommendation `block`. A block is terminal, so it wins
//!   over a saved approval without deleting it.
//!
//! Provider evidence only tightens: the result is never less restrictive than the recommendation it
//! was given. Every failure to read the cache keeps the recommendation as it was.
//!
//! A connected provider with no live answer for the origin gets a lookup request in the queue
//! (`provider_integration_queue`), which the daemon's lookup pass drains off the decision path. The
//! answer applies from the next call on that origin.
//!
//! A provider answer that raised a review or block, would have under `observe`, or was quieted to
//! a finding is recorded for the noise view (`provider_integration_noise`, BP-T182). While a
//! capability only records findings, its answers are also compared with Guard's own decision
//! (`provider_integration_compared`, BPN-T100).
//!
//! Queueing and recording wait at most [`QUEUE_BUSY_WAIT`] together for the store. What cannot be
//! written is dropped and never changes the decision.

use guard_command::effect_decision::GuardAction;
use guard_command::provider_integration_compile::CompiledProviderIntegrationV1;
use guard_contracts::{
    BrowserAutomationIntentV1, McpPolicyLookupInputV1, McpToolPolicySubjectV1,
    ProviderCapabilityV1, ProviderConnectionStateV1, ProviderVerdictV1,
};
use guard_provider_integrations::noise::{BaselineDecision, NoiseLedger, ProviderEffect};
use rusqlite::Connection;
use std::time::{Duration, Instant};

use crate::local_store_read::require_store_path;
use crate::managed_policy_load::{load_managed_policy, ManagedPolicySource};
use crate::mcp_tool_policy_decision::Current;
use crate::mcp_tool_policy_flow::Ctx;
use crate::policy_decision_lookup_op::{open_lookup_connection, LookupConnection};
use crate::provider_integration_compared::compared_answers;
use crate::provider_integration_decide::{decide, DecideProvider, DecideRequest, ProviderDecision};
use crate::provider_integration_fixture::served_providers;
use crate::provider_integration_managed::{managed_settings, ManagedProviderSettings};
use crate::provider_integration_noise::{allowed_through_reviews, EffectRecord, RecordedEffect};
use crate::provider_integration_purge::has_provider_tables;
use crate::provider_integration_queue::request_lookup;
use crate::provider_integration_routes::origin_subject;
use crate::provider_integration_store::{provider_connection, signals_for_subject};
use crate::provider_noise_session::NoiseCall;
pub(crate) use records::AfterFloor;
use records::Records;

/// The longest the decision path waits for the store to queue a lookup request.
pub(crate) const QUEUE_BUSY_WAIT: Duration = Duration::from_millis(25);

pub(crate) const PROVIDER_REVIEW_SOURCE: &str = "provider-integration-review";
pub(crate) const PROVIDER_BLOCK_SOURCE: &str = "provider-integration-block";
pub(crate) const PROVIDER_FRESH_CHECK_SOURCE: &str = "provider-integration-fresh-check-unavailable";
pub(crate) const PROVIDER_MANAGED_UNKNOWN_SOURCE: &str =
    "provider-integration-managed-policy-unknown";

/// The Guard store to read cached provider answers from for an in-process policy lookup, or `None`
/// when no provider ships or the lookup cannot read the store. The relay passes the connection it
/// already holds instead.
pub(crate) fn open_provider_store(
    lookup: Option<&McpPolicyLookupInputV1>,
) -> Option<LookupConnection> {
    let lookup = lookup?;
    if served_providers().is_empty()
        || lookup.degraded_trust_status.is_some()
        || require_store_path(&lookup.store_path, &lookup.guard_home).is_err()
    {
        return None;
    }
    open_lookup_connection(&lookup.store_path).ok()
}

/// The current recommendation with the cached provider answers for the call's origin applied.
pub(crate) fn with_provider_floor(
    ctx: &Ctx<'_>,
    subject: &McpToolPolicySubjectV1,
    intent: Option<&BrowserAutomationIntentV1>,
    current: Current,
    after: &mut AfterFloor,
) -> Current {
    let providers = served_providers();
    let origin = intent.and_then(|intent| intent.target_origin.as_deref());
    let store = ctx.provider_store;
    let (false, Some(connection), Some(origin)) = (providers.is_empty(), store, origin) else {
        return current;
    };
    // `None` when managed policy failed closed or its provider settings do not parse.
    let managed = managed_settings(&load_managed_policy(&managed_policy_source()));
    let (current, left) = floored(&Floor {
        connection,
        providers,
        managed: managed.as_ref(),
        origin,
        scripts: questions::page_scripts(ctx, origin),
        now_ms: now_ms(),
        current,
        noise: ctx.memo.and_then(|memo| memo.noise_for(subject)),
    });
    *after = left;
    current
}

pub(crate) struct Floor<'a> {
    pub(crate) connection: &'a Connection,
    pub(crate) providers: &'a [CompiledProviderIntegrationV1],
    /// The managed provider settings, or `None` when they cannot be known.
    pub(crate) managed: Option<&'a ManagedProviderSettings>,
    pub(crate) origin: &'a str,
    /// The script hashes of the page the call acts on, when it is on `origin` (BP-T086).
    pub(crate) scripts: &'a [String],
    pub(crate) now_ms: u64,
    pub(crate) current: Current,
    /// The call's provider noise session, when the caller names one (`provider_noise_session.rs`).
    pub(crate) noise: Option<&'a NoiseCall>,
}

/// [`floored`], with what it leaves written at once: for a caller that composes no saved approval
/// afterwards.
pub(crate) fn floor(input: &Floor<'_>) -> Current {
    let (current, after) = floored(input);
    after.write(input.connection, false);
    current
}

/// Applies the cache in `connection` to `current`, and returns what the caller writes once the
/// call has its answer. Pure apart from the store read.
fn floored(input: &Floor<'_>) -> (Current, AfterFloor) {
    let current = input.current.clone();
    if !has_provider_tables(input.connection).unwrap_or(false) {
        return (current, AfterFloor::default());
    }
    let Some((_, subject)) = origin_subject(input.origin) else {
        return (current, AfterFloor::default());
    };
    // One savepoint makes the connection and signal reads see one committed state, so a reconnect
    // under another manifest cannot pair the new connection with the old manifest's answers. A
    // savepoint nests inside a caller's transaction.
    if input
        .connection
        .execute_batch("savepoint provider_floor")
        .is_err()
    {
        return (current, AfterFloor::default());
    }
    let connected = connected_providers(input.connection, input.providers);
    let site = Question {
        capability: ProviderCapabilityV1::OriginReputation,
        subject_digest: &subject.digest,
        words: &SITE_WORDS,
    };
    let missing = without_live_answer(input, &connected, &site);
    // Both questions count against one noise ledger, so the script question sees the caution
    // reviews the site question just raised and the call keeps both.
    let mut pass = NoisePass {
        ledger: input.noise.map_or_else(NoiseLedger::new, NoiseCall::ledger),
        decided: false,
    };
    let (raised, effect) = raised_in_snapshot(input, &mut pass, &connected, &site, current.action);
    // BP-T086: the page's scripts are a second question, asked only of providers that take the
    // page's own inventory.
    let set = questions::script_set_of(input);
    let scripted = set.as_ref().map(|set| {
        let answering = questions::answering(input.providers, &connected);
        let question = questions::scripts(set);
        let missing = without_live_answer(input, &answering, &question);
        let (raised, effect) =
            raised_in_snapshot(input, &mut pass, &answering, &question, current.action);
        (missing, raised, effect)
    });
    if let (Some(noise), true) = (input.noise, pass.decided) {
        noise.keep(
            &pass.ledger,
            connected.iter().map(|provider| provider.provider_id),
        );
    }
    let _ = input
        .connection
        .execute_batch("rollback to provider_floor; release provider_floor");
    let mut after = AfterFloor::new(input.origin, input.now_ms);
    after.site(missing, effect);
    let mut current = applied(current, raised);
    if let Some((missing, raised, effect)) = scripted {
        after.scripts(set, missing, effect);
        current = applied(current, raised);
    }
    (current, after)
}

/// `current` with `raised` applied: the stricter action, and the provider's words when the
/// provider set it.
fn applied(current: Current, raised: Option<Raised>) -> Current {
    let Some(raised) = raised else {
        return current;
    };
    let action = crate::mcp_tool_policy_flow::most_restrictive(current.action, raised.action);
    let mut signals = current.signals.clone();
    signals.push(raised.signal);
    if action == current.action && current.source.starts_with("provider-integration-") {
        return Current { signals, ..current };
    }
    Current {
        action,
        source: raised.source.to_owned(),
        summary: raised.summary.to_owned(),
        signals,
        ..current
    }
}

struct Raised {
    action: GuardAction,
    source: &'static str,
    summary: &'static str,
    signal: String,
}

impl Raised {
    fn new(action: GuardAction, source: &'static str, summary: &'static str, detail: &str) -> Self {
        Self {
            action,
            source,
            summary,
            signal: format!("{source}:{detail}"),
        }
    }
}

/// The stronger recommendation the cached answers call for (`None` keeps Guard's own), and the
/// provider effect the noise view records.
/// The noise ledger one call's provider questions share, and whether any question reached a
/// provider decision.
struct NoisePass {
    ledger: NoiseLedger,
    decided: bool,
}

fn raised_in_snapshot(
    input: &Floor<'_>,
    pass: &mut NoisePass,
    connected: &[DecideProvider<'_>],
    question: &Question<'_>,
    action: GuardAction,
) -> (Option<Raised>, Records) {
    let subject_digest = question.subject_digest;
    if connected.is_empty() {
        return (None, Records::default());
    }
    let baseline = baseline(action);
    let Some(managed) = input.managed else {
        // Managed policy may set an enforced floor Guard cannot read now. Fail closed to a review
        // rather than decide from the local settings alone.
        let raised = (baseline < BaselineDecision::Review).then(|| {
            Raised::new(
                GuardAction::Review,
                PROVIDER_MANAGED_UNKNOWN_SOURCE,
                "Managed security provider settings could not be read. Review this site before \
                 the agent opens it.",
                "managed-policy",
            )
        });
        return (raised, Records::default());
    };
    let request = DecideRequest {
        baseline,
        capability: question.capability,
        subject_digest,
        providers: connected,
        now_ms: input.now_ms,
        managed,
    };
    // A verified `caution` asks once per subject and answer: a review of this subject the user
    // already allowed through covers the same answer. A call that names its noise session starts
    // from the reviews that session's earlier calls raised, so past the session cap a `caution` is
    // a finding; a call with none starts from zero. A store error restores nothing, which can only
    // add reviews.
    let ledger = &mut pass.ledger;
    let allowed = allowed_through_reviews(
        input.connection,
        request.capability,
        subject_digest,
        input.now_ms,
    );
    for (provider_id, revision) in allowed.unwrap_or_default() {
        ledger.restore_allowed_through(&provider_id, subject_digest, revision);
    }
    let Ok(decided) = decide(input.connection, ledger, &request) else {
        return (None, Records::default());
    };
    pass.decided = true;
    let effect = Records {
        effect: effect_record(&decided, question),
        compared: compared_answers(
            &decided,
            question.capability,
            subject_digest,
            baseline != BaselineDecision::Allow,
        ),
    };
    if decided.decision <= baseline {
        return (None, effect);
    }
    // Name a provider only when its own answer raised the decision. A fresh `ok` can still be the
    // deciding row while a fresh check missing elsewhere is what lifts this to a review.
    let provider = decided.deciding_provider.as_deref().unwrap_or_default();
    let raised = match (decided.decision, decided.effect) {
        (BaselineDecision::Block, _) => Raised::new(
            GuardAction::Block,
            PROVIDER_BLOCK_SOURCE,
            question.words.block,
            provider,
        ),
        (_, ProviderEffect::Review | ProviderEffect::Block) => Raised::new(
            GuardAction::Review,
            PROVIDER_REVIEW_SOURCE,
            question.words.review,
            provider,
        ),
        _ => Raised::new(
            GuardAction::Review,
            PROVIDER_FRESH_CHECK_SOURCE,
            question.words.fresh_check,
            &decided.fresh_check_required.join(","),
        ),
    };
    (Some(raised), effect)
}

/// What the noise view records for a decision: the effect of the fresh answer that leads the card.
/// An answer that changed nothing, and one that only joins a review Guard raises anyway, are not
/// recorded.
fn effect_record(decided: &ProviderDecision, question: &Question<'_>) -> Option<EffectRecord> {
    let provider = decided.deciding_provider.as_deref()?;
    let answer = decided
        .answers
        .iter()
        .find(|answer| answer.provider_id == provider && answer.fresh)?;
    let warned = matches!(
        answer.verdict,
        ProviderVerdictV1::Caution | ProviderVerdictV1::Danger
    );
    let effect = match decided.effect {
        ProviderEffect::Review => RecordedEffect::Review,
        ProviderEffect::Block => RecordedEffect::Block,
        ProviderEffect::WouldHaveReviewed => RecordedEffect::WouldHaveReviewed,
        ProviderEffect::Finding if warned => RecordedEffect::Quieted,
        _ => return None,
    };
    Some(EffectRecord {
        provider_id: provider.to_owned(),
        capability: question.capability,
        subject_digest: question.subject_digest.to_owned(),
        revision: answer.revision,
        effect,
        reason_codes: answer.reason_codes.clone(),
    })
}

/// Runs `body`, then puts the connection's own busy timeout back.
fn with_store_wait(connection: &Connection, body: impl FnOnce()) {
    let previous: Option<i64> = connection
        .query_row("pragma busy_timeout", [], |row| row.get(0))
        .ok();
    body();
    if let Some(previous) = previous {
        let _ =
            connection.busy_timeout(Duration::from_millis(u64::try_from(previous).unwrap_or(0)));
    }
}

/// The connected providers with no live answer for the subject. A cache that cannot be read asks
/// for nothing.
fn without_live_answer(
    input: &Floor<'_>,
    connected: &[DecideProvider<'_>],
    question: &Question<'_>,
) -> Vec<String> {
    let Ok(stored) = signals_for_subject(
        input.connection,
        question.capability,
        question.subject_digest,
    ) else {
        return Vec::new();
    };
    connected
        .iter()
        .filter(|provider| {
            !stored.iter().any(|row| {
                row.signal.provider_id == provider.provider_id
                    && row.signal.is_live_at(input.now_ms)
            })
        })
        .map(|provider| provider.provider_id.to_owned())
        .collect()
}

/// Queues a lookup for each provider in `missing`, waiting for the store no later than `deadline`
/// across all of them. Providers left when the budget runs out are not queued on this call. The
/// connection's own busy timeout is put back afterwards.
fn queue_lookups(
    connection: &Connection,
    missing: &[String],
    origin: &str,
    now_ms: u64,
    deadline: Instant,
) {
    if missing.is_empty() {
        return;
    }
    with_store_wait(connection, || {
        for provider_id in missing {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() || connection.busy_timeout(remaining).is_err() {
                break;
            }
            let _ = request_lookup(
                connection,
                provider_id,
                ProviderCapabilityV1::OriginReputation,
                origin,
                now_ms,
            );
        }
    });
}

/// Shipped providers still connected to the manifest this build compiled. A connection made under
/// another manifest digest has no consent for this one, so its cached answers are not read.
fn connected_providers<'a>(
    connection: &Connection,
    providers: &'a [CompiledProviderIntegrationV1],
) -> Vec<DecideProvider<'a>> {
    providers
        .iter()
        .filter(|provider| {
            provider_connection(connection, &provider.id)
                .ok()
                .flatten()
                .is_some_and(|stored| {
                    stored.state == ProviderConnectionStateV1::Connected
                        && stored.manifest_digest == provider.manifest_digest
                })
        })
        .map(|provider| DecideProvider {
            provider_id: &provider.id,
            verified: provider.verified,
        })
        .collect()
}

fn baseline(action: GuardAction) -> BaselineDecision {
    match action {
        GuardAction::Allow | GuardAction::Warn => BaselineDecision::Allow,
        GuardAction::Block => BaselineDecision::Block,
        GuardAction::Review | GuardAction::RequireReapproval | GuardAction::SandboxRequired => {
            BaselineDecision::Review
        }
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

/// This machine's managed policy. Tests read an unmanaged machine root, so the host's own policy
/// never changes their decisions.
#[cfg(not(test))]
fn managed_policy_source() -> ManagedPolicySource {
    ManagedPolicySource::native()
}

#[cfg(test)]
fn managed_policy_source() -> ManagedPolicySource {
    crate::codex_live_wait_build::managed_policy_source()
}

#[path = "mcp_tool_policy_provider_hook.rs"]
pub(crate) mod hook;
#[path = "mcp_tool_policy_provider_questions.rs"]
mod questions;
#[path = "mcp_tool_policy_provider_records.rs"]
mod records;
use questions::{Question, SITE_WORDS};

#[cfg(test)]
#[path = "mcp_tool_policy_provider_tests.rs"]
mod tests;
