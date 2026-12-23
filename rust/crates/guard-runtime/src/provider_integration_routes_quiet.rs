//! The quiet routes (BP-T177, PRD 6.12): `quiet/preview`, `quiet` and `quiet/undo`.
//!
//! Quieting lowers one provider reason code to `observe`, so it is a protected change like the
//! settings. The preview answers only while the offer is showing and issues a one-use challenge
//! bound to the provider and the reason code. The apply spends it first, then accepts through the
//! stored ledger, which refuses a reason that is no longer on offer. Undo only restores the
//! configured level, so it needs no proof.

use guard_command::provider_integration_compile::CompiledProviderIntegrationV1;
use guard_contracts::provider_reason_code_is_valid;
use guard_provider_integrations::overrides::OverrideRefusal;
use serde::Deserialize;
use serde_json::{json, Value};

use super::{
    challenge_body, digest_of, error, issue, ok, read_apply, read_body, unavailable, ProofAction,
    ProofLedger, RouteAnswer, RouteContext, INVALID_REQUEST, PROOF_INVALID,
};
use crate::provider_integration_quiet::{accept_quiet, quiet_offers, quieted_reasons, undo_quiet};
use crate::provider_integration_store::ProviderStoreResult;

/// The reason is not on offer: fewer than three allow-throughs in seven days.
pub const QUIET_NOT_OFFERED: &str = "provider_quiet_not_offered";
/// The reason is quieted already.
pub const QUIET_ALREADY: &str = "provider_reason_already_quieted";

/// `quiet/preview` and `quiet/undo` body.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct QuietReason {
    reason_code: String,
}

/// `quiet` body: the previewed reason and its challenge.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct QuietApply {
    reason_code: String,
    proof: String,
}

fn store<T>(result: ProviderStoreResult<T>) -> Result<T, RouteAnswer> {
    result.map_err(|_| unavailable())
}

fn reason_digest(provider_id: &str, reason_code: &str) -> [u8; 32] {
    digest_of(&format!("quiet:{provider_id}:{reason_code}"))
}

fn valid_reason(body: &[u8]) -> Result<String, RouteAnswer> {
    let request: QuietReason = read_body(body)?;
    if provider_reason_code_is_valid(&request.reason_code) {
        Ok(request.reason_code)
    } else {
        Err(error(400, INVALID_REQUEST))
    }
}

fn refused(refusal: OverrideRefusal) -> RouteAnswer {
    match refusal {
        OverrideRefusal::NotOffered => error(409, QUIET_NOT_OFFERED),
        OverrideRefusal::AlreadyQuieted => error(409, QUIET_ALREADY),
    }
}

/// The answer the apply and the undo share.
fn reason_body(provider_id: &str, reason_code: &str, key: &str, value: bool) -> Value {
    json!({
        "provider_id": provider_id,
        "reason_code": reason_code,
        key: value,
    })
}

pub(super) fn quiet_preview(
    ledger: &mut ProofLedger,
    context: &RouteContext<'_>,
    provider: &CompiledProviderIntegrationV1,
    body: &[u8],
) -> Result<RouteAnswer, RouteAnswer> {
    let reason_code = valid_reason(body)?;
    let connection = context.connection;
    if store(quieted_reasons(connection, &provider.id))?.contains(&reason_code) {
        return Err(refused(OverrideRefusal::AlreadyQuieted));
    }
    let offers = store(quiet_offers(connection, &provider.id, context.now_ms))?;
    if !offers.contains(&reason_code) {
        return Err(refused(OverrideRefusal::NotOffered));
    }
    let digest = reason_digest(&provider.id, &reason_code);
    let (challenge, expires_at_ms) =
        issue(ledger, context, &provider.id, ProofAction::Quiet, digest)?;
    let mut answer = challenge_body(&provider.id, challenge, expires_at_ms);
    answer["reason_code"] = Value::from(reason_code);
    Ok(ok(answer))
}

pub(super) fn quiet(
    ledger: &mut ProofLedger,
    context: &RouteContext<'_>,
    provider: &CompiledProviderIntegrationV1,
    body: &[u8],
) -> Result<RouteAnswer, RouteAnswer> {
    let request: QuietApply = read_apply(ledger, body)?;
    let reason_code = request.reason_code.as_str();
    let now_ms = context.now_ms;
    if !ledger.spend(
        &request.proof,
        &provider.id,
        ProofAction::Quiet,
        reason_digest(&provider.id, reason_code),
        now_ms,
    ) {
        return Err(error(403, PROOF_INVALID));
    }
    let connection = context.connection;
    let accepted = store(accept_quiet(connection, &provider.id, reason_code, now_ms))?;
    accepted.map_err(refused)?;
    Ok(ok(reason_body(&provider.id, reason_code, "quieted", true)))
}

pub(super) fn quiet_undo(
    context: &RouteContext<'_>,
    provider: &CompiledProviderIntegrationV1,
    body: &[u8],
) -> Result<RouteAnswer, RouteAnswer> {
    let reason_code = valid_reason(body)?;
    let connection = context.connection;
    let now_ms = context.now_ms;
    let undone = store(undo_quiet(connection, &provider.id, &reason_code, now_ms))?;
    Ok(ok(reason_body(
        &provider.id,
        &reason_code,
        "undone",
        undone,
    )))
}
