use guard_contracts::GuardHookEnvelopeV2;

use crate::policy_enforcement::AdmittedPolicySnapshot;

use super::{evaluate_validated_envelope, validate_envelope_shape};

/// Evaluate against a snapshot while the policy store's request fence is
/// held. Approval challenge creation uses this entry point so the action,
/// snapshot, and derived bindings describe one coherent state.
pub(crate) fn evaluate_envelope_with_snapshot(
    envelope: GuardHookEnvelopeV2,
    snapshot: &AdmittedPolicySnapshot,
) -> Result<Vec<u8>, String> {
    validate_envelope_shape(&envelope)?;
    evaluate_validated_envelope(envelope, Some(snapshot), None, (), false)
}

/// Evaluate a resident hook envelope against the already-installed in-memory
/// policy snapshot. No request can install, replace, or downgrade policy.
pub(crate) fn evaluate_envelope_with_store(
    envelope: GuardHookEnvelopeV2,
    policy_store: &crate::policy_store::PolicySnapshotStore,
) -> Result<Vec<u8>, String> {
    evaluate_envelope_with_store_mode(envelope, policy_store, true)
}

/// Like [`evaluate_envelope_with_store`], leaving any staged PreToolUse CIGAR
/// handoff to the caller (`hook_direct`) so it runs only after final overrides
/// and evidence checks succeed.
pub(crate) fn evaluate_envelope_with_store_deferred_handoff(
    envelope: GuardHookEnvelopeV2,
    policy_store: &crate::policy_store::PolicySnapshotStore,
) -> Result<Vec<u8>, String> {
    evaluate_envelope_with_store_mode(envelope, policy_store, false)
}

fn evaluate_envelope_with_store_mode(
    envelope: GuardHookEnvelopeV2,
    policy_store: &crate::policy_store::PolicySnapshotStore,
    deliver_pretool_handoff: bool,
) -> Result<Vec<u8>, String> {
    validate_envelope_shape(&envelope)?;
    let snapshot = policy_store.validate_request_snapshot(
        &envelope.policy_snapshot,
        &envelope.source.guard_home,
        envelope.policy_generation,
    )?;
    let lease = policy_store.command_authority_lease(snapshot.snapshot())?;
    evaluate_validated_envelope(
        envelope,
        Some(snapshot.as_ref()),
        Some(policy_store),
        lease,
        deliver_pretool_handoff,
    )
}
