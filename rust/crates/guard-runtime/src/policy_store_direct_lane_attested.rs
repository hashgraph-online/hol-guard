//! Keep the binding the live ACK attests when another publisher rebinds.
//!
//! Every publication names its own evidence consumer, so two publishers of
//! the same policy push bindings that differ only in that consumer. Only one
//! of them owns the ACK. A short-lived publisher, such as a CLI hook worker
//! that pushes while the daemon owns the lane, would otherwise replace the
//! daemon's binding with one no ACK will ever name, and every direct hook
//! and structured-output lookup would defer until the daemon published again.
//!
//! The resident therefore keeps the binding a same-policy rebind replaced.
//! It returns to that binding only while the live ACK still names its
//! consumer and that consumer's publisher still holds its readiness lease. A
//! publisher that hands its own lane to a new consumer releases the old lease
//! before it writes the new ACK, so it never goes back to a retired consumer.

use super::*;

impl PolicySnapshotStore {
    /// Record what a rebind replaces. Called with the binding lock held.
    pub(super) fn keep_replaced_consumer(
        &self,
        current: Option<&Arc<DirectLaneBinding>>,
        next: Option<&Arc<DirectLaneBinding>>,
    ) {
        let kept = match (current, next) {
            (Some(current), Some(next))
                if cfg!(unix)
                    && current.generation == next.generation
                    && current.policy_digest == next.policy_digest
                    && current.evidence_consumer.is_some()
                    && current.evidence_consumer != next.evidence_consumer =>
            {
                Some(Arc::clone(current))
            }
            _ => None,
        };
        match self.direct_lane_replaced.lock() {
            Ok(mut slot) => *slot = kept,
            Err(poisoned) => *poisoned.into_inner() = None,
        }
    }

    /// The bound binding, or the replaced one when the live ACK attests it.
    pub(super) fn attested_direct_binding(&self) -> Option<Arc<DirectLaneBinding>> {
        let current = self.direct_lane.lock().ok()?.clone()?;
        #[cfg(unix)]
        if let Some(attested) = self.restore_attested_binding(&current) {
            return Some(attested);
        }
        Some(current)
    }

    #[cfg(unix)]
    fn restore_attested_binding(
        &self,
        current: &Arc<DirectLaneBinding>,
    ) -> Option<Arc<DirectLaneBinding>> {
        let replaced = self.direct_lane_replaced.lock().ok()?.clone()?;
        if replaced.generation != current.generation
            || replaced.policy_digest != current.policy_digest
        {
            return None;
        }
        let lease = replaced.workspace_readiness_lease.as_ref()?;
        if !readiness_lease::held(&self.state_base, lease) {
            // Its publisher is gone or has moved on; nothing can attest it again.
            self.forget_replaced(&replaced);
            return None;
        }
        let ack = self.read_direct_lane_ack().ok()?;
        if !live_publisher_ack(&ack)
            || ack.generation != replaced.generation
            || ack.policy_digest != replaced.policy_digest
            || ack.evidence_consumer != replaced.evidence_consumer
            || ack.evidence_consumer == current.evidence_consumer
        {
            return None;
        }
        let mut slot = self.direct_lane.lock().ok()?;
        let mut kept = self.direct_lane_replaced.lock().ok()?;
        if !slot
            .as_ref()
            .is_some_and(|bound| Arc::ptr_eq(bound, current))
            || !kept
                .as_ref()
                .is_some_and(|held| Arc::ptr_eq(held, &replaced))
        {
            // A concurrent push or restore won; use what it bound.
            return slot.clone();
        }
        *slot = Some(Arc::clone(&replaced));
        *kept = Some(Arc::clone(current));
        Some(replaced)
    }

    #[cfg(unix)]
    fn forget_replaced(&self, replaced: &Arc<DirectLaneBinding>) {
        if let Ok(mut kept) = self.direct_lane_replaced.lock() {
            if kept
                .as_ref()
                .is_some_and(|held| Arc::ptr_eq(held, replaced))
            {
                *kept = None;
            }
        }
    }
}

#[cfg(all(test, unix))]
#[path = "policy_store_direct_lane_attested_tests.rs"]
mod tests;
