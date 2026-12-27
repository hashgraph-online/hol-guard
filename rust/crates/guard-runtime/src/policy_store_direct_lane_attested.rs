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

/// The other binding of a same-policy rebind.
pub(in crate::policy_store) struct ReplacedDirectLane {
    binding: Arc<DirectLaneBinding>,
    /// True once a read restored the attested binding over this one. The
    /// restored binding stays bound only while its readiness lease is held.
    restored: bool,
}

/// What a swap leaves in the replaced-binding record.
#[cfg(unix)]
enum Swap {
    /// The ACK attests the replaced binding; keep `current` to swap back to.
    Restore,
    /// The restored binding's lease was released; keep it for its drain.
    Withdraw,
    /// The ACK moved to the displaced binding; the record keeps `current`
    /// only while its lease is held.
    Settle,
}

/// Displaced publishers whose shutdown drains stay authorized at once.
#[cfg(unix)]
const WITHDRAWN_DRAINS: usize = 8;

impl PolicySnapshotStore {
    /// Re-admit the consumer, then keep that exact binding current while a
    /// nonblocking effect completes. Never take the policy-state lock while
    /// holding the binding lock or the Windows ACK publication lock.
    pub(crate) fn with_current_evidence_consumer<T>(
        &self,
        original: &Arc<DirectLaneBinding>,
        after_withdrawal: bool,
        effect: impl FnOnce() -> T,
    ) -> Option<T> {
        let binding = self
            .evidence_consumer_binding(original.evidence_consumer.as_deref()?, after_withdrawal)?;
        if !Arc::ptr_eq(original, &binding) {
            return None;
        }
        #[cfg(windows)]
        let _publication = self.windows_ack_publication.try_lock().ok()?;
        let current = self.direct_lane.try_lock().ok()?;
        let is_current = current
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, &binding));
        #[cfg(unix)]
        let withdrawn = if after_withdrawal && !is_current {
            Some(self.direct_lane_withdrawn.try_lock().ok()?)
        } else {
            None
        };
        #[cfg(unix)]
        let is_current = is_current
            || withdrawn
                .as_ref()
                .is_some_and(|entries| entries.iter().any(|held| Arc::ptr_eq(held, &binding)));
        if !is_current {
            return None;
        }
        if after_withdrawal
            && !matches!(
                self.read_direct_lane_ack(),
                Err(DirectLaneDefer::AckMissing)
            )
        {
            return None;
        }
        #[cfg(windows)]
        {
            use super::windows_evidence::AckState;
            let expected = if after_withdrawal {
                AckState::Withdrawn
            } else {
                AckState::Published
            };
            if *binding.windows_evidence_ack.try_lock().ok()? != expected {
                return None;
            }
        }
        Some(effect())
    }

    /// Record what a rebind replaces. Called with the binding lock held.
    ///
    /// Several publishers can push before the next direct read. The record
    /// keeps the binding the live ACK attests, so a further push, or a
    /// one-shot publisher refreshing its own binding, cannot evict the owner.
    pub(super) fn keep_replaced_consumer(
        &self,
        current: Option<&Arc<DirectLaneBinding>>,
        next: Option<&Arc<DirectLaneBinding>>,
    ) {
        let same_policy = matches!((current, next), (Some(current), Some(next))
            if current.generation == next.generation
                && current.policy_digest == next.policy_digest);
        if !same_policy {
            // Drain authorization lasts until the policy changes or the lane closes.
            match self.direct_lane_withdrawn.lock() {
                Ok(mut withdrawn) => withdrawn.clear(),
                Err(poisoned) => poisoned.into_inner().clear(),
            }
        }
        let mut slot = match self.direct_lane_replaced.lock() {
            Ok(slot) => slot,
            Err(poisoned) => {
                *poisoned.into_inner() = None;
                return;
            }
        };
        let (Some(current), Some(next)) = (current, next) else {
            *slot = None;
            return;
        };
        if current.generation != next.generation || current.policy_digest != next.policy_digest {
            *slot = None;
            return;
        }
        let previous = slot.take().map(|kept| kept.binding).filter(|kept| {
            kept.generation == next.generation
                && kept.policy_digest == next.policy_digest
                && kept.evidence_consumer.is_some()
                && kept.evidence_consumer != next.evidence_consumer
        });
        if current.evidence_consumer != next.evidence_consumer {
            // A third push can evict it from the record below; its publisher
            // still drains what it queued once it releases its lease.
            #[cfg(unix)]
            self.remember_withdrawn(current);
        }
        if current.evidence_consumer.is_none()
            || current.evidence_consumer == next.evidence_consumer
        {
            // An idempotent refresh keeps the binding it did not touch.
            *slot = previous.map(|binding| ReplacedDirectLane {
                binding,
                restored: false,
            });
            return;
        }
        let ack = self.read_direct_lane_ack().ok();
        let attests = |binding: &DirectLaneBinding| {
            ack.as_ref().is_some_and(|ack| {
                live_publisher_ack(ack)
                    && ack.generation == binding.generation
                    && ack.policy_digest == binding.policy_digest
                    && ack.evidence_consumer == binding.evidence_consumer
            })
        };
        let binding = match previous {
            Some(previous) if attests(&previous) && !attests(current) => previous,
            // A one-shot publisher that already withdrew left no ACK. The
            // publisher still holding its lease is the one the next ACK names.
            #[cfg(unix)]
            Some(previous) if ack.is_none() && self.outlives(&previous, current) => previous,
            _ => Arc::clone(current),
        };
        *slot = Some(ReplacedDirectLane {
            binding,
            restored: false,
        });
    }

    /// The bound binding, or the replaced one when the live ACK attests it.
    pub(super) fn attested_direct_binding(&self) -> Option<Arc<DirectLaneBinding>> {
        let current = self.direct_lane.lock().ok()?.clone()?;
        #[cfg(unix)]
        if let Some(attested) = self
            .settle_replaced_binding(&current)
            .or_else(|| self.retake_withdrawn_owner(&current))
        {
            return Some(attested);
        }
        Some(current)
    }

    /// The withdrawn binding the live ACK still names, bound again once the
    /// bound binding's own publisher has released its lease.
    ///
    /// A lease check that fails while its publisher still runs withdraws the
    /// owner's binding and leaves a one-shot binding bound. Once that one-shot
    /// publisher exits, no publisher holds the bound binding's lease and no
    /// ACK names it, so every lookup would defer until the owner published
    /// again. The owner takes the lane back only while its own lease is held.
    #[cfg(unix)]
    fn retake_withdrawn_owner(
        &self,
        current: &Arc<DirectLaneBinding>,
    ) -> Option<Arc<DirectLaneBinding>> {
        let owner = self
            .direct_lane_withdrawn
            .lock()
            .ok()?
            .iter()
            .rev()
            .find(|held| {
                held.generation == current.generation
                    && held.policy_digest == current.policy_digest
                    && held.evidence_consumer.is_some()
                    && held.evidence_consumer != current.evidence_consumer
            })
            .map(Arc::clone)?;
        let ack = self.read_direct_lane_ack().ok()?;
        if !live_publisher_ack(&ack)
            || ack.generation != current.generation
            || ack.policy_digest != current.policy_digest
            || ack.evidence_consumer == current.evidence_consumer
            || current.workspace_readiness_lease.is_none()
            || self.lease_held(current)
        {
            return None;
        }
        let owner = if ack.evidence_consumer == owner.evidence_consumer {
            owner
        } else {
            self.withdrawn_direct_binding(ack.evidence_consumer.as_deref()?)
                .filter(|held| {
                    held.generation == current.generation
                        && held.policy_digest == current.policy_digest
                })?
        };
        if !self.lease_held(&owner) {
            return None;
        }
        let mut slot = self.direct_lane.lock().ok()?;
        if !slot
            .as_ref()
            .is_some_and(|bound| Arc::ptr_eq(bound, current))
        {
            // A concurrent push or read won; use what it bound.
            return slot.clone();
        }
        if let Ok(mut kept) = self.direct_lane_replaced.lock() {
            *kept = None;
        }
        if let Ok(mut withdrawn) = self.direct_lane_withdrawn.lock() {
            withdrawn.retain(|held| !Arc::ptr_eq(held, &owner));
        }
        *slot = Some(Arc::clone(&owner));
        // Recorded under the binding lock, as in a swap, for its publisher's drain.
        self.remember_withdrawn(current);
        drop(slot);
        Some(owner)
    }

    #[cfg(unix)]
    fn settle_replaced_binding(
        &self,
        current: &Arc<DirectLaneBinding>,
    ) -> Option<Arc<DirectLaneBinding>> {
        let (replaced, restored) = {
            let kept = self.direct_lane_replaced.lock().ok()?;
            let kept = kept.as_ref()?;
            (Arc::clone(&kept.binding), kept.restored)
        };
        if replaced.generation != current.generation
            || replaced.policy_digest != current.policy_digest
        {
            return None;
        }
        if restored {
            let displaced_live = self.lease_held(&replaced);
            if displaced_live && self.ack_names(&replaced) {
                // The ACK moved to the displaced binding: its publisher now
                // owns the lane, so the record ends.
                return self.swap_replaced(current, &replaced, Swap::Settle);
            }
            // The bound binding was restored; it stays only while its
            // publisher holds the readiness lease.
            if !self.lease_held(current) {
                return self.swap_replaced(current, &replaced, Swap::Withdraw);
            }
            if !displaced_live {
                // The displaced publisher exited; nothing remains to swap back to.
                self.forget_replaced(&replaced);
            }
            return None;
        }
        if !self.lease_held(&replaced) {
            // Its publisher is gone or has moved on; nothing can attest it
            // again. A publisher shutting down still drains what it queued.
            self.withdraw_replaced(&replaced);
            return None;
        }
        if current.evidence_consumer == replaced.evidence_consumer || !self.ack_names(&replaced) {
            return None;
        }
        self.swap_replaced(current, &replaced, Swap::Restore)
    }

    /// Whether `kept` still holds its readiness lease after `current` released its own.
    #[cfg(unix)]
    fn outlives(&self, kept: &DirectLaneBinding, current: &DirectLaneBinding) -> bool {
        self.lease_held(kept) && !self.lease_held(current)
    }

    #[cfg(unix)]
    fn lease_held(&self, binding: &DirectLaneBinding) -> bool {
        binding
            .workspace_readiness_lease
            .as_ref()
            .is_some_and(|lease| readiness_lease::held(&self.state_base, lease))
    }

    /// Whether `publication` released its lease while another publisher's
    /// live ACK attests a different consumer.
    ///
    /// A peer publisher leaves that ACK in place when it withdraws. Pages are
    /// admitted only for the attested consumer, so the withdrawn publication
    /// has none in flight and its shutdown drain has nothing left to settle.
    #[cfg(unix)]
    pub(crate) fn evidence_consumer_superseded(&self, publication: &str) -> bool {
        let Some(attested) = self.attested_direct_binding() else {
            return false;
        };
        if attested.evidence_consumer.is_none()
            || attested.evidence_consumer.as_deref() == Some(publication)
            || !self.ack_names(&attested)
            || !self.lease_held(&attested)
        {
            return false;
        }
        self.own_leases_released(publication)
    }

    /// Whether the publisher the lane was handed to has since withdrawn
    /// cleanly: it removed its ACK and released its lease.
    ///
    /// The older publication's shutdown drain may arrive after that, with no
    /// owner left to hand off to. A crashed publisher leaves its ACK behind,
    /// so that case is not covered here and stays stale.
    #[cfg(unix)]
    pub(crate) fn evidence_consumer_peer_retired(&self, publication: &str) -> bool {
        let Some(attested) = self.attested_direct_binding() else {
            return false;
        };
        if attested.evidence_consumer.is_none()
            || attested.evidence_consumer.as_deref() == Some(publication)
            || !matches!(
                self.read_direct_lane_ack(),
                Err(DirectLaneDefer::AckMissing)
            )
            || self.lease_held(&attested)
        {
            return false;
        }
        self.own_leases_released(publication)
    }

    /// Whether no slot that names `publication` still holds its lease.
    #[cfg(unix)]
    fn own_leases_released(&self, publication: &str) -> bool {
        // Every slot that can hold this publication's binding: current,
        // the replaced side of a same-policy rebind, and the drain slot.
        let current = self.direct_lane.lock().ok().and_then(|lane| lane.clone());
        let replaced = self
            .direct_lane_replaced
            .lock()
            .ok()
            .and_then(|kept| kept.as_ref().map(|kept| Arc::clone(&kept.binding)));
        current
            .into_iter()
            .chain(replaced)
            .filter(|own| own.evidence_consumer.as_deref() == Some(publication))
            .chain(self.withdrawn_direct_binding(publication))
            .all(|own| !self.lease_held(&own))
    }

    /// Whether the live ACK names `binding`'s policy and consumer.
    #[cfg(unix)]
    fn ack_names(&self, binding: &DirectLaneBinding) -> bool {
        self.read_direct_lane_ack().is_ok_and(|ack| {
            live_publisher_ack(&ack)
                && ack.generation == binding.generation
                && ack.policy_digest == binding.policy_digest
                && ack.evidence_consumer == binding.evidence_consumer
        })
    }

    /// Bind `replaced` in place of `current`; `swap` says what the record keeps.
    #[cfg(unix)]
    fn swap_replaced(
        &self,
        current: &Arc<DirectLaneBinding>,
        replaced: &Arc<DirectLaneBinding>,
        swap: Swap,
    ) -> Option<Arc<DirectLaneBinding>> {
        let mut slot = self.direct_lane.lock().ok()?;
        let mut kept = self.direct_lane_replaced.lock().ok()?;
        if !slot
            .as_ref()
            .is_some_and(|bound| Arc::ptr_eq(bound, current))
            || !kept
                .as_ref()
                .is_some_and(|held| Arc::ptr_eq(&held.binding, replaced))
        {
            // A concurrent push or read won; use what it bound.
            return slot.clone();
        }
        *slot = Some(Arc::clone(replaced));
        *kept = match swap {
            // A restore keeps `current` to swap back to.
            Swap::Restore => Some(ReplacedDirectLane {
                binding: Arc::clone(current),
                restored: true,
            }),
            // A settle hands the lane to the displaced binding. The binding it
            // displaces stays recorded while its publisher holds the lease, so
            // the lane returns to it after the other publisher withdraws.
            Swap::Settle if self.lease_held(current) => Some(ReplacedDirectLane {
                binding: Arc::clone(current),
                restored: false,
            }),
            Swap::Withdraw | Swap::Settle => None,
        };
        drop(kept);
        // Whatever leaves the lane stays drainable by its own publisher only,
        // apart from the active selection above. It is recorded before the
        // binding lock is released: a push that changes the policy clears the
        // list under that lock, so it cannot run between the swap and this.
        self.remember_withdrawn(current);
        drop(slot);
        Some(Arc::clone(replaced))
    }

    /// A binding that left the lane under the current policy, for its
    /// publisher's shutdown drain. Active admission never selects it.
    #[cfg(unix)]
    pub(super) fn withdrawn_direct_binding(
        &self,
        publication: &str,
    ) -> Option<Arc<DirectLaneBinding>> {
        self.direct_lane_withdrawn
            .lock()
            .ok()?
            .iter()
            .rev()
            .find(|binding| binding.evidence_consumer.as_deref() == Some(publication))
            .cloned()
    }

    /// Whether the drain list still holds `binding`.
    #[cfg(unix)]
    pub(super) fn holds_withdrawn_binding(&self, binding: &Arc<DirectLaneBinding>) -> bool {
        self.direct_lane_withdrawn
            .lock()
            .is_ok_and(|withdrawn| withdrawn.iter().any(|held| Arc::ptr_eq(held, binding)))
    }

    /// Keep `binding` drainable by its publisher. One entry per consumer, the
    /// newest few only: each daemon run publishes under its own consumer.
    #[cfg(unix)]
    fn remember_withdrawn(&self, binding: &Arc<DirectLaneBinding>) {
        if binding.evidence_consumer.is_none() {
            return;
        }
        let Ok(mut withdrawn) = self.direct_lane_withdrawn.lock() else {
            return;
        };
        withdrawn.retain(|held| held.evidence_consumer != binding.evidence_consumer);
        withdrawn.push(Arc::clone(binding));
        let excess = withdrawn.len().saturating_sub(WITHDRAWN_DRAINS);
        withdrawn.drain(..excess);
    }

    /// End the record of a displaced binding whose lease was released before
    /// any read restored it, keeping it for its publisher's shutdown drain
    /// like a restored binding that leaves. Active admission never selects it.
    #[cfg(unix)]
    fn withdraw_replaced(&self, replaced: &Arc<DirectLaneBinding>) {
        // Held throughout, as a push holds it while it clears the drain list
        // and the record for a new policy, so a withdrawal never re-adds a
        // binding from a policy that push has already retired.
        let Ok(slot) = self.direct_lane.lock() else {
            return;
        };
        let Ok(mut kept) = self.direct_lane_replaced.lock() else {
            return;
        };
        if !kept
            .as_ref()
            .is_some_and(|held| Arc::ptr_eq(&held.binding, replaced))
        {
            return;
        }
        *kept = None;
        drop(kept);
        self.remember_withdrawn(replaced);
        drop(slot);
    }

    #[cfg(unix)]
    fn forget_replaced(&self, replaced: &Arc<DirectLaneBinding>) {
        if let Ok(mut kept) = self.direct_lane_replaced.lock() {
            if kept
                .as_ref()
                .is_some_and(|held| Arc::ptr_eq(&held.binding, replaced))
            {
                *kept = None;
            }
        }
    }
}

#[cfg(all(test, unix))]
#[path = "policy_store_direct_lane_attested_tests.rs"]
mod tests;
