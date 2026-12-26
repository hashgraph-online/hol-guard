//! Connection admission and shutdown accounting for the daemon edge.

use std::sync::atomic::Ordering;

use super::super::library;
use super::NativeReads;

// The slot limit bounds the count well below the high bits. One atomic
// transition closes admission without overlooking a racing connection.
// A signal watcher whose termination does not take effect may reopen its
// own intake bit, but cannot reopen permanent retirement by another path.
const INTAKE_CLOSED: usize = 1 << (usize::BITS - 1);
const SIGNAL_INTAKE_CLOSED: usize = 1 << (usize::BITS - 2);
const INTAKE_MASK: usize = INTAKE_CLOSED | SIGNAL_INTAKE_CLOSED;

impl NativeReads {
    pub(in crate::daemon_edge) fn begin_connection(&self) -> bool {
        if self
            .connections
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |state| {
                (state & INTAKE_MASK == 0).then(|| state + 1)
            })
            .is_err()
        {
            return false;
        }
        self.touch();
        true
    }

    pub(in crate::daemon_edge) fn close_intake(&self) {
        self.connections.fetch_or(INTAKE_CLOSED, Ordering::AcqRel);
    }

    pub(in crate::daemon_edge) fn intake_closed(&self) -> bool {
        self.connections.load(Ordering::Acquire) & INTAKE_MASK != 0
    }

    #[cfg(unix)]
    pub(in crate::daemon_edge) fn close_signal_intake(&self) {
        self.connections
            .fetch_or(SIGNAL_INTAKE_CLOSED, Ordering::AcqRel);
    }

    #[cfg(unix)]
    pub(in crate::daemon_edge) fn reopen_signal_intake(&self) {
        self.connections
            .fetch_and(!SIGNAL_INTAKE_CLOSED, Ordering::AcqRel);
    }

    pub(in crate::daemon_edge) fn end_connection(&self) {
        self.touch();
        self.connections.fetch_sub(1, Ordering::AcqRel);
    }

    pub(in crate::daemon_edge) fn active_connections(&self) -> usize {
        self.connections.load(Ordering::Acquire) & !INTAKE_MASK
    }

    /// A busy or poisoned config lock is not proof that the drain is empty.
    pub(in crate::daemon_edge) fn evidence_drain_pending(&self) -> bool {
        if self.active_connections() != 0 {
            return true;
        }
        self.evidence_unsent()
    }

    /// Whether settled evidence is still queued for the resident's writer.
    pub(in crate::daemon_edge) fn evidence_unsent(&self) -> bool {
        match self.config.try_read() {
            Ok(config) => config
                .as_ref()
                .is_some_and(|config| library::has_pending_evidence(config)),
            Err(_) => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drain_observation_does_not_wait_for_a_busy_config_lock() {
        let reads = NativeReads::new(None);
        assert!(!reads.evidence_drain_pending());
        let config = reads.config.write().unwrap();
        assert!(reads.evidence_drain_pending());
        drop(config);
        assert!(reads.begin_connection());
        assert!(reads.evidence_drain_pending());
        reads.end_connection();
        assert!(!reads.evidence_drain_pending());
    }
}
