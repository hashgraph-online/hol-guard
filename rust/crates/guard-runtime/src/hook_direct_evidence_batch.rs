//! Bounded native direct-evidence commits and their legacy wire diagnostics.

use std::time::Instant;

use serde_json::{json, Value};

use super::{encode, Batch, DirectEvidenceQueue};

const PAGES_PER_WAKE: usize = 8;
const BATCH_SCHEMA: &str = "guard-hook-direct-evidence-batch.v1";

/// Extra page signals remain extensible, but counters must round-trip
/// through native Totals even during a mixed-version shutdown.
pub(super) fn wire_contract() -> Value {
    let totals = json!({"pages": "u64", "records": "u64", "failures": "u64"});
    let cursor = json!({"epoch": "nonempty", "totals": totals});
    json!({
        "page": {
            "schema": [BATCH_SCHEMA], "epoch": "nonempty", "pages": "u64",
            "record_count": "u64", "more": "boolean", "failed": "boolean"
        },
        "totals": totals,
        "cursor": cursor,
        "observation": {"delta": totals},
        "optional": {"quiesced": "boolean", "cursor": cursor},
        "nullable": ["cursor", "quiesced"]
    })
}
const BATCH_EXPIRED: &str = "direct_hook_evidence_batch_deadline";

pub(super) struct CommittedPage {
    pub(super) record_count: usize,
    pub(super) remaining: usize,
    pub(super) store_fatal: Option<Value>,
}

/// Keep the backlog, partial failure and writer-fatal signal independent
/// of the response format. A native scheduler can inspect them directly.
#[derive(Default)]
pub(super) struct CommittedBatch {
    pub(super) pages: usize,
    pub(super) record_count: usize,
    pub(super) remaining: usize,
    pub(super) failure: Option<String>,
    pub(super) store_fatal: Option<Value>,
    pub(super) store_fatal_repair: Option<String>,
    pub(super) legacy_quiesced: Option<bool>,
    pub(super) native_totals: Option<Value>,
}

impl CommittedBatch {
    #[cfg(test)]
    pub(super) fn into_wire(
        self,
        queue: &DirectEvidenceQueue,
        acknowledged: Option<&str>,
    ) -> Result<Vec<u8>, String> {
        self.into_wire_with_consumer(queue, acknowledged, None, None)
    }

    pub(super) fn into_wire_with_consumer(
        self,
        queue: &DirectEvidenceQueue,
        acknowledged: Option<&str>,
        consumer: Option<Value>,
        batch: Option<&Batch>,
    ) -> Result<Vec<u8>, String> {
        let failed = self.failure.is_some();
        let mut page = json!({
            "schema": BATCH_SCHEMA,
            "epoch": queue.epoch,
            "pages": self.pages,
            "record_count": self.record_count,
            "more": self.pages > 0 && self.remaining > 0 && !failed,
            "failed": failed,
            "failure": self.failure,
            "counters": queue.counters.batch_snapshot(),
        });
        if let Some(id) = acknowledged {
            page["store_fatal_ack"] = json!(id);
        }
        if let Some(id) = self.store_fatal_repair {
            page["store_fatal_repair"] = json!(id);
        }
        if let Some(consumer) = consumer {
            page["consumer"] = consumer;
        }
        if let Some(quiesced) = self.legacy_quiesced {
            page["legacy_quiesced"] = json!(quiesced);
        }
        if let Some(totals) = self.native_totals {
            page["native_totals"] = totals;
        }
        if let Some(batch) = batch.filter(|batch| batch.observation.is_some()) {
            page["observation"] =
                super::observation::project(batch, &page, self.store_fatal.as_ref());
        }
        encode(page, self.store_fatal)
    }
}

#[cfg(test)]
pub(super) fn commit_batch(
    shutdown: bool,
    deadline: Instant,
    mut next: impl FnMut() -> Result<CommittedPage, String>,
) -> Result<CommittedBatch, String> {
    commit_while(shutdown, deadline, || next().map(Some))
}

pub(super) fn commit_while(
    shutdown: bool,
    deadline: Instant,
    mut next: impl FnMut() -> Result<Option<CommittedPage>, String>,
) -> Result<CommittedBatch, String> {
    let mut outcome = CommittedBatch::default();
    while shutdown || outcome.pages < PAGES_PER_WAKE {
        if Instant::now() >= deadline {
            if outcome.pages == 0 {
                return Err(BATCH_EXPIRED.to_owned());
            }
            break;
        }
        match next() {
            Ok(Some(page)) => {
                outcome.pages += 1;
                outcome.record_count = outcome.record_count.saturating_add(page.record_count);
                outcome.remaining = page.remaining;
                outcome.store_fatal = page.store_fatal.filter(|fatal| !fatal.is_null());
                if outcome.remaining == 0 || outcome.store_fatal.is_some() {
                    break;
                }
            }
            Ok(None) => break,
            Err(error) if outcome.pages == 0 => return Err(error),
            Err(error) => {
                outcome.failure = Some(error);
                break;
            }
        }
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::super::UNHANDLED;
    use super::*;

    #[test]
    fn an_expired_batch_does_not_report_an_unattempted_commit() {
        assert!(matches!(
            commit_batch(false, Instant::now(), || panic!("the budget has elapsed")),
            Err(error) if error == BATCH_EXPIRED
        ));
    }

    #[test]
    fn a_poll_stops_at_the_page_limit_and_shutdown_finishes_the_queue() {
        let mut remaining = 10;
        let mut next = || {
            remaining -= 1;
            Ok(CommittedPage {
                record_count: 2,
                remaining,
                store_fatal: Some(Value::Null),
            })
        };
        let deadline = Instant::now() + Duration::from_secs(1);
        let batch = commit_batch(false, deadline, &mut next).unwrap();
        assert_eq!(batch.pages, 8);
        assert_eq!(batch.record_count, 16);
        assert_eq!(batch.remaining, 2);
        assert!(batch.store_fatal.is_none());

        let batch = commit_batch(true, deadline, next).unwrap();
        assert_eq!(batch.pages, 2);
        assert_eq!(batch.record_count, 4);
        assert_eq!(batch.remaining, 0);
    }

    #[test]
    fn a_failed_page_preserves_the_diagnostics_of_earlier_commits() {
        let mut calls = 0;
        let batch = commit_batch(false, Instant::now() + Duration::from_secs(1), || {
            calls += 1;
            if calls == 1 {
                Ok(CommittedPage {
                    record_count: 3,
                    remaining: 1,
                    store_fatal: None,
                })
            } else {
                Err(UNHANDLED.to_owned())
            }
        })
        .unwrap();
        assert_eq!(calls, 2);
        assert_eq!(batch.record_count, 3);
        assert_eq!(batch.pages, 1);
        assert_eq!(batch.failure.as_deref(), Some(UNHANDLED));
        let wire: Value = serde_json::from_slice(
            &batch
                .into_wire(&DirectEvidenceQueue::default(), None)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(wire["failed"], true);
        assert_eq!(wire["more"], false);
        assert!(wire.get("store_fatal_ack").is_none());
    }

    #[test]
    fn a_fatal_writer_signal_ends_the_batch_with_the_remaining_backlog() {
        let fatal = json!({"id": "writer-fatal-1", "code": "native_guard_store_sqlite_corrupt"});
        let batch = commit_batch(true, Instant::now() + Duration::from_secs(1), || {
            Ok(CommittedPage {
                record_count: 2,
                remaining: 1,
                store_fatal: Some(fatal.clone()),
            })
        })
        .unwrap();
        assert_eq!(batch.pages, 1);
        assert_eq!(batch.remaining, 1);
        assert_eq!(batch.store_fatal.as_ref(), Some(&fatal));
        let wire: Value = serde_json::from_slice(
            &batch
                .into_wire(&DirectEvidenceQueue::default(), Some("previous-failure"))
                .unwrap(),
        )
        .unwrap();
        assert_eq!(wire["record_count"], 2);
        assert_eq!(wire["more"], true);
        assert_eq!(wire["failed"], false);
        assert_eq!(wire["store_fatal"], fatal);
        assert_eq!(wire["store_fatal_ack"], "previous-failure");
    }
}
