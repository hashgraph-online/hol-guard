//! Diagnostic counts of how the resident settled direct hooks.
//!
//! Each direct hook adds one to the cell for its harness and its outcome: an
//! answer, or the reason it deferred to the daemon. The cells are a fixed
//! table of atomics, so counting takes no lock and allocates nothing on the
//! hook path. A harness is counted under one of a fixed set of names, and any
//! other name under `other`; the request's own strings, paths, commands and
//! payloads are never kept.
//!
//! A request the daemon sends while it reviews a hook itself is counted in a
//! separate table, projected as `via_daemon`. The daemon already records that
//! hook as its own native route, so counting it under the harness as well
//! would report one hook twice to a reader that adds the two lanes together.
//! The daemon marks those requests `via_daemon`; a CLI bridge asking the
//! resident before any daemon review leaves it unset and is counted under
//! the harness as before.
//!
//! A receipt-only question from Guard's contained sink is counted in a third
//! table, projected as `receipt_only`. The sink asks it while running a call
//! the harness hook already settled, so it is not another hook answer.
//!
//! The counts are diagnostics only. Nothing in the resident or the daemon
//! reads them to decide a hook. The daemon receives them on each evidence
//! drain page and logs when they change. They run from the start of the
//! queue whose epoch the page names.

use crate::hook_direct::cursor::CursorDefer;
use crate::hook_direct::{HookDirectDefer, HookDirectRequestV1};
use crate::policy_store::policy_store_direct_lane::DirectLaneDefer;
use crate::policy_store::PolicySnapshotStore;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

/// Advertised so the daemon sends `via_daemon` only to a resident that
/// accepts it; an older resident rejects unknown request fields.
pub(crate) const VIA_DAEMON_FEATURE: &str = "hook-direct-via-daemon-v1";

/// The direct harnesses, then `other` for every name outside them.
const HARNESS_NAMES: [&str; HARNESS_SLOTS] = [
    "codex",
    "claude-code",
    "cursor",
    "copilot",
    "kimi",
    "devin",
    "zcode",
    "openclaw",
    "hermes",
    "cline",
    "opencode",
    "grok",
    "pi",
    "omp",
    "qoder",
    "other",
];
const HARNESS_SLOTS: usize = 16;
const OTHER_HARNESS: usize = HARNESS_SLOTS - 1;
/// An answer, then every reason a direct hook defers, in slot order.
const OUTCOMES: [Option<HookDirectDefer>; OUTCOME_SLOTS] = [
    None,
    Some(HookDirectDefer::HarnessUnsupported),
    Some(HookDirectDefer::HarnessUnmanaged),
    Some(HookDirectDefer::EventUnsupported),
    Some(HookDirectDefer::PayloadUnsupported),
    Some(HookDirectDefer::TransitionProbe),
    Some(HookDirectDefer::WorkspaceMissing),
    Some(HookDirectDefer::WorkspaceInvalid),
    Some(HookDirectDefer::BindingIncomplete),
    Some(HookDirectDefer::HomeMismatch),
    Some(HookDirectDefer::LocalCliRules),
    Some(HookDirectDefer::PromptNotice),
    Some(HookDirectDefer::PermissionNotice),
    Some(HookDirectDefer::ExecutionEnvironmentInvalid),
    Some(HookDirectDefer::EvidenceUndrained),
    Some(HookDirectDefer::EvidenceFull),
    Some(HookDirectDefer::ContainedRouteFailed),
    Some(HookDirectDefer::EdgeFailed),
    Some(HookDirectDefer::NotAllow),
    Some(HookDirectDefer::SavedDecision),
    Some(HookDirectDefer::ReviewQueue),
    Some(HookDirectDefer::RuntimeSuperseded),
    Some(HookDirectDefer::StructuredMediation),
    Some(HookDirectDefer::Lane(DirectLaneDefer::Unbound)),
    Some(HookDirectDefer::Lane(DirectLaneDefer::SnapshotUnavailable)),
    Some(HookDirectDefer::Lane(DirectLaneDefer::AckMissing)),
    Some(HookDirectDefer::Lane(DirectLaneDefer::AckMismatch)),
    Some(HookDirectDefer::Lane(DirectLaneDefer::AckExpired)),
    Some(HookDirectDefer::Lane(DirectLaneDefer::WorkspaceUnknown)),
    Some(HookDirectDefer::Lane(DirectLaneDefer::InputChanged)),
    Some(HookDirectDefer::EmergencySafeProfile),
    Some(HookDirectDefer::Cursor(CursorDefer::Platform)),
    Some(HookDirectDefer::Cursor(CursorDefer::ReceiptOnly)),
    Some(HookDirectDefer::Cursor(CursorDefer::ProbeUnnamed)),
    Some(HookDirectDefer::Cursor(CursorDefer::SinkSource)),
    Some(HookDirectDefer::Cursor(CursorDefer::SinkArgv)),
    Some(HookDirectDefer::Cursor(CursorDefer::SinkHome)),
    Some(HookDirectDefer::Cursor(CursorDefer::SinkWorkspace)),
    Some(HookDirectDefer::Cursor(CursorDefer::SinkSnapshot)),
    Some(HookDirectDefer::GitContextReview),
    Some(HookDirectDefer::ExtensionTimedOut),
    Some(HookDirectDefer::LifecycleUnsettled),
    Some(HookDirectDefer::DeadlineMissed),
];
const OUTCOME_SLOTS: usize = 43;
const ANSWER: &str = "answer";
/// The field the contained sink stamps on its receipt-only question.
const RECEIPT_ONLY_FIELD: &str = "guard_containment_receipt_only";
const BATCH_COUNTER_SCHEMA: &str = "guard-hook-direct-route-counters.v1";

/// The counting slot of a harness name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HarnessSlot(usize);

impl HarnessSlot {
    pub(crate) fn of(harness: &str) -> Self {
        Self(match harness {
            "codex" => 0,
            "claude-code" => 1,
            "cursor" => 2,
            "copilot" => 3,
            "kimi" => 4,
            "devin" => 5,
            "zcode" => 6,
            "openclaw" => 7,
            "hermes" => 8,
            "cline" => 9,
            "opencode" => 10,
            "grok" => 11,
            "pi" => 12,
            "omp" => 13,
            "qoder" => 14,
            _ => OTHER_HARNESS,
        })
    }
}

fn outcome_slot(outcome: Option<HookDirectDefer>) -> usize {
    let Some(defer) = outcome else {
        return 0;
    };
    match defer {
        HookDirectDefer::HarnessUnsupported => 1,
        HookDirectDefer::HarnessUnmanaged => 2,
        HookDirectDefer::EventUnsupported => 3,
        HookDirectDefer::PayloadUnsupported => 4,
        HookDirectDefer::TransitionProbe => 5,
        HookDirectDefer::WorkspaceMissing => 6,
        HookDirectDefer::WorkspaceInvalid => 7,
        HookDirectDefer::BindingIncomplete => 8,
        HookDirectDefer::HomeMismatch => 9,
        HookDirectDefer::LocalCliRules => 10,
        HookDirectDefer::PromptNotice => 11,
        HookDirectDefer::PermissionNotice => 12,
        HookDirectDefer::ExecutionEnvironmentInvalid => 13,
        HookDirectDefer::EvidenceUndrained => 14,
        HookDirectDefer::EvidenceFull => 15,
        HookDirectDefer::ContainedRouteFailed => 16,
        HookDirectDefer::EdgeFailed => 17,
        HookDirectDefer::NotAllow => 18,
        HookDirectDefer::SavedDecision => 19,
        HookDirectDefer::ReviewQueue => 20,
        HookDirectDefer::RuntimeSuperseded => 21,
        HookDirectDefer::StructuredMediation => 22,
        HookDirectDefer::Lane(lane) => match lane {
            DirectLaneDefer::Unbound => 23,
            DirectLaneDefer::SnapshotUnavailable => 24,
            DirectLaneDefer::AckMissing => 25,
            DirectLaneDefer::AckMismatch => 26,
            DirectLaneDefer::AckExpired => 27,
            DirectLaneDefer::WorkspaceUnknown => 28,
            DirectLaneDefer::InputChanged => 29,
        },
        HookDirectDefer::EmergencySafeProfile => 30,
        HookDirectDefer::Cursor(cursor) => match cursor {
            CursorDefer::Platform => 31,
            CursorDefer::ReceiptOnly => 32,
            CursorDefer::ProbeUnnamed => 33,
            CursorDefer::SinkSource => 34,
            CursorDefer::SinkArgv => 35,
            CursorDefer::SinkHome => 36,
            CursorDefer::SinkWorkspace => 37,
            CursorDefer::SinkSnapshot => 38,
        },
        HookDirectDefer::GitContextReview => 39,
        HookDirectDefer::ExtensionTimedOut => 40,
        HookDirectDefer::LifecycleUnsettled => 41,
        HookDirectDefer::DeadlineMissed => 42,
    }
}

fn outcome_code(outcome: Option<HookDirectDefer>) -> &'static str {
    outcome.map_or(ANSWER, HookDirectDefer::code)
}

/// One counter per harness slot and outcome slot.
pub(crate) struct DirectHookCounters {
    cells: [AtomicU64; HARNESS_SLOTS * OUTCOME_SLOTS],
    via_daemon: [AtomicU64; HARNESS_SLOTS * OUTCOME_SLOTS],
    receipt_only: [AtomicU64; HARNESS_SLOTS * OUTCOME_SLOTS],
}

impl Default for DirectHookCounters {
    fn default() -> Self {
        Self {
            cells: std::array::from_fn(|_| AtomicU64::new(0)),
            via_daemon: std::array::from_fn(|_| AtomicU64::new(0)),
            receipt_only: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }
}

impl DirectHookCounters {
    pub(crate) fn record(&self, harness: HarnessSlot, outcome: Option<HookDirectDefer>) {
        Self::add(&self.cells, harness, outcome);
    }

    /// Count a request the daemon sent while reviewing the hook itself.
    pub(crate) fn record_via_daemon(&self, harness: HarnessSlot, outcome: Option<HookDirectDefer>) {
        Self::add(&self.via_daemon, harness, outcome);
    }

    /// Count a receipt-only question from the contained sink.
    pub(crate) fn record_receipt_only(
        &self,
        harness: HarnessSlot,
        outcome: Option<HookDirectDefer>,
    ) {
        Self::add(&self.receipt_only, harness, outcome);
    }

    fn add(cells: &[AtomicU64], harness: HarnessSlot, outcome: Option<HookDirectDefer>) {
        let cell = harness.0 * OUTCOME_SLOTS + outcome_slot(outcome);
        if let Some(cell) = cells.get(cell) {
            cell.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn count(cells: &[AtomicU64], harness: usize, outcome: usize) -> u64 {
        cells
            .get(harness * OUTCOME_SLOTS + outcome)
            .map_or(0, |cell| cell.load(Ordering::Relaxed))
    }

    fn by_harness(&self) -> BTreeMap<&'static str, BTreeMap<&'static str, u64>> {
        Self::table(&self.cells)
    }

    fn table(cells: &[AtomicU64]) -> BTreeMap<&'static str, BTreeMap<&'static str, u64>> {
        let mut by_harness = BTreeMap::new();
        for (harness, name) in HARNESS_NAMES.iter().enumerate() {
            let mut outcomes = BTreeMap::new();
            for (slot, outcome) in OUTCOMES.iter().enumerate() {
                let count = Self::count(cells, harness, slot);
                if count > 0 {
                    outcomes.insert(outcome_code(*outcome), count);
                }
            }
            if !outcomes.is_empty() {
                by_harness.insert(*name, outcomes);
            }
        }
        by_harness
    }

    /// The nonzero counts, by harness name and then by outcome code.
    pub(crate) fn snapshot(&self) -> Value {
        self.projection(json!({ "by_harness": self.by_harness() }))
    }

    /// The bounded native projection carried by the evidence batch reply.
    pub(crate) fn batch_snapshot(&self) -> Value {
        self.projection(json!({ "schema": BATCH_COUNTER_SCHEMA, "by_harness": self.by_harness() }))
    }

    /// Add the daemon's own requests and the sink's receipt-only questions
    /// beside `by_harness` when there are any, so a projection without them
    /// keeps its earlier shape.
    fn projection(&self, mut value: Value) -> Value {
        for (key, cells) in [
            ("via_daemon", &self.via_daemon),
            ("receipt_only", &self.receipt_only),
        ] {
            let table = Self::table(cells);
            if !table.is_empty() {
                if let Some(object) = value.as_object_mut() {
                    object.insert(key.to_owned(), json!(table));
                }
            }
        }
        value
    }
}

/// Settle one direct hook with `answer` and count how it was settled.
pub(crate) fn counted(
    request: HookDirectRequestV1,
    policy_store: &PolicySnapshotStore,
    answer: impl FnOnce(HookDirectRequestV1, &PolicySnapshotStore) -> Result<Value, HookDirectDefer>,
) -> Result<Value, HookDirectDefer> {
    let harness = HarnessSlot::of(&request.harness);
    let via_daemon = request.via_daemon;
    let receipt_only = request.payload.get(RECEIPT_ONLY_FIELD) == Some(&Value::Bool(true));
    let outcome = answer(request, policy_store);
    let counters = policy_store.direct_evidence().counters();
    let settled = outcome.as_ref().err().copied();
    if via_daemon {
        counters.record_via_daemon(harness, settled);
    } else if receipt_only {
        counters.record_receipt_only(harness, settled);
    } else {
        counters.record(harness, settled);
    }
    outcome
}

#[cfg(test)]
#[path = "hook_direct_counters_tests.rs"]
mod tests;
