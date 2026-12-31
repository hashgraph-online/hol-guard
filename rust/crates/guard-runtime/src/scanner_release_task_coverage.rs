//! Preserve unknown MCP task observations without inventing declaration changes.
use super::{CapabilityChanges, Side};
use serde::Deserialize;

pub(super) const FEATURE: &str = "native-scanner-release-task-coverage-v1";
const TASK: &str = "capability:tasks";
const STDIO: &str = "transport:stdio";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TaskCoverage {
    current_absence: bool,
    baseline_absence: bool,
}

fn contains(labels: Option<&[String]>, label: &str) -> bool {
    labels.is_some_and(|labels| labels.iter().any(|value| value == label))
}

fn delta(positive: &Side, absent: &Side, measured: bool) -> (bool, bool) {
    let declared = contains(positive.declared.as_deref(), TASK);
    let observed = contains(positive.observed.as_deref(), TASK);
    if positive.declared.is_none()
        || positive.observed.is_none()
        || absent.declared.is_none()
        || absent.observed.is_none()
        || contains(absent.declared.as_deref(), TASK)
        || contains(absent.observed.as_deref(), TASK)
    {
        return (false, true);
    }
    if !observed {
        return (declared, !declared);
    }
    if !contains(positive.observed.as_deref(), STDIO) {
        return (declared, true);
    }
    (declared, !measured)
}

/// Withhold only the unsupported observation, keeping any known declaration.
pub(super) fn apply(
    changes: &mut CapabilityChanges<'_>,
    current: &Side,
    baseline: &Side,
    coverage: &TaskCoverage,
) -> bool {
    let (declared_added, unknown_added) = if changes.added.contains(&TASK) {
        delta(current, baseline, coverage.baseline_absence)
    } else {
        (false, false)
    };
    let (declared_removed, unknown_removed) = if changes.removed.contains(&TASK) {
        delta(baseline, current, coverage.current_absence)
    } else {
        (false, false)
    };
    if unknown_added || unknown_removed {
        changes.status = "unknown";
        if unknown_added && !declared_added {
            changes.added.retain(|label| *label != TASK);
        }
        if unknown_removed && !declared_removed {
            changes.removed.retain(|label| *label != TASK);
        }
        true
    } else {
        false
    }
}
