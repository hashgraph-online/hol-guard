//! Observe the result of an interrupted target without continuing its mutation.

use serde_json::Value;

use super::super::{
    abandoned, finish, invalid, AbandonedWorkflow, FinishWorkflow, UnansweredTarget,
};
use super::{recover, InterruptedWorkflow};

pub(crate) enum InterruptedReport {
    /// The rows and copies came from the same read-only acknowledged prefix.
    Observed(Value),
    /// The partial finalizer can report planned copies, not verified receipts.
    Finalizer(Value),
}

pub(crate) fn interrupted(work: &InterruptedWorkflow) -> Result<Value, String> {
    match observe_interrupted(work)? {
        InterruptedReport::Observed(report) | InterruptedReport::Finalizer(report) => Ok(report),
    }
}

/// A completed receipt wins over an unanswered write's transport error.
pub(crate) fn observe_interrupted(work: &InterruptedWorkflow) -> Result<InterruptedReport, String> {
    let prior = &work.interrupted_workflow;
    let harness = prior.receipt_workflow.next_harness().ok_or_else(invalid)?;
    if work.transport_error.is_empty() {
        return Err(invalid());
    }
    if let Ok(report) = recover(prior) {
        return Ok(InterruptedReport::Observed(report));
    }
    let unfinished = FinishWorkflow {
        workflow: prior.receipt_workflow.clone(),
        home: prior.home.clone(),
        workspace: prior.workspace.clone(),
        guard_home: prior.guard_home.clone(),
        transport_error: Some(work.transport_error.clone()),
        advancement_error: None,
        verify_report: false,
    };
    match finish(&unfinished) {
        Ok(report) if report["status"] == "partial" => Ok(InterruptedReport::Finalizer(report)),
        _ => abandoned(&AbandonedWorkflow {
            abandoned_workflow: prior.receipt_workflow.clone(),
            guard_home: prior.guard_home.clone(),
            unanswered: Some(UnansweredTarget {
                harness: harness.to_owned(),
                error: work.transport_error.clone(),
            }),
        })
        .map(InterruptedReport::Observed),
    }
}
