//! A fixed-spelling policy alternative from a direct optional workspace conversion.
//! The original text cannot launch the box. Only the intact, completed ordinary
//! review the converter replaced may survive; no containment or new allow is issued.

use std::cell::{Cell, RefCell};
use std::time::Instant;

use guard_contracts::{GuardExecutionEnvironmentV1, PreToolResultV1};
use serde_json::Value;

use super::super::{workspace_contained::entry, PathContext};
use super::{
    chain_literals, contained_publish, inert_unquoted_heredocs, substituted_input,
    windows_host_steps,
};
use crate::native_command_controls::CompiledNativeCommandControls;

pub(in crate::pretool) struct ProjectionVerdict {
    pub(in crate::pretool) primary: PreToolResultV1,
    pub(in crate::pretool) optional_review: Option<DirectOptionalReview>,
}

pub(super) struct CapturedReview {
    pub(super) before: PreToolResultV1,
    pub(super) review: PreToolResultV1,
}

/// Never serialized or retained between calls. Construction stays in the
/// direct evaluator, after its actual optional conversion and final screens.
pub(in crate::pretool) struct DirectOptionalReview {
    original: String,
    projected: String,
    before: PreToolResultV1,
    review: PreToolResultV1,
}

impl DirectOptionalReview {
    pub(in crate::pretool) fn into_review(
        self,
        original: &str,
        projected: &str,
    ) -> Option<PreToolResultV1> {
        (self.original == original
            && self.projected == projected
            && completed_review(&self.before)
            && completed_review(&self.review)
            && self.before.action == self.review.action
            && self.before.command_extensions == self.review.command_extensions
            && (self.before.minimum_action != "require-reapproval"
                || self.review.minimum_action == "require-reapproval"))
        .then_some(self.review)
    }

    #[cfg(test)]
    pub(in crate::pretool) fn test_review(
        original: &str,
        projected: &str,
        before: PreToolResultV1,
        review: PreToolResultV1,
    ) -> Self {
        Self {
            original: original.into(),
            projected: projected.into(),
            before,
            review,
        }
    }
}

pub(in crate::pretool) fn completed_review(result: &PreToolResultV1) -> bool {
    matches!(result.minimum_action.as_str(), "review" | "require-reapproval")
        && result.policy_action == result.minimum_action
        && result.decision == "deny"
        && !result.explicitly_benign
        && !result.action.sensitive_target
        && result.reason_code != "native_command_extension_evaluation_timed_out"
        && contained_publish::clean_evidence(result)
}

/// Common normal route and the fixed-reader's direct-origin check.
pub(super) fn quoted(
    payload: &Value,
    context: PathContext<'_>,
    call: (&str, &str),
    evaluate: impl Fn(&Value) -> PreToolResultV1,
) -> PreToolResultV1 {
    let judge = |payload: &Value| {
        let judged = chain_literals::rejudge(evaluate(payload), payload, context, &evaluate);
        let judged = contained_publish::rejudge(judged, payload, context, call, &evaluate);
        windows_host_steps::rejudge(judged, payload, context, &evaluate)
    };
    let settle = |payload: &Value| {
        substituted_input::rejudge(judge(payload), payload, context, judge)
    };
    inert_unquoted_heredocs::rejudge(settle(payload), payload, context, settle)
}

pub(super) struct ProjectionCall<'a> {
    pub(super) harness: &'a str,
    pub(super) event: &'a str,
    pub(super) original: &'a Value,
    pub(super) controls: Option<&'a CompiledNativeCommandControls>,
    pub(super) context: PathContext<'a>,
    pub(super) execution_environment: Option<&'a GuardExecutionEnvironmentV1>,
    pub(super) deadline: Option<Instant>,
}

impl ProjectionCall<'_> {
    /// Evaluate each projected request once through the normal chain. A
    /// direct result is allowed to carry its alternative only if no child
    /// evaluation was attempted and the chain returned it unchanged.
    pub(super) fn judge(&self, payload: &Value) -> ProjectionVerdict {
        let evaluate = |payload: &Value| {
            super::evaluate_envelope(
                self.harness,
                self.event,
                payload,
                self.controls,
                self.deadline,
                self.context,
                self.execution_environment,
                true,
            )
        };
        let call = (self.harness, self.event);
        let Some((original, projected)) = local_pair(self, payload) else {
            return ProjectionVerdict {
                primary: quoted(payload, self.context, call, evaluate),
                optional_review: None,
            };
        };
        let mut optional = None;
        let direct = super::evaluate_envelope_with_optional_review(
            self.harness,
            self.event,
            payload,
            self.controls,
            self.deadline,
            self.context,
            self.execution_environment,
            true,
            Some(&mut optional),
        );
        let primary = direct.clone();
        let first = RefCell::new(Some(direct));
        let child_called = Cell::new(false);
        let evaluate = |child: &Value| {
            if let Some(direct) = first.borrow_mut().take() {
                if child == payload {
                    return direct;
                }
            }
            child_called.set(true);
            evaluate(child)
        };
        let result = quoted(payload, self.context, call, evaluate);
        let optional_review = if optional.is_some()
            && !child_called.get()
            && first.borrow().is_none()
            && result == primary
            && !super::super::git_probe::probe_budget_spent(self.deadline)
            && local_pair(self, payload)
                .is_some_and(|(raw, written)| raw == original && written == projected)
        {
            optional.map(|capture| DirectOptionalReview {
                original,
                projected,
                before: capture.before,
                review: capture.review,
            })
        } else {
            None
        };
        ProjectionVerdict {
            primary: result,
            optional_review,
        }
    }
}

#[cfg(unix)]
fn local_pair(call: &ProjectionCall<'_>, payload: &Value) -> Option<(String, String)> {
    use std::path::Path;

    if !entry::budget::screens_answer()
        || super::super::git_probe::probe_budget_spent(call.deadline)
    {
        return None;
    }
    let original = super::extract_generic_signals(call.original).ok()?.command?;
    let projected = super::extract_generic_signals(payload).ok()?.command?;
    if original == projected
        || super::payload_with_command(call.original, &original, &projected) != *payload
    {
        return None;
    }
    for text in [&original, &projected] {
        // These are extra conservative vetoes, not evidence of shell safety.
        if text.contains('~')
            || text.contains("$HOME")
            || text.contains("${HOME")
            || text.contains("../")
            || text.contains("/..")
            || !super::super::workspace_contained::lent::no_command_loan_candidates(text)
        {
            return None;
        }
    }
    let context = call.context;
    let workspace = super::super::workspace_contained::admitted_workspace(context)?;
    let home = Path::new(context.home_dir?);
    if Path::new(context.cwd?).canonicalize().ok()? != workspace {
        return None;
    }
    let session = crate::contained_box_view::session_of(call.harness, call.original);
    if !crate::contained_box_view::no_external_view_for(session)
        || crate::restricted_pytest::linked_checkout(&workspace, Some(home)).is_some()
        || crate::restricted_pytest::declared_roots(&workspace, Some(home), None)
            .iter()
            .any(|root| !root.starts_with(&workspace))
    {
        return None;
    }
    for text in [&original, &projected] {
        if crate::contained_box_fit::launch_root(text, &workspace, home).as_ref()
            != Some(&workspace)
            || crate::restricted_pytest::workspace_scratch_root(text, &workspace, Some(home)).is_some()
        {
            return None;
        }
    }
    let original_shape = super::super::workspace_session_home(Some(home), || {
        super::super::workspace_exact_shape(&original, &workspace)
    });
    let projected_shape = super::super::workspace_session_home(Some(home), || {
        super::super::workspace_exact_shape(&projected, &workspace)
    })?;
    if original_shape.is_some()
        || !super::super::workspace_runs_whole(&projected_shape)
        || !projected_shape.read_files.is_empty()
        || super::super::git_probe::probe_budget_spent(call.deadline)
    {
        return None;
    }
    Some((original, projected))
}

#[cfg(not(unix))]
fn local_pair(_call: &ProjectionCall<'_>, _payload: &Value) -> Option<(String, String)> {
    None
}

/// All settles after ordinary workspace conversion. Normal execution keeps
/// its existing mode. An intact optional review runs the same screens under
/// the same deadline, without the final optional entry promotion.
pub(super) fn finish(
    result: &mut PreToolResultV1,
    pre_floor: &(String, String),
    call: &entry::Call<'_>,
    spelled: bool,
    promote: bool,
) -> bool {
    super::super::git_local_writes::settle(
        result,
        pre_floor,
        call.model,
        call.controls,
        call.context,
        call.deadline,
        call.execution_environment,
    );
    if call.event == "PreToolUse" {
        super::super::lockfile_install::settle(
            result,
            call.model,
            call.context,
            call.deadline,
            call.execution_environment,
        );
    }
    let mut completed = promote;
    if !spelled && entry::budget::screens_answer() {
        let screen_deadline = if promote {
            entry::screen_deadline(result, call.deadline)
        } else {
            call.deadline
        };
        let _entry_budget =
            super::super::search_scope_budget::begin_submission_budget(screen_deadline);
        if promote {
            entry::admit(result, call);
        } else {
            completed = entry::screen_without_admission(result, call).completed();
        }
    }
    crate::native_command_controls::explain_expired_proof(
        result,
        super::super::git_probe::probe_budget_spent(call.deadline),
    );
    completed
}
