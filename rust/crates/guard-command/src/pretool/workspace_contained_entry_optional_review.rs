//! Proven completion of the optional entry screens without changing a review.

use std::path::Path;

use guard_contracts::PreToolResultV1;

use super::Call;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::pretool) enum ReviewScreen {
    EntryDisabled,
    Completed,
    Refused,
}

impl ReviewScreen {
    pub(in crate::pretool) fn completed(self) -> bool {
        matches!(self, Self::EntryDisabled | Self::Completed)
    }
}

pub(in crate::pretool) fn admit(result: &mut PreToolResultV1, call: &Call<'_>) {
    super::screen(result, call, true);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GateState {
    Disabled,
    Enabled,
    Unknown,
}

/// The normal enabled() treats damaged/missing authority as off. A new
/// optional review must distinguish unknown state from a known gate choice.
fn gate_state(home: Option<&str>, harness: &str) -> GateState {
    let Some(home) = home.map(Path::new).filter(|path| path.is_dir()) else {
        return GateState::Unknown;
    };
    let Some(gate) = crate::contained_entry::effective(home) else {
        return GateState::Unknown;
    };
    if gate.turns_on(harness, crate::contained_entry::on_by_default(harness)) {
        GateState::Enabled
    } else {
        GateState::Disabled
    }
}

fn complete_call(call: &Call<'_>) -> bool {
    call.model.is_some()
        && call.controls.is_some()
        && call.context.cwd.is_some()
        && call.context.home_dir.is_some()
        && call.context.guard_home.is_some()
        && call.event == "PreToolUse"
        && crate::contained_entry::HARNESSES.contains(&call.harness)
        && call.command_text.is_some()
        && !crate::pretool::git_probe::probe_budget_spent(call.deadline)
}

pub(in crate::pretool) fn screen_without_admission(
    result: &mut PreToolResultV1,
    call: &Call<'_>,
) -> ReviewScreen {
    if !complete_call(call)
        || !crate::pretool::generic::optional_workspace_box::completed_review(result)
    {
        return ReviewScreen::Refused;
    }
    match gate_state(call.context.guard_home, call.harness) {
        GateState::Disabled => ReviewScreen::EntryDisabled,
        GateState::Unknown => ReviewScreen::Refused,
        GateState::Enabled => {
            let screened = super::screen(result, call, false);
            if screened == ReviewScreen::Completed
                && gate_state(call.context.guard_home, call.harness) == GateState::Enabled
            {
                screened
            } else {
                ReviewScreen::Refused
            }
        }
    }
}

/// This runs *inside* the ordinary entry screen's actual lending scope.
/// The outer view may have been absent; that says nothing about this view.
#[cfg(unix)]
pub(super) fn local_view(issued: &Call<'_>, effective: &Call<'_>, workspace: &Path) -> bool {
    let (Some(cwd), Some(home), Some(text)) = (
        issued.context.cwd,
        issued.context.home_dir.map(Path::new),
        issued.command_text,
    ) else {
        return false;
    };
    let session = crate::contained_box_view::session_of(issued.harness, issued.payload);
    issued.harness == effective.harness
        && issued.event == effective.event
        && issued.context.cwd == effective.context.cwd
        && issued.context.home_dir == effective.context.home_dir
        && issued.context.guard_home == effective.context.guard_home
        && issued.command_text == effective.command_text
        && issued.payload == effective.payload
        && issued.model.zip(effective.model).is_some_and(|(left, right)| std::ptr::eq(left, right))
        && Path::new(cwd).canonicalize().ok().as_deref() == Some(workspace)
        && crate::contained_box_view::active_ungranted_view_for(session)
        && super::super::lent::no_command_loan_candidates(text)
        && crate::restricted_pytest::linked_checkout(workspace, Some(home)).is_none()
        && crate::restricted_pytest::declared_roots(workspace, Some(home), None)
            .iter()
            .all(|root| root.starts_with(workspace))
}

#[cfg(not(unix))]
pub(super) fn local_view(_issued: &Call<'_>, _effective: &Call<'_>, _workspace: &Path) -> bool {
    false
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn review_gate_distinguishes_actual_off_from_unknown() {
        let directory = tempfile::tempdir().unwrap();
        let home = directory.path().to_str();
        let gate = crate::contained_entry::Gate::with_declined(
            BTreeSet::new(),
            BTreeSet::from(["omp".to_owned()]),
        )
        .unwrap();
        crate::contained_entry::write(directory.path(), &gate).unwrap();
        assert_eq!(gate_state(home, "omp"), GateState::Disabled);
        let enabled =
            crate::contained_entry::Gate::new(BTreeSet::from(["omp".to_owned()])).unwrap();
        crate::contained_entry::write(directory.path(), &enabled).unwrap();
        assert_eq!(gate_state(home, "omp"), GateState::Enabled);
        std::fs::write(crate::contained_entry::gate_path(directory.path()), "{invalid").unwrap();
        assert_eq!(gate_state(home, "omp"), GateState::Unknown);
        assert_eq!(gate_state(None, "omp"), GateState::Unknown);
    }

    #[test]
    fn gate_off_does_not_hide_an_incomplete_review() {
        let directory = tempfile::tempdir().unwrap();
        let gate = crate::contained_entry::Gate::with_declined(
            BTreeSet::new(),
            BTreeSet::from(["omp".to_owned()]),
        )
        .unwrap();
        crate::contained_entry::write(directory.path(), &gate).unwrap();
        let payload = serde_json::json!({"session_id": "synthetic", "tool_name": "bash"});
        let call = Call {
            model: None,
            controls: None,
            context: crate::pretool::PathContext {
                cwd: directory.path().to_str(),
                guard_home: directory.path().to_str(),
                ..Default::default()
            },
            execution_environment: None,
            harness: "omp",
            event: "PreToolUse",
            payload: &payload,
            command_text: Some("echo synthetic"),
            deadline: None,
        };
        assert_eq!(
            gate_state(call.context.guard_home, call.harness),
            GateState::Disabled
        );
        assert!(!complete_call(&call), "an off gate does not complete missing controls");
    }
}
