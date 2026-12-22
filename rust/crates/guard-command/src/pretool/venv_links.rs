//! A box is chosen only when it can read the workspace's installed packages.

use super::{PathContext, PreToolDecisionV1};
use crate::restricted_pytest::venv_record::venv_links_admissible;
use std::path::Path;

/// Turns a sandbox requirement into the ordinary review when the workspace's
/// environment shares files the box would withhold, so the user is asked
/// instead of given a command that fails inside it.
pub(super) fn reviewed_if_unreadable(
    mut decision: PreToolDecisionV1,
    context: PathContext<'_>,
) -> PreToolDecisionV1 {
    if decision.minimum_action != "sandbox-required" {
        return decision;
    }
    let workspace = context.cwd.and_then(|cwd| {
        crate::workspace_roots::workspace_admissible(
            Path::new(cwd),
            context.home_dir.map(Path::new),
        )
    });
    if workspace.is_none_or(|workspace| venv_links_admissible(&workspace)) {
        return decision;
    }
    decision.decision = "deny".into();
    decision.minimum_action = "review".into();
    decision.explicitly_benign = false;
    decision.reason_code = "native_command_review_required".into();
    decision.reason = "HOL Guard requires review because its sandbox cannot read this \
                       project's installed packages: they are shared with a package store \
                       and are too many, or do not match what was installed."
        .into();
    decision
}
