//! Which of a command's matches are its own, as opposed to matches of a
//! command written inside it.
//!
//! A match of a command written inside another one counts segments of that
//! inner command. In `trap 'ssh web-1 uptime; touch done' EXIT` the login is
//! segment 0 of the handler, while segment 0 of the text is the whole `trap`.
//! Read as a segment of the text, a permission for the login would approve
//! the file write beside it. Only a command's own matches may therefore cover
//! a segment, and a match from inside can only hold the command back.

use std::time::Instant;

use guard_contracts::{
    GuardExecutionEnvironmentV1, NativeCommandObservationV1, NativeCommandPermissionObservationV1,
};

use super::{bound, inner, nested, CompiledNativeCommandControls};
use crate::CanonicalCommandV1;

impl CompiledNativeCommandControls {
    /// The matches among those recorded for `command` that count its own
    /// segments, or `None` when a command written inside it matched a rule
    /// or a GitHub permission the user has not allowed, or when the deadline
    /// passes before that is known.
    pub(in crate::native_command_controls) fn own_matches(
        &self,
        command: &CanonicalCommandV1,
        observations: &[NativeCommandObservationV1],
        permissions: &[NativeCommandPermissionObservationV1],
        deadline: Option<Instant>,
        context: crate::pretool::PathContext<'_>,
        environment: Option<&GuardExecutionEnvironmentV1>,
    ) -> Option<(
        Vec<NativeCommandObservationV1>,
        Vec<NativeCommandPermissionObservationV1>,
    )> {
        let source = inner::without_leading_comments(&command.normalized_text);
        if !nested::may_hold_a_command(source) && bound::with_bound_programs(source).is_empty() {
            return Some((observations.to_vec(), permissions.to_vec()));
        }
        // A command that cannot be read again before the deadline has no
        // match known to be its own, so nothing is covered.
        let model = inner::model_of(command, source)?;
        let (own, _) = self
            .observe_whole(&model, deadline, context, environment)
            .ok()?;
        let (kept, inside): (Vec<_>, Vec<_>) = observations
            .iter()
            .cloned()
            .partition(|observation| own.observations.contains(observation));
        let (kept_permissions, inside_permissions): (Vec<_>, Vec<_>) = permissions
            .iter()
            .cloned()
            .partition(|observation| own.permission_observations.contains(observation));
        let allowed = inside.iter().all(|observation| {
            observation.effective_segment_indexes.is_empty()
                || self.rule_settles_at_allow(&observation.rule_id)
        }) && self.github_permissions_granted(&inside_permissions);
        allowed.then_some((kept, kept_permissions))
    }
}
