//! Joining the raw command's decision with its redirect-free projection.

use super::*;

/// Read-only routes a Windows workspace run may stand in for when the
/// planner writes the run's log itself: the test runners, a Node tool such as
/// the type checker, and a Python program of the project.
const WINDOWS_LOGGED_RUNS: [&str; 6] = [
    "native_node_tool_readonly_containment_required",
    "native_node_test_readonly_containment_required",
    "native_package_test_readonly_containment_required",
    "native_pytest_readonly_containment_required",
    "native_python_eval_readonly_containment_required",
    "native_vitest_readonly_containment_required",
];

/// Whether the redirect-free text earned a read-only route while the
/// Windows planner reads the raw text's redirect. Such a route cannot write
/// the log, so the raw text needs its own pass through the planner gate.
pub(in crate::pretool) fn windows_test_route(
    projected: &PreToolResultV1,
    projection: &RedirectProjection,
) -> bool {
    projection.windows_log
        && projected.minimum_action == "sandbox-required"
        && WINDOWS_LOGGED_RUNS.contains(&projected.reason_code.as_str())
}

/// Keep the projected command's floors and raise them by any independent
/// floor of the raw command. The raw text's generic "unparsed command"
/// review is the only floor the projection discharges, except that a file
/// write still requires review unless its target passes the same check as a
/// file-edit tool's write and the command itself is allowed.
pub(in crate::pretool) fn join(
    mut projected: PreToolResultV1,
    raw: PreToolResultV1,
    projection: &RedirectProjection,
    planned: Option<PreToolResultV1>,
) -> PreToolResultV1 {
    let (writes_file, bounded_writes) = (projection.writes_file, projection.bounded_writes);
    // Stripping a benign descriptor copy must not replace an allow the raw
    // command already earned. A file write still goes through the floors below.
    if !writes_file
        && raw.decision == "allow"
        && matches!(raw.minimum_action.as_str(), "allow" | "warn")
    {
        return raw;
    }
    // A network read's body may still be saved to a scratch file, which no
    // tool loads on its own.
    let scratch_body = projection.scratch_writes
        && projected.reason_code == crate::pretool::curl_reads::NETWORK_READ_REASON;
    // The sandbox runs the command as written, so only a route the written
    // text earns itself may take a command whose copy was respelled.
    if projection.respelled_copy
        && projected.minimum_action == "sandbox-required"
        && redirect_disqualifies_containment(&projected.reason_code)
    {
        return raw;
    }
    let other_proof =
        projection.init_chain && projected.reason_code != crate::pretool::git_init_chain::REASON;
    // A scratch log the sink writes itself leaves the core's own sandbox
    // route intact: the redirect is peeled before anything runs.
    // On Windows the workspace planner writes `> file` itself, so the
    // redirect leaves the projection's own workspace route in place.
    // The raw text, redirect included, replaces such a read-only route only
    // when the Windows planner gate admitted it as a workspace run with every
    // screen it applies.
    if windows_test_route(&projected, projection) {
        if let Some(planned) = planned.filter(|planned| {
            planned.minimum_action == "sandbox-required"
                && planned.reason_code == "native_workspace_containment_required"
        }) {
            projected = planned;
        }
    }
    let windows_log =
        projection.windows_log && projected.reason_code == "native_workspace_containment_required";
    let sink_log = (projection.sink_log || windows_log)
        && projected.minimum_action == "sandbox-required"
        && !projected.action.sensitive_target
        && !raw.action.sensitive_target
        && !other_proof;
    if writes_file
        && !scratch_body
        && !sink_log
        && (other_proof || redirect_disqualifies_containment(&projected.reason_code))
    {
        write_review(&mut projected);
        projected.explicitly_benign = false;
    }
    projected.action.sensitive_target |= raw.action.sensitive_target;
    projected.action.bounded &= raw.action.bounded;
    // The raw text's sandbox route is the fallback for a write the parser
    // could not bound. Once the projection has bounded every target, it
    // discharges that route the same way it discharges the generic review.
    let contained_fallback =
        bounded_writes && raw.reason_code == "native_workspace_containment_required";
    // Removing an inert sink -- `2>&1`, `2>/dev/null`, `>/dev/null` -- leaves
    // the same programs with the same arguments and opens no file, so the
    // projection is the whole command. The raw pass beside it is evaluated
    // without the caller's command extensions and fails closed on the redirect
    // text the parser leaves in place, so letting it outrank the projection
    // cost a Git step the Allow it keeps when the quiet redirect is absent.
    if raw.reason_code != "native_command_review_required"
        && raw.reason_code != "native_command_extension_evaluation_failed"
        && !contained_fallback
        && !projection.inert_sinks
        && rank(&raw.minimum_action) > rank(&projected.minimum_action)
    {
        projected.minimum_action = raw.minimum_action;
        projected.policy_action = raw.policy_action;
        projected.decision = raw.decision;
        projected.reason_code = raw.reason_code;
        projected.reason = raw.reason;
        // The raw text can earn a read-only profile on its own, which the
        // redirect disqualifies too; its workspace sandbox route stays.
        let profile = &projected.reason_code;
        if writes_file
            && (package_profile(profile) || profile.ends_with("_readonly_containment_required"))
        {
            write_review(&mut projected);
        }
    }
    // `echo done > notes.txt` is the same edit an agent's own write tool makes.
    let bounded = bounded_writes
        && projected.minimum_action == "allow"
        && projected.decision == "allow"
        && !projected.action.sensitive_target;
    if writes_file && !bounded && rank(&projected.minimum_action) < rank("review") {
        write_review(&mut projected);
    }
    projected.explicitly_benign &=
        projected.minimum_action == "allow" && !projected.action.sensitive_target;
    projected
}

pub(in crate::pretool) fn write_review(result: &mut PreToolResultV1) {
    result.minimum_action = "review".into();
    result.policy_action = "review".into();
    result.decision = "deny".into();
    result.reason_code = "native_command_redirect_write_review".into();
    result.reason =
        "HOL Guard requires review because this command writes its output to a file.".into();
}

pub(super) fn rank(action: &str) -> u8 {
    match action {
        "allow" => 0,
        "warn" => 1,
        "review" => 2,
        "require-reapproval" => 3,
        "sandbox-required" => 4,
        _ => 5,
    }
}

fn redirect_disqualifies_containment(reason: &str) -> bool {
    // A file redirect is a shell effect. Pytest and inline-eval profiles and
    // the proofs of Git's own writes are only valid for the exact command, so
    // the projection must not inherit them.
    // A network read's body is remote content, never a reviewed workspace edit.
    // The macOS read-only profiles split the raw text into the program's
    // arguments, so a redirect would reach the program instead of the shell.
    package_profile(reason)
        || matches!(
            reason,
            "native_git_readonly_containment_required"
                | "native_pytest_readonly_containment_required"
                | "native_python_eval_readonly_containment_required"
                | "native_node_eval_readonly_containment_required"
                | "native_bun_eval_readonly_containment_required"
                | "native_workspace_containment_required"
                | crate::pretool::git_config_reads::writes::REASON
                | crate::pretool::git_init_target::REASON
                | crate::pretool::curl_reads::NETWORK_READ_REASON
        )
}

/// The macOS package and Node tool profiles. A redirect disqualifies them; the
/// workspace sandbox may still take the command once its runner gate passes.
pub(in crate::pretool) fn package_profile(reason: &str) -> bool {
    matches!(
        reason,
        "native_package_test_readonly_containment_required"
            | "native_vitest_readonly_containment_required"
            | "native_node_tool_readonly_containment_required"
            | "native_node_test_readonly_containment_required"
            | "native_node_build_output_containment_required"
    )
}

/// The read-only profiles a plain output redirect disqualifies and the
/// workspace sandbox may take in their place. The package and Node tool
/// profiles run a project's own tool; the pytest profile runs the suite the
/// same workspace holds, and a chain as short as `pytest -q && echo done`
/// already reaches the sandbox, because two segments earn no profile of their
/// own. The single command belongs there for the same reason.
pub(in crate::pretool) fn redirected_profile(reason: &str) -> bool {
    package_profile(reason) || reason == "native_pytest_readonly_containment_required"
}

#[cfg(test)]
#[path = "redirect_join_tests.rs"]
mod tests;
