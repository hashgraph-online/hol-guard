//! The hooks each local Git write form runs, and which segments are those
//! forms (`git_local_writes`).

use super::forms::{
    add, branch_create, branch_rename, commit, rm, stash_list, stash_restore, stash_show,
};
use super::{merge, rebase, start};
use crate::CommandSegmentV1;

#[path = "git_local_writes_bisect.rs"]
pub(super) mod bisect;
#[path = "git_local_writes_links.rs"]
pub(super) mod links;

const INDEX_HOOKS: &[&str] = &["post-index-change"];

pub(super) fn inert(
    probe: &super::Probe,
    writes: &[(usize, &[&str])],
    result: &mut guard_contracts::PreToolResultV1,
) -> bool {
    if probe.hooks_inert(writes.iter().flat_map(|(_, hooks)| hooks.iter().copied())) {
        return true;
    }
    if matches!(writes, [(_, hooks)] if *hooks == COMMIT_HOOKS)
        && result.reason_code == "native_command_review_required"
    {
        result.reason = super::super::GIT_COMMIT_HOOKS.into();
    }
    false
}

pub(super) const COMMIT_HOOKS: &[&str] = &[
    "pre-commit",
    "prepare-commit-msg",
    "commit-msg",
    "post-commit",
    "post-rewrite",
    "post-index-change",
    "reference-transaction",
    "pre-auto-gc",
];
const BRANCH_HOOKS: &[&str] = &["reference-transaction"];
/// `git stash list` and `git stash show` write nothing and run no hook.
const LIST_HOOKS: &[&str] = &[];
pub(in crate::pretool) const CHECKOUT_HOOKS: &[&str] = &[
    "post-checkout",
    "post-index-change",
    "reference-transaction",
];

/// The hooks a proven write form runs, or `None` when `original` is not one.
/// Leading Git options such as `-c` are refused: they can point the command
/// at another configuration. A leading `-C <dir>` reaches here only after
/// the route proof dropped it.
pub(super) fn write_hooks(
    original: &CommandSegmentV1,
) -> Option<(&'static [&'static str], Option<start::Target>)> {
    let stripped = super::super::segment_proof::without_quiet_stderr(original);
    let segment = stripped.as_ref().unwrap_or(original);
    if segment.executable.as_deref() != Some("git")
        || segment.pipeline_index != 0
        || segment.path_overridden
        || !segment.wrapper_chain.is_empty()
        || !super::identity_only(segment)
        || segment.text.contains(['$', '`', '\r'])
        // A quoted `<` or `>` (`--author="A <a@example.test>"`) is data, and
        // so is a quoted line break in a multi-line `-m` message. Unquoted,
        // either one ends the command, and this screen refuses it.
        || crate::codex_output_search::has_unquoted_shell_control(&segment.text)
    {
        return None;
    }
    let words: Vec<&str> = segment.arguments.iter().map(String::as_str).collect();
    let (verb, arguments) = words.split_first()?;
    let verb = crate::command_compatibility::canonical_git_subcommand(verb);
    let hooks = match (verb, arguments) {
        ("add", rest) => add(rest).then_some(INDEX_HOOKS),
        ("rm", rest) => rm(rest).then_some(INDEX_HOOKS),
        ("commit", rest) => commit(rest).then_some(COMMIT_HOOKS),
        ("branch", rest) => (branch_rename(rest) || branch_create(rest)).then_some(BRANCH_HOOKS),
        ("merge", rest) => merge::merge(rest).then_some(merge::HOOKS),
        ("cherry-pick", rest) => merge::cherry_pick(rest).then_some(merge::HOOKS),
        ("rebase", rest) => (rebase::resume(rest) || rebase::start(rest)).then_some(rebase::HOOKS),
        ("bisect", rest) => return bisect::step(rest),
        ("stash", [action, rest @ ..]) if *action == "list" => {
            stash_list(rest).then_some(LIST_HOOKS)
        }
        ("stash", [action, rest @ ..]) if *action == "show" => {
            stash_show(rest).then_some(LIST_HOOKS)
        }
        ("stash", [action, rest @ ..]) if matches!(*action, "apply" | "pop") => {
            stash_restore(rest).then_some(CHECKOUT_HOOKS)
        }
        _ => super::super::workspace_contained::keeping_arguments(&segment.arguments)
            .then_some(CHECKOUT_HOOKS),
    };
    if let Some(hooks) = hooks {
        return Some((hooks, None));
    }
    let point = start::start_point(&segment.arguments)?;
    Some((CHECKOUT_HOOKS, Some(point)))
}
