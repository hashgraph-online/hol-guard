//! Settings beside a program that cannot change which program runs or what a
//! GitHub CLI read asks about.

use super::{
    basename, environment, expands_nothing, git, git_ignores_shell_variable,
    git_read_ignores_shell_variable, github, prefix_values_pass,
};
use crate::CommandSegmentV1;

/// A list item such as `GH_PAGER=cat` or `GIT_EDITOR=true`, whose every value
/// only quiets a later program. The same words in front of that program are
/// already read this way, and on their own they reach it only when the session
/// had exported the name, so the item steers nothing.
pub(super) fn sets_quiet_variables(segment: &CommandSegmentV1) -> bool {
    segment.executable.is_none()
        && !segment.environment_names.is_empty()
        && segment.tokens.len() == segment.environment_names.len()
        && segment.arguments.is_empty()
        && segment.wrapper_chain.is_empty()
        && expands_nothing(&segment.text)
        && segment
            .environment_names
            .iter()
            .all(|name| prefix_values_pass(segment, name, crate::pretool::quiet_setting))
}

/// `GH_REPO=owner/name gh pr view 11` names the repository a read asks about,
/// as `--repo owner/name` does. A write keeps the uncertainty: the setting is
/// easy to miss beside the change it redirects.
pub(super) fn names_repository_to_read(segment: &CommandSegmentV1) -> bool {
    basename(segment) == "gh"
        && github::arguments_are_read_only(&segment.arguments, &segment.text)
        && prefix_values_pass(segment, "GH_REPO", |_, value| {
            github::repository_selector(value)
        })
}

/// Names scripts give a folder or file of their own, as in
/// `OUT_DIR=out; gh pr view 11 > "$OUT_DIR/pr.txt"`. [`git_read_ignores_shell_variable`]
/// refuses them for the part they share with `SSL_CERT_DIR` or
/// `GIT_INDEX_FILE`, so they are matched whole: the GitHub CLI and the Git it
/// starts read none of them.
const SCRIPT_PLACE_NAMES: &str = "BASE_DIR BODY_FILE BUILD_DIR DATA_DIR DIR FILE LOG_DIR \
    LOG_FILE NOTES_FILE OUT_DIR OUT_FILE OUTPUT_DIR OUTPUT_FILE REPO_DIR ROOT_DIR RUN_DIR \
    WORK_DIR";

/// Whether the GitHub CLI never reads `name`.
pub(super) fn github_ignores_shell_variable(name: &str) -> bool {
    git_read_ignores_shell_variable(name)
        || SCRIPT_PLACE_NAMES
            .split_ascii_whitespace()
            .any(|place| place == name)
}

/// Track whether preceding standalone assignments can affect a later command.
pub(super) struct AssignmentSteering {
    // Set once a list item assigns a non-inert shell variable, which every
    // later command inherits when the session had already exported it.
    assigned: bool,
    git_blind: bool,
    read_blind: bool,
    github_blind: bool,
}

impl AssignmentSteering {
    pub(super) fn new() -> Self {
        Self {
            assigned: false,
            git_blind: true,
            read_blind: true,
            github_blind: true,
        }
    }

    /// A later program retains the uncertainty of preceding assignments
    /// unless its existing proof says it ignores every one.
    pub(super) fn affects(&self, segment: &CommandSegmentV1) -> bool {
        self.assigned
            && !match basename(segment).as_str() {
                "git" => {
                    self.git_blind
                        || self.read_blind && git::starts_no_user_program(&segment.arguments)
                }
                "gh" => self.github_blind,
                _ => false,
            }
    }

    /// Record a non-inert standalone assignment, including a quiet setting.
    pub(super) fn record(&mut self, segment: &CommandSegmentV1, quiet: bool) {
        // Quieting the setting itself does not make this exported
        // environment change invisible to every later program.
        self.assigned = true;
        // Git's own settings, proxy names and shell state remain steering.
        self.git_blind &= segment
            .environment_names
            .iter()
            .all(|name| git_ignores_shell_variable(name));
        // A hook or credential helper reads arbitrary names, so the broader
        // name proof is usable only before reads that start neither.
        self.read_blind &= segment
            .environment_names
            .iter()
            .all(|name| git_read_ignores_shell_variable(name));
        // GH_PAGER is the GitHub CLI's own quiet pager setting.
        // Other programs may use these names to choose their editor,
        // pager or another user program, so retain their uncertainty.
        let github_quiet = quiet
            && segment
                .environment_names
                .iter()
                .all(|name| name == "GH_PAGER" || environment::inert_environment_name(name));
        self.github_blind &= github_quiet
            || segment
                .environment_names
                .iter()
                .all(|name| github_ignores_shell_variable(name));
    }
}
