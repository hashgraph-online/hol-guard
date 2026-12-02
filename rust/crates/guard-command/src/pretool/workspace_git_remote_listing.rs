//! `git remote` listings inside the workspace sandbox.
//!
//! The Git remote rule carries a network risk because `git remote update`,
//! `git remote prune` and `git remote show NAME` contact the remote. The plain
//! listing forms only print what `.git/config` already says: `git remote`,
//! `git remote -v` and `git remote get-url NAME`. Agents put them in front of
//! a script run (`git remote -v; python - <<'PY' ...`), and the network risk
//! then held the whole command for review even though no step reaches the
//! network. Only those listing forms are answered for here; every other
//! `git remote` spelling, and a leading Git option such as `-c` or `-C` that
//! could point the command at another repository or configuration, keeps the
//! rule's review.
use crate::CanonicalCommandV1;
use guard_contracts::NativeCommandObservationV1;

const RULE: &str = "command.git.remote";
/// Options `git remote` (with no subcommand) accepts for its listing.
const LISTING_OPTIONS: &[&str] = &["-v", "--verbose"];
/// Options `git remote get-url` accepts; it reads the configured URL only.
const GET_URL_OPTIONS: &[&str] = &["--push", "--all"];

/// Whether `observation` is the Git remote rule and every segment it matched
/// is a listing that reads the repository configuration without the network.
pub(super) fn lists_remotes(
    observation: &NativeCommandObservationV1,
    model: &CanonicalCommandV1,
) -> bool {
    if observation.rule_id != RULE {
        return false;
    }
    let mut indexes = observation
        .matcher_evidence
        .iter()
        .map(|evidence| evidence.segment_index)
        .chain(observation.effective_segment_indexes.iter().copied())
        .peekable();
    indexes.peek().is_some()
        && indexes.all(|index| {
            model.segments.get(index).is_some_and(|segment| {
                segment.executable.as_deref() == Some("git") && listing(&segment.arguments)
            })
        })
}

/// `remote [-v|--verbose]` or `remote get-url [--push] [--all] NAME`.
pub(in crate::pretool) fn listing(arguments: &[String]) -> bool {
    let Some((first, rest)) = arguments.split_first() else {
        return false;
    };
    if first != "remote" {
        return false;
    }
    match rest.split_first() {
        None => true,
        Some((verb, operands)) if verb == "get-url" => {
            let names: Vec<&String> = operands
                .iter()
                .filter(|operand| !GET_URL_OPTIONS.contains(&operand.as_str()))
                .collect();
            matches!(names.as_slice(), [name] if !name.starts_with('-'))
        }
        Some(_) => rest
            .iter()
            .all(|argument| LISTING_OPTIONS.contains(&argument.as_str())),
    }
}

#[cfg(test)]
#[path = "workspace_git_remote_listing_tests.rs"]
mod tests;
