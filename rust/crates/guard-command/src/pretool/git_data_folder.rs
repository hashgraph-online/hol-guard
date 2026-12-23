//! A command run from inside Git's own data. The box protects a repository by
//! the paths below the folder it runs in, so from Git's hooks folder it finds
//! none, and what is written there runs later, outside the box. Such a
//! command keeps its review unless every step only reads.

use super::git_data_moves::{hidden, is_dot_git, is_git_folder, resolved};
use super::{PathContext, PreToolDecisionV1};
use crate::{CanonicalCommandV1, CommandSegmentV1};
use guard_contracts::PreToolResultV1;
use std::io::Read;
use std::path::{Component, Path};

const REVIEW: &str = "native_command_review_required";
const REASON: &str = "HOL Guard requires review because this command runs in a folder \
    that holds Git's own data and is not a plain read: a hook or setting changed there \
    runs later, outside the sandbox.";
/// What Git keeps in its folder. A checkout under one of these is not taken
/// for a work tree of its own.
const GIT_OWN: &[&str] = &[
    "branches",
    "hooks",
    "info",
    "logs",
    "modules",
    "objects",
    "refs",
    "rr-cache",
    "worktrees",
];

/// Turns a sandbox requirement into the ordinary review.
pub(super) fn review_result(
    result: &mut PreToolResultV1,
    command: Option<&str>,
    context: PathContext<'_>,
) {
    if result.minimum_action == "sandbox-required" && changes_git_data(command, context) {
        result.decision = "deny".into();
        result.minimum_action = "review".into();
        result.policy_action = "review".into();
        result.explicitly_benign = false;
        result.reason_code = REVIEW.into();
        result.reason = REASON.into();
    }
}

/// [`review_result`] for a command judged without its envelope.
pub(super) fn reviewed_if_inside(
    mut decision: PreToolDecisionV1,
    command: &str,
    context: PathContext<'_>,
) -> PreToolDecisionV1 {
    if decision.minimum_action == "sandbox-required" && changes_git_data(Some(command), context) {
        decision.decision = "deny".into();
        decision.minimum_action = "review".into();
        decision.explicitly_benign = false;
        decision.reason_code = REVIEW.into();
        decision.reason = REASON.into();
    }
    decision
}

/// Whether a step that may write or run something runs inside Git's data. The
/// box is opened on the folder the command starts in, so from inside Git's
/// data no later `cd` helps.
fn changes_git_data(command: Option<&str>, context: PathContext<'_>) -> bool {
    let Some(cwd) = context.cwd.map(Path::new) else {
        return false;
    };
    let starts_inside = inside(cwd);
    let model = command.and_then(|command| {
        crate::parse_command(&crate::CommandModelRequestV1 {
            command: command.to_owned(),
            dialect: "posix".to_owned(),
            transport: "shell_string".to_owned(),
            extraction_provenance: "guard-shell".to_owned(),
        })
        .ok()
    });
    let Some(model) = model.filter(|model| !model.segments.is_empty()) else {
        return starts_inside;
    };
    if starts_inside {
        return !only_reads(&model);
    }
    let mut place = Some(cwd.to_path_buf());
    let mut entered = false;
    for segment in &model.segments {
        if matches!(segment.executable.as_deref(), Some("cd" | "pushd")) {
            place = place.and_then(|from| {
                let to = segment
                    .arguments
                    .iter()
                    .rfind(|word| !word.starts_with('-'))?;
                (!hidden(to)).then(|| from.join(to))
            });
            entered |= place.as_deref().is_some_and(inside);
        }
    }
    entered && !only_reads(&model)
}

fn only_reads(model: &CanonicalCommandV1) -> bool {
    model.wrapper_chain.is_empty()
        && !["$(", "`", "<(", ">(", "<<"]
            .iter()
            .any(|hides| model.normalized_text.contains(hides))
        && model.segments.iter().all(reads)
}

fn reads(segment: &CommandSegmentV1) -> bool {
    if !segment.environment_names.is_empty() {
        return false;
    }
    match segment.executable.as_deref() {
        Some("git") => {
            let mut words = vec!["git".to_owned()];
            words.extend(segment.arguments.iter().cloned());
            !segment.path_overridden
                && segment.wrapper_chain.is_empty()
                && !writes_a_file(&segment.tokens)
                && crate::contained_git::read_only_invocation(&words).is_some()
        }
        // `rg` runs the program these name.
        Some("rg")
            if segment
                .arguments
                .iter()
                .any(|word| word.starts_with("--pre") || word.starts_with("--hostname-bin")) =>
        {
            false
        }
        _ => super::search::creates_nothing(segment),
    }
}

/// Whether a redirect among `tokens` names anything but the null device.
fn writes_a_file(tokens: &[String]) -> bool {
    tokens.iter().enumerate().any(|(index, token)| {
        let discards = match token.as_str() {
            ">/dev/null" | "1>/dev/null" | "2>/dev/null" | "2>&1" => true,
            ">" | "1>" | "2>" => tokens.get(index + 1).is_some_and(|to| to == "/dev/null"),
            _ => !token.contains('>'),
        };
        !discards
    })
}

/// Whether `folder` is Git's own, by name or by what it holds, or lies in one.
fn inside(folder: &Path) -> bool {
    let folder = resolved(folder);
    folder.components().any(is_dot_git)
        || folder
            .ancestors()
            .any(|store| is_git_folder(store) && !in_checkout(store, &folder))
}

/// Whether `folder` is in a work tree kept beside or inside the bare
/// repository at `store`.
fn in_checkout(store: &Path, folder: &Path) -> bool {
    let Ok(below) = folder.strip_prefix(store) else {
        return false;
    };
    if let Some(Component::Normal(first)) = below.components().next() {
        if GIT_OWN.iter().any(|own| first.eq_ignore_ascii_case(own)) {
            return false;
        }
    }
    folder
        .ancestors()
        .take_while(|place| place.starts_with(store))
        .any(is_checkout)
}

/// Whether Git takes `folder` for a work tree: its `.git` is a Git folder or
/// a file naming one.
fn is_checkout(folder: &Path) -> bool {
    let marker = folder.join(".git");
    let mut start = [0; 7];
    is_git_folder(&marker)
        || (marker.is_file()
            && std::fs::File::open(&marker)
                .and_then(|mut file| file.read_exact(&mut start))
                .is_ok()
            && &start == b"gitdir:")
}

#[cfg(all(test, unix))]
#[path = "git_data_folder_tests.rs"]
mod tests;
