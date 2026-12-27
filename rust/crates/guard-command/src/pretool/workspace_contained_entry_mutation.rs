//! What a review names when its check against the command rules did not
//! finish, and the program lists the entry screens share.

use crate::CanonicalCommandV1;
use guard_contracts::PreToolResultV1;

/// Whether the sandbox may answer for this review: a generic one, or a generic
/// one the Git floor raised. The floor is there because a helper Git is
/// configured with could run on the host. In the sandbox it stays contained
/// and the configuration cannot be written, as on the classifier route, and
/// every screen still reads the command. A step back to an earlier folder
/// (`cd -`) leaves unsaid which repository Git reads, so it keeps the review.
/// Windows keeps its Git reviews.
pub(super) fn generic_review(
    result: &PreToolResultV1,
    model: Option<&CanonicalCommandV1>,
    before_git_floor: (&str, &str),
) -> bool {
    let generic = |reason: &str| matches!(reason, super::GENERIC_REVIEW | super::EXTENSION_REVIEW);
    if result.minimum_action == "review" {
        return generic(&result.reason_code) || result.reason_code == super::TIMED_OUT_REVIEW;
    }
    cfg!(unix)
        && result.minimum_action == "require-reapproval"
        && result.reason_code == "native_git_execution_context_review"
        && before_git_floor.1 == "review"
        && generic(before_git_floor.0)
        && model.is_some_and(|model| !model.segments.iter().any(returns_to_a_folder))
}

/// Whether a step goes back to a folder it does not name.
fn returns_to_a_folder(segment: &crate::CommandSegmentV1) -> bool {
    match segment.executable.as_deref() {
        Some("cd" | "chdir") => segment
            .arguments
            .iter()
            .any(|word| word == "-" || word.contains("OLDPWD")),
        Some("pushd" | "popd") => true,
        _ => false,
    }
}

/// Whether the review stands only because the check against the command
/// rules did not finish, and the part that ran found nothing. A rule the
/// partial check already matched keeps the review: the sandbox receipt
/// carries no finding from a check that did not finish.
pub(super) fn unfinished(result: &PreToolResultV1) -> bool {
    result.reason_code == super::TIMED_OUT_REVIEW
        && result
            .command_extensions
            .as_ref()
            .is_some_and(|extensions| {
                extensions.evaluation_error.is_some()
                    && extensions.observations.is_empty()
                    && extensions.permission_observations.is_empty()
                    // The error is the only uncertainty the producer counts
                    // when both observation lists are empty.
                    && extensions.binding.uncertainty_count == 1
            })
}

/// Programs whose removal, overwrite or in-place edit the screens below find
/// only through the check's own findings. A check that did not finish found
/// none, so a command that names one keeps its review.
pub(super) const MUTATING_PROGRAMS: [&str; 25] = [
    "cp", "dd", "ed", "ex", "find", "git", "install", "ln", "mv", "nvim", "patch", "perl", "rm",
    "rmdir", "rsync", "sed", "shred", "srm", "tee", "truncate", "unlink", "vi", "vim", "wipe",
    "xargs",
];
/// Programs that only write a file when given an output option, so their
/// ordinary use stays admitted and only `-o`/`--output` keeps the review.
pub(super) const OUTPUT_OPTION_PROGRAMS: [&str; 2] = ["shuf", "sort"];
/// Guard's own commands.
pub(super) const GUARD_PROGRAMS: [&str; 5] = [
    "hol-guard",
    "hol_guard",
    "plugin-ecosystem-scanner",
    "plugin-guard",
    "plugin-scanner",
];
/// Redirections that write nothing a user could lose.
pub(super) const DISCARDING_REDIRECTIONS: [&str; 6] = [
    ">/dev/null",
    "2>/dev/null",
    "&>/dev/null",
    "2>&1",
    "1>&2",
    ">&2",
];

/// Whether the command names a mutating program, or redirects output into a
/// file, anywhere a check that did not finish could have missed it.
pub(super) fn visibly_mutates(model: &CanonicalCommandV1) -> bool {
    let mutating =
        |word: &String| MUTATING_PROGRAMS.contains(&crate::pretool::executable_basename(word));
    model.wrapper_chain.iter().any(mutating)
        || model.segments.iter().any(|segment| {
            segment
                .executable
                .iter()
                .chain(&segment.wrapper_chain)
                .chain(segment.tokens.first())
                .any(mutating)
                || segment.tokens.iter().any(|token| {
                    token.contains('>') && !DISCARDING_REDIRECTIONS.contains(&token.as_str())
                })
                || writes_through_output_option(segment)
        })
        || model.normalized_text.contains(">>")
}

/// Whether a `sort` or `shuf` segment names an output file. A short-option
/// cluster holding `o` counts, so `-ro FILE` and `-oFILE` are caught; a
/// cluster that only looks like one keeps a review it may not need.
fn writes_through_output_option(segment: &crate::CommandSegmentV1) -> bool {
    let program = segment
        .executable
        .as_deref()
        .or(segment.tokens.first().map(String::as_str))
        .map(crate::pretool::executable_basename);
    if !program.is_some_and(|name| OUTPUT_OPTION_PROGRAMS.contains(&name)) {
        return false;
    }
    segment.arguments.iter().any(|token| {
        token == "--output"
            || token.starts_with("--output=")
            || (token.starts_with('-') && !token.starts_with("--") && token.contains('o'))
    })
}
