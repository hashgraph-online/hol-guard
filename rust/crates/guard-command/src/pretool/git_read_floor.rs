//! The Git execution-context floor for reads the native proofs allowed.
//!
//! A Git read can run a configured pager, diff driver or textconv helper. The
//! configuration probe proves a single read helper-free; a read later in a
//! compound command keeps that proof only when nothing before it could have
//! changed the configuration it reads.
use crate::CanonicalCommandV1;
use std::time::Instant;

/// Whether a Git read in the command needs review before it runs.
pub(super) fn requires_review(
    model: &CanonicalCommandV1,
    context: super::PathContext<'_>,
    deadline: Option<Instant>,
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
) -> bool {
    !matches!(
        verdict(model, context, deadline, execution_environment),
        Verdict::Clear
    )
}

/// Whether the segment is the patch check. The check is not a read this floor
/// owns: it prints its report whatever the configuration says, and the helper
/// proof answers for the index it refreshes. An unprovable configuration
/// therefore leaves the check its own review floor rather than this one's.
fn patch_check(arguments: &[String], context: super::PathContext<'_>) -> bool {
    crate::command_compatibility::git_inspection_arguments(arguments, context)
        .and_then(|remaining| remaining.first())
        .is_some_and(|operation| operation.as_str() == "apply")
}

/// The earlier steps that alone keep the command's Git reads under the
/// floor: every Git read was proven helper-free, but a step before it could
/// not be proven to leave Git's configuration unchanged. Run alone, each read
/// keeps its own proof, so the review reason can say so.
pub(super) fn unsettled_steps_before_reads(
    model: &CanonicalCommandV1,
    context: super::PathContext<'_>,
    deadline: Option<Instant>,
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
) -> Option<Vec<usize>> {
    match verdict(model, context, deadline, execution_environment) {
        Verdict::Unsettled(steps) => Some(steps),
        Verdict::Clear | Verdict::Review(_) | Verdict::UnansweredProbe(_) => None,
    }
}

/// What an explicit user allow for the command's Git reads could settle in
/// this floor. Both answers name a question the allow itself answers; every
/// other review cause stands whatever the user allowed.
pub(super) enum AllowableReview {
    /// Nothing an allow answers: the command is clear, or its review has
    /// another cause.
    None,
    /// Every Git read was proven helper-free on its own. Only these earlier
    /// steps, by index into the model, kept that proof from carrying over.
    EarlierSteps(Vec<usize>),
    /// A Git read was left unproven by a probe that could not answer. The
    /// allow says to run the read as this checkout configures it, so long as
    /// these earlier steps, by index into the model, leave the configuration
    /// the read is allowed to run under alone.
    UnansweredProbe(Vec<usize>),
}

/// The part of this floor's verdict an explicit user allow may settle.
pub(super) fn allowable_review(
    model: &CanonicalCommandV1,
    context: super::PathContext<'_>,
    deadline: Option<Instant>,
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
) -> AllowableReview {
    match verdict(model, context, deadline, execution_environment) {
        Verdict::Unsettled(steps) => AllowableReview::EarlierSteps(steps),
        Verdict::UnansweredProbe(steps) => AllowableReview::UnansweredProbe(steps),
        Verdict::Review(ReviewCause::UnansweredProbe) => {
            AllowableReview::UnansweredProbe(Vec::new())
        }
        Verdict::Clear | Verdict::Review(ReviewCause::Other) => AllowableReview::None,
    }
}

/// Step indexes of the model after a leading `cd`, as indexes into the
/// model that still holds the `cd`.
fn shifted_past_cd(steps: Vec<usize>) -> Vec<usize> {
    steps.into_iter().map(|index| index + 1).collect()
}

/// One segment's configuration proof: what it answered, and whether a
/// refusal was an unanswered probe rather than a helper it found.
#[derive(Clone, Copy)]
struct Inspection {
    answer: Option<bool>,
    unanswered: bool,
}

enum Verdict {
    Clear,
    Review(ReviewCause),
    /// Only the order failed: these earlier steps, by index into the model.
    Unsettled(Vec<usize>),
    /// A probe that could not answer left a Git read unproven, and these
    /// earlier steps, by index into the model, were not proven to leave the
    /// configuration that read runs under alone. An allow for the read
    /// answers the probe, but only where it also settles those steps.
    UnansweredProbe(Vec<usize>),
}

/// Why a Git read needs review.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ReviewCause {
    /// The configuration probe could not answer for a Git read, so the read
    /// is unproven without anything having been found against it. A user who
    /// allowed that read answered this question: run it as this checkout
    /// configures it. A helper the probe actually read out of the
    /// configuration is a program Guard cannot see, and is `Other`.
    UnansweredProbe,
    /// Anything else: a step that moves the reads somewhere the probe never
    /// looked, an environment name that changes what Git runs, an unquoted
    /// drive target. Allowing the read says nothing about these.
    Other,
}

impl Verdict {
    /// The review cause, or `None` when the verdict is clear. Steps unsettled
    /// inside a sub-model are indexes into that model rather than this one,
    /// so they cannot be carried out of a nested verdict; they keep the
    /// review they already produced, with no cause an allow answers.
    fn cause(self) -> Option<ReviewCause> {
        match self {
            Self::Clear => None,
            Self::Review(cause) => Some(cause),
            Self::Unsettled(_) => Some(ReviewCause::Other),
            Self::UnansweredProbe(steps) if steps.is_empty() => Some(ReviewCause::UnansweredProbe),
            Self::UnansweredProbe(_) => Some(ReviewCause::Other),
        }
    }

    /// The verdict for a command that needs review when any of these parts
    /// does. The allow answers for it only where every part that needs review
    /// needs it for the one reason the allow covers.
    fn from_parts(parts: impl IntoIterator<Item = Self>) -> Self {
        parts
            .into_iter()
            .filter_map(Self::cause)
            .reduce(|left, right| {
                if left == ReviewCause::UnansweredProbe && right == ReviewCause::UnansweredProbe {
                    ReviewCause::UnansweredProbe
                } else {
                    ReviewCause::Other
                }
            })
            .map_or(Self::Clear, Self::Review)
    }
}

#[path = "git_read_floor_verdict.rs"]
mod decision;
use decision::verdict;

#[path = "git_read_floor_prefix.rs"]
mod prefix;
pub(super) use prefix::may_inspect;
use prefix::{after_git_read_prefix, git_after_later_cd, proven_reads};
#[path = "git_read_floor_split.rs"]
mod split;
use split::split;
pub(super) use split::{allow_answers, AllowNeeded};

/// `dir=/tmp/work` or `dir="$HOME/work"` on its own: a plain shell variable
/// the command sets for its own later words.
///
/// A lowercase name is not one Git, or anything Git starts, reads from its
/// environment, and [`super::generic::chain_literals::ordinary_name`] refuses the ones
/// a shell ties to its own state (zsh's `path`, `cdpath`, `fpath`) or that
/// name a proxy or a credential. Only a bare assignment counts: no command
/// word, so nothing runs with it in its environment. The value is a literal
/// path, a double-quoted `$HOME` root or nothing at all (`last=""`), so no
/// substitution, arithmetic or subscript runs while it is set. A name with
/// capitals may already be exported and so reach Git, so it counts only when
/// [`plain_name`](super::generic::chain_literals::inert::assigned::plain_name)
/// accepts it: no `GIT_` prefix, no name the shell or a pager reads
/// (`PAGER`, `LESS`), and no part of a name a program reads to choose what it
/// runs (`*_COMMAND`, `*_DIR`, `*_CONFIG`).
pub(super) fn shell_local_assignment(segment: &crate::CommandSegmentV1) -> bool {
    segment.executable.is_none()
        && segment.wrapper_chain.is_empty()
        && !segment.path_overridden
        && segment.tokens.len() == 1
        && plain_setting(segment.text.trim())
}

/// `A=1 B=2` or `export A=1 B=2` on its own: settings that reach the
/// command's later steps and that Git, and anything Git starts, never reads.
///
/// [`shell_local_assignment`] already accepts a name with capitals because it
/// may have been exported before, so an `export` of such a name tells Git
/// nothing the bare assignment could not. Every word must be a setting that
/// rule accepts: `export -f`, `export NAME`, a value that expands and a name
/// a program reads to choose what it runs all keep the step unproven.
pub(super) fn settings_step(segment: &crate::CommandSegmentV1) -> bool {
    let mut words = segment
        .text
        .split([' ', '\t'])
        .filter(|word| !word.is_empty());
    let exported = segment.executable.as_deref() == Some("export");
    if exported && words.next() != Some("export") {
        return false;
    }
    let settings: Vec<&str> = words.collect();
    (exported || segment.executable.is_none())
        && segment.wrapper_chain.is_empty()
        && !segment.path_overridden
        && !settings.is_empty()
        && segment.tokens.len() == settings.len() + usize::from(exported)
        && settings.into_iter().all(plain_setting)
}

/// Whether `word` is `NAME=value` with a name no program is steered by and a
/// value that expands nothing but a leading, quoted `$HOME`.
fn plain_setting(word: &str) -> bool {
    let Some((name, value)) = word.split_once('=') else {
        return false;
    };
    let value = ["\"$HOME/", "\"${HOME}/"]
        .iter()
        .find_map(|root| value.strip_prefix(root))
        .and_then(|rest| rest.strip_suffix('"'))
        .or_else(|| {
            value
                .strip_prefix('"')
                .and_then(|rest| rest.strip_suffix('"'))
        })
        .or_else(|| (value == "''").then_some(""))
        .unwrap_or(value);
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        && name.bytes().any(|byte| byte.is_ascii_alphabetic())
        && super::generic::chain_literals::inert::assigned::plain_name(name)
        && value.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, '_' | '.' | '/' | '@' | '%' | '+' | ':' | ',' | '-')
        })
}

pub(super) fn after_safe_git_read_prefix(
    model: &CanonicalCommandV1,
    allow_git_helper_context: bool,
    context: super::PathContext<'_>,
) -> Option<CanonicalCommandV1> {
    prefix::after_safe_git_read_prefix(model, allow_git_helper_context, context)
}

#[cfg(test)]
#[path = "git_read_floor_settings_tests.rs"]
mod settings_tests;
