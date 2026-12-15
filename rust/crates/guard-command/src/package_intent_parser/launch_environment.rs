//! Launch-environment checks for the connected-driver allow: whether the
//! shell may run a package launch with npm settings other than the ones Guard
//! read.

use super::*;

/// Words that start a command that can change the environment, the aliases or
/// the functions a later command in the same shell runs with.
const ENVIRONMENT_CHANGING_COMMANDS: [&str; 15] = [
    "export", "unset", "set", "declare", "typeset", "local", "readonly", "source", ".", "eval",
    "alias", "unalias", "hash", "enable", "function",
];

/// Whether a command before `index` may change what a later launch inherits:
/// an assignment, a builtin from `ENVIRONMENT_CHANGING_COMMANDS` or a function
/// definition. Words that only open a group or a condition are skipped first.
pub(super) fn earlier_segment_may_change_environment(
    segments: &[ShellExecutionSegment],
    index: usize,
) -> bool {
    segments[..index.min(segments.len())].iter().any(|segment| {
        let first = segment.tokens.iter().find(|word| {
            !matches!(
                word.as_str(),
                "{" | "(" | "!" | "if" | "then" | "else" | "elif" | "while" | "until" | "do"
            )
        });
        first.is_some_and(|word| {
            word.contains('=')
                || word.ends_with("()")
                || ENVIRONMENT_CHANGING_COMMANDS.contains(&word.as_str())
        })
    })
}

/// Whether a `sudo` wrapper runs the launch, which then reads another user's
/// npm configuration.
pub(super) fn launch_runs_as_another_user(raw: &[String]) -> bool {
    raw.iter()
        .map(|word| {
            Path::new(word)
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or(word)
        })
        .take_while(|name| *name != "npx")
        .any(|name| name == "sudo")
}
