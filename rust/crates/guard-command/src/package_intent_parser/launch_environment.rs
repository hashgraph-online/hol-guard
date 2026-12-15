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

/// Variables, upper-cased, that change what an `npx` launch fetches or runs besides
/// `npm_config_*`: where npm reads its config, code Node or the loader preloads, and the
/// proxy and certificates a download goes through.
const LAUNCH_SHAPING_VARIABLES: [&str; 16] = [
    "HOME",
    "USERPROFILE",
    "PATH",
    "PREFIX",
    "NODE_OPTIONS",
    "NODE_PATH",
    "NODE_TLS_REJECT_UNAUTHORIZED",
    "NODE_EXTRA_CA_CERTS",
    "NODE_USE_ENV_PROXY",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "BASH_ENV",
];

/// Whether an upper-cased variable name shapes an `npx` launch. Every `LD_*` and `DYLD_*`
/// name counts, since the loader reads several of them to preload code.
pub(super) fn launch_shaping_variable(name: &str) -> bool {
    LAUNCH_SHAPING_VARIABLES.contains(&name) || name.starts_with("LD_") || name.starts_with("DYLD_")
}

/// Whether a command before `index` may change what a later launch inherits:
/// an assignment, a builtin from `ENVIRONMENT_CHANGING_COMMANDS` or a function
/// definition. Words that only open a group or a condition, the `command` and `builtin`
/// wrappers and option words are skipped first.
pub(super) fn earlier_segment_may_change_environment(
    segments: &[ShellExecutionSegment],
    index: usize,
) -> bool {
    segments[..index.min(segments.len())].iter().any(|segment| {
        // `command` and `builtin` run the builtin that follows them, so they and their
        // options are skipped too: `command export NAME=value` still changes the environment.
        let first = segment.tokens.iter().find(|word| {
            !matches!(
                word.as_str(),
                "{" | "("
                    | "!"
                    | "if"
                    | "then"
                    | "else"
                    | "elif"
                    | "while"
                    | "until"
                    | "do"
                    | "command"
                    | "builtin"
            ) && !word.starts_with('-')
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
