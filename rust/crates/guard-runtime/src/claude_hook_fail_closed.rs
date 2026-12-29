//! The shell guard around Claude Code's `PreToolUse` hook.
//!
//! Claude Code lets a tool call proceed unless its hook says to stop it: exit
//! 2 with a reason on stderr, or a JSON answer. A hook that is missing, was
//! killed or prints nothing stops nothing. The installed command therefore
//! runs Guard under `/bin/sh`, which passes a whole answer through and answers
//! exit 2 when Guard ends any other way or cannot be started. Windows has no
//! such shell; `claude_hook_fail_closed_windows` does the same with `cmd.exe`,
//! and what follows is about the shell.
//!
//! The script is one fixed text. Every value reaches it as an argument and is
//! only ever used in double quotes, so no path or setting is read as shell.
//! It prints one fixed sentence: no path, command or payload.
//!
//! An update replaces the program, so a missing one is waited for first. The
//! posture is read from the Watch files `codex_hook_fail_closed` describes.
//! Cursor runs Claude Code's hooks too and has its own posture and shorter
//! timeout; its marks in the environment are the ones
//! `claude_hook_bridge_harness` reads.
//!
//! Not covered: Claude Code's own hook timeout, a shell that is itself killed
//! or cannot start, and a program that is frozen rather than ended.

use crate::claude_hook_bridge::BRIDGE_MARKER;
use crate::codex_hook_fail_closed::{
    define_watch_check, drain_the_input, pass_a_whole_answer, pass_under_watch, LABEL, SHELL,
};

/// Set for the hook that runs under the guard, which takes silence for a
/// failure.
pub(crate) const GUARDED: &str = "HOL_GUARD_HOOK_GUARDED";
const BRIDGE_COMMAND: &str = "claude-hook-bridge";
const EVENT: &str = "PreToolUse";

macro_rules! stopped {
    () => {
        concat!(
            "HOL Guard could not run its check for this action, so the action was stopped. ",
            "Retry once. If it keeps happening, run: hol-guard install claude-code. If HOL ",
            "Guard was removed from this computer, open settings.json in the .claude folder of ",
            "your home folder, delete the hook entries that contain HOL_GUARD_CLAUDE, then ",
            "start a new session."
        )
    };
}

#[cfg(any(windows, test))]
const STOPPED: &str = stopped!();

/// `$1` is Guard's daemon state file, whose folder holds the Watch files, and
/// the rest is Guard's argv. Guard's stderr is dropped, since the shell
/// reports a missing or killed program there with its path.
const SCRIPT: &str = concat!(
    r#"d="${1%/*}/native-runtime"; shift; f="$d/claude-code-watch-v1"; t=5; "#,
    r#"[ "${CLAUDECODE:-}" = 1 ] || case "${CURSOR_VERSION:-}${CURSOR_PROJECT_DIR:-}"#,
    r#"${CURSOR_TRACE_ID:-}${CURSOR_SESSION_ID:-}${CURSOR_TRANSCRIPT_PATH:-}" in "#,
    r#"*[[:graph:]]*) f="$d/cursor-watch-v1"; t=1;; esac; "#,
    define_watch_check!(),
    r#"n=0; while [ "$n" -lt "$t" ]; do [ -x "$1" ] && break; w && break; "#,
    r#"command -p sleep 1; n=$((n+1)); done; "#,
    r#"export HOL_GUARD_HOOK_GUARDED=1; { o=$("$@"); s=$?; } 2>/dev/null; "#,
    pass_a_whole_answer!(),
    drain_the_input!(),
    pass_under_watch!(),
    r#"printf "%s\n" ""#,
    stopped!(),
    r#"" >&2; exit 2"#,
);

/// The installed command for `event`: `argv` under the guard when a hook that
/// ends without an answer would let a tool call through, else `argv` itself.
pub(crate) fn guarded(event: &str, argv: &[String]) -> Vec<String> {
    let state = match argv {
        [_, command, marker, config]
            if event == EVENT && command == BRIDGE_COMMAND && marker == BRIDGE_MARKER =>
        {
            state_path(config)
        }
        _ => None,
    };
    let Some(state) = state else {
        return argv.to_vec();
    };
    if cfg!(windows) {
        return under_the_command_prompt(&state, argv).unwrap_or_else(|| argv.to_vec());
    }
    let mut wrapped = [SHELL, "-c", SCRIPT, LABEL, &state]
        .map(str::to_owned)
        .to_vec();
    wrapped.extend_from_slice(argv);
    wrapped
}

#[cfg(windows)]
fn under_the_command_prompt(state: &str, argv: &[String]) -> Option<Vec<String>> {
    command_prompt::wrapped(command_prompt::Programs::find()?, state, argv)
}

#[cfg(not(windows))]
fn under_the_command_prompt(_state: &str, _argv: &[String]) -> Option<Vec<String>> {
    None
}

fn state_path(config: &str) -> Option<String> {
    let config: serde_json::Value = serde_json::from_str(config).ok()?;
    Some(config.get("state_path")?.as_str()?.to_owned())
}

/// Guard's argv inside [`guarded`], for tests that compare it. Anything that
/// is not exactly the guard is returned as it is.
#[cfg(test)]
pub(crate) fn unguarded(argv: &[String]) -> &[String] {
    let command = argv.iter().position(|part| part == BRIDGE_COMMAND);
    command
        .and_then(|at| argv.get(at.checked_sub(1)?..at + 3))
        .filter(|inside| guarded(EVENT, inside) == argv)
        .unwrap_or(argv)
}

#[cfg(any(windows, test))]
#[path = "claude_hook_fail_closed_windows.rs"]
pub(crate) mod command_prompt;

#[cfg(all(test, unix))]
#[path = "claude_hook_fail_closed_tests.rs"]
mod tests;
