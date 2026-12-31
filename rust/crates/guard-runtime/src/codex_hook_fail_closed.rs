//! The shell guard around Codex's two stopping hooks on macOS and Linux.
//! `codex_hook_fail_closed_windows` does the same on Windows.
//!
//! Codex lets a tool call proceed unless its hook says to stop it: exit 2
//! with a reason on stderr, or a JSON answer. The bridge supervisor answers
//! for a bridge that fails, but not for itself. The registered command
//! therefore runs Guard under `/bin/sh`, which passes a whole answer through
//! and answers exit 2 when Guard ends any other way or cannot be started.
//!
//! The shell cannot verify the signed posture, so the daemon's posture commit
//! leaves [`WATCH_FILE`] while Codex is in Watch and every new snapshot
//! removes it. `claude_hook_fail_closed` uses the same pieces for Claude Code. The file lives in Guard's home, which agents cannot write. It
//! counts only while it is no older than the policy snapshot beside it, so
//! one that a release without this guard left behind is ignored. Missing,
//! unreadable or older means not Watch. A publish removes the file and puts
//! it back, so a failed hook looks a second time before it stops the call.
//!
//! Not covered: Codex's own hook timeout, and a session shell that cannot
//! start `/bin/sh`.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use crate::local_mcp_grant_identity::shlex_split;
use crate::policy_store::persist_private_bytes;

pub(crate) const WATCH_FILE: &str = "codex-watch-v1";
/// The harnesses a shell guard stands in front of, each with its Watch file.
/// Hooks in Claude Code's settings also run in Cursor, which has a posture of
/// its own.
pub(crate) const WATCH_FILES: [(&str, &str); 3] = [
    ("codex", WATCH_FILE),
    ("claude-code", "claude-code-watch-v1"),
    ("cursor", "cursor-watch-v1"),
];
pub(crate) const SHELL: &str = "/bin/sh";
pub(crate) const LABEL: &str = "hol-guard-hook";
const BRIDGE_COMMAND: &str = "codex-hook-bridge";

/// Guard's answer is one JSON object with exit 0, allow and deny alike, so it
/// is held until Guard has ended and printed only when it is whole. `$o` is
/// what Guard printed and `$s` how it ended.
macro_rules! pass_a_whole_answer {
    () => {
        r#"[ "$s" -eq 0 ] && case "$o" in "{"*"}") printf "%s\n" "$o"; exit 0;; esac; "#
    };
}
pub(crate) use pass_a_whole_answer;

/// Read what is left of the hook input, so the harness's write cannot fail.
macro_rules! drain_the_input {
    () => {
        r#"command -p cat >/dev/null 2>&1; "#
    };
}
pub(crate) use drain_the_input;

/// `w` answers whether the Watch file `$f` counts now.
macro_rules! define_watch_check {
    () => {
        concat!(
            r#"p="${f%/*}/policy-snapshot-v3.json"; "#,
            r#"w() { [ -f "$p" ] && read -r m d 2>/dev/null <"$f" && [ "$m" = watch ] || return 1; "#,
            r#"[ "$p" -nt "$f" ] && return 1; [ "$d" = 0 ] && return 0; "#,
            r#"[ "$(command -p date +%s)" -lt "$d" ] 2>/dev/null; }; "#,
        )
    };
}
pub(crate) use define_watch_check;

/// Leave a watched call alone, looking twice because a publish replaces the
/// file.
macro_rules! pass_under_watch {
    () => {
        r#"w && exit 0; command -p sleep 1; w && exit 0; "#
    };
}
pub(crate) use pass_under_watch;

/// `$1` is the Watch file, `$2` the Codex config, the rest is Guard's argv.
/// Kept on one line with no single quote or `!`, so that every login shell
/// passes it to `/bin/sh` unchanged. Guard's stderr is never held.
const SCRIPT: &str = concat!(
    r#"f=$1; c=$2; shift 2; o=$("$@"); s=$?; "#,
    pass_a_whole_answer!(),
    drain_the_input!(),
    define_watch_check!(),
    pass_under_watch!(),
    r#"printf "HOL Guard could not run its check for this action, so the action was stopped. "#,
    r#"Retry once. If it keeps happening, run: hol-guard install codex. If HOL Guard was "#,
    r#"removed from this computer, open %s and delete the hook entries whose command contains "#,
    r#"hol-guard-hook, then start a new Codex session.\n" "$c" >&2; exit 2"#,
);

/// `argv` run under the guard.
pub(crate) fn wrap(argv: &[String], watch_file: &Path, config: &Path) -> Vec<String> {
    let mut wrapped = vec![
        SHELL.to_owned(),
        "-c".to_owned(),
        SCRIPT.to_owned(),
        LABEL.to_owned(),
        watch_file.to_string_lossy().into_owned(),
        config.to_string_lossy().into_owned(),
    ];
    wrapped.extend_from_slice(argv);
    wrapped
}

/// Guard's argv inside [`wrap`]. Anything else, including an edited script,
/// is returned as it is and so is not taken for Guard's hook.
pub(crate) fn unwrap(mut tokens: Vec<String>) -> Vec<String> {
    let wrapped = tokens.len() > 6
        && tokens[0] == SHELL
        && tokens[1] == "-c"
        && tokens[2] == SCRIPT
        && tokens[3] == LABEL;
    if wrapped {
        tokens.drain(..6);
    }
    tokens
}

/// [`unwrap`] for a line read as Windows reads it.
pub(crate) fn unwrap_windows(tokens: Vec<String>) -> Vec<String> {
    batch_file::unwrap(tokens)
}

/// The name of the Windows guard's file that both shells read as one word.
#[cfg(windows)]
pub(crate) fn short_name_windows(file: &str) -> Option<String> {
    batch_file::short_name(file)
}

#[cfg(not(windows))]
pub(crate) fn short_name_windows(_file: &str) -> Option<String> {
    None
}

/// Write the file a guarded Windows `command` runs behind; false when that
/// fails.
#[cfg(windows)]
pub(crate) fn publish_windows(command: &str) -> bool {
    batch_file::publish(command)
}

#[cfg(not(windows))]
pub(crate) fn publish_windows(_command: &str) -> bool {
    true
}

/// True for a Windows hook whose guard file is gone or changed.
#[cfg(windows)]
pub(crate) fn is_lost_windows(command: &str) -> bool {
    batch_file::is_lost(command)
}

#[cfg(not(windows))]
pub(crate) fn is_lost_windows(_command: &str) -> bool {
    false
}

/// `argv` behind the Windows guard, or `None` when this machine cannot run it.
#[cfg(windows)]
pub(crate) fn wrap_windows(argv: &[String]) -> Option<Vec<String>> {
    batch_file::wrap(argv)
}

#[cfg(not(windows))]
pub(crate) fn wrap_windows(_argv: &[String]) -> Option<Vec<String>> {
    None
}

/// [`is_unguarded`] on Windows, where a machine that cannot run the guard has
/// nothing better to install.
#[cfg(windows)]
pub(crate) fn is_unguarded_windows(command: &str) -> bool {
    command.contains(BRIDGE_COMMAND) && batch_file::is_missing(command)
}

#[cfg(not(windows))]
pub(crate) fn is_unguarded_windows(_command: &str) -> bool {
    false
}

/// True for a Guard bridge command registered without the guard, the form
/// earlier releases wrote.
pub(crate) fn is_unguarded(command: &str) -> bool {
    shlex_split(command).is_some_and(|tokens| tokens.len() == 3 && tokens[1] == BRIDGE_COMMAND)
}

/// Where the Watch file sits, from the bridge's config argument, which is
/// written in base64 on Windows.
pub(crate) fn watch_file(config_argument: &str) -> Option<PathBuf> {
    use base64::Engine as _;
    let decoded = match config_argument.starts_with('{') {
        true => config_argument.as_bytes().to_vec(),
        false => base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(config_argument)
            .ok()?,
    };
    let config: serde_json::Value = serde_json::from_slice(&decoded).ok()?;
    let state = Path::new(config.get("state_path")?.as_str()?);
    Some(state.parent()?.join("native-runtime").join(WATCH_FILE))
}

/// Remove every Watch file when the postures they stand for can change. All
/// are tried, so one that cannot be removed does not keep another.
pub(crate) fn retire_watch(state_base: &Path) -> Result<(), String> {
    let mut result = Ok(());
    for (_, file) in WATCH_FILES {
        match fs::remove_file(state_base.join(file)) {
            Err(error) if error.kind() != ErrorKind::NotFound => {
                result = Err("native_policy_snapshot_watch_retire_failed".to_owned());
            }
            _ => {}
        }
    }
    result
}

/// Record in `file` that its harness is in Watch until `ends_at_us`, or until
/// changed.
pub(crate) fn publish_watch_file(
    state_base: &Path,
    file: &str,
    guard_home: &Path,
    ends_at_us: Option<u64>,
) -> Result<(), String> {
    let line = format!("watch {}\n", ends_at_us.map_or(0, |at| at / 1_000_000));
    persist_private_bytes(
        &state_base.join(file),
        line.as_bytes(),
        64,
        "harness_watch",
        guard_home,
    )
}

/// [`publish_watch_file`] for Codex.
#[cfg(all(test, unix))]
fn publish_watch(
    state_base: &Path,
    guard_home: &Path,
    ends_at_us: Option<u64>,
) -> Result<(), String> {
    publish_watch_file(state_base, WATCH_FILE, guard_home, ends_at_us)
}

#[path = "codex_hook_fail_closed_windows.rs"]
mod batch_file;

#[cfg(all(test, unix))]
#[path = "codex_hook_fail_closed_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "codex_hook_fail_closed_script_tests.rs"]
mod script_tests;
