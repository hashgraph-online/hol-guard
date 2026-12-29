//! The guard around Codex's two stopping hooks on Windows.
//!
//! Codex hands the registered line to `cmd.exe` or to PowerShell, whichever
//! the session uses, so the line may hold only words both read the same. The
//! guard is therefore a fixed batch file beside the Watch files, in Guard's
//! home, where agents cannot write. It takes Guard's argv, waits a few seconds
//! for a missing program, since an update replaces it, and runs it. As with
//! Claude Code, a program that ends with 0 passes, and any other ending stops
//! the call unless Codex is in Watch.
//!
//! The body is one block, which `cmd.exe` reads once, so an update that
//! rewrites the file does not change a hook that is running.

use std::path::PathBuf;

#[cfg(any(windows, test))]
use super::WATCH_FILE;
#[cfg(any(windows, test))]
use crate::claude_hook_fail_closed::command_prompt::{carried, watch_check, Programs};

pub(super) const FILE: &str = "codex-hook-guard-v1.cmd";
#[cfg(any(windows, test))]
const FOLDER: &str = "HOL_GUARD_HOOK_FOLDER";
#[cfg(any(windows, test))]
const STOPPED: &str = "HOL Guard could not run its check for this action, so the action was \
stopped. Retry once. If it keeps happening, run: hol-guard install codex. If HOL Guard was removed \
from this computer, open hooks.json and config.toml in the .codex folder of your home folder, \
delete the hook entries that contain codex-hook-guard, then start a new Codex session.";

/// The batch file, or `None` when a system path cannot stand in it. A batch
/// file is read in the console's code page, so only ASCII is safe.
#[cfg(any(windows, test))]
pub(super) fn script(programs: &Programs) -> Option<String> {
    use base64::Engine as _;

    let (ping, powershell) = (&programs.ping, &programs.powershell);
    if ![ping, powershell]
        .into_iter()
        .all(|path| path.is_ascii() && carried(path))
    {
        return None;
    }
    let check = format!(
        r"$d=$env:{FOLDER}; $f=$d+'\{WATCH_FILE}'; {}",
        watch_check()
    );
    let units: Vec<u8> = check.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let check = base64::engine::general_purpose::STANDARD.encode(units);
    let lines = [
        "@echo off".to_owned(),
        "setlocal EnableExtensions DisableDelayedExpansion".to_owned(),
        format!("set \"{FOLDER}=%~dp0.\""),
        "(".to_owned(),
        format!("for /l %%i in (1,1,4) do if not exist \"%~1\" \"{ping}\" -n 2 127.0.0.1 >nul"),
        "\"%~1\" %2 %3 && exit /b 0".to_owned(),
        format!(
            "\"{powershell}\" -NoProfile -NonInteractive -EncodedCommand {check} 2>nul && exit /b 0"
        ),
        format!("echo {STOPPED}>&2"),
        "exit /b 2".to_owned(),
        ")".to_owned(),
        String::new(),
    ];
    Some(lines.join("\r\n"))
}

/// Where the batch file for the hook with this config argument sits.
pub(super) fn guard_file(argument: &str) -> Option<PathBuf> {
    Some(super::watch_file(argument)?.with_file_name(FILE))
}

/// Guard's argv behind the batch file. Only the file in the home the hook
/// itself names counts, so another file of that name is not taken for Guard's.
pub(super) fn unwrap(mut tokens: Vec<String>) -> Vec<String> {
    let ours = tokens.len() == 4
        && tokens[2] == super::BRIDGE_COMMAND
        && guard_file(&tokens[3]).is_some_and(|file| {
            let written = |text: &str| text.replace('/', "\\");
            written(&tokens[0]) == written(&file.to_string_lossy())
        });
    if ours {
        tokens.remove(0);
    }
    tokens
}

/// Put the batch file in place and return `argv` behind it. `None` when this
/// machine cannot run it, which leaves the hook as earlier releases wrote it.
#[cfg(windows)]
pub(super) fn wrap(argv: &[String]) -> Option<Vec<String>> {
    let file = guard_file(argv.get(2)?)?;
    if !carried(&argv[0]) || !carried(file.to_str()?) {
        return None;
    }
    install(&file, &script(Programs::find()?)?)?;
    let mut wrapped = vec![file.to_str()?.to_owned()];
    wrapped.extend_from_slice(argv);
    Some(wrapped)
}

#[cfg(windows)]
fn install(file: &std::path::Path, script: &str) -> Option<()> {
    if std::fs::read(file).is_ok_and(|held| held == script.as_bytes()) {
        return Some(());
    }
    let folder = file.parent()?;
    let home = folder.parent()?;
    std::fs::create_dir_all(home).ok()?;
    crate::resident_state::ensure_private_directory_under(folder, home, true).ok()?;
    crate::policy_store::persist_private_bytes(
        file,
        script.as_bytes(),
        16 * 1024,
        "codex_hook_guard",
        home,
    )
    .ok()
}

/// True for Guard's hook `command` when it does not run behind the guard this
/// release writes, on a machine that can run it. A hook whose batch file is
/// gone or changed counts, since nothing would stop the call then.
#[cfg(windows)]
pub(super) fn is_missing(command: &str) -> bool {
    let Some(script) = Programs::find().and_then(script) else {
        return false;
    };
    let held = command
        .contains(FILE)
        .then(|| command.rsplit(' ').next())
        .flatten()
        .and_then(|word| guard_file(word.trim_matches(['"', '\''])))
        .and_then(|file| std::fs::read(file).ok());
    held.as_deref() != Some(script.as_bytes())
}

#[cfg(test)]
#[path = "codex_hook_fail_closed_windows_tests.rs"]
mod tests;
