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

#[cfg(windows)]
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[cfg(any(windows, test))]
use super::WATCH_FILE;
#[cfg(any(windows, test))]
use crate::claude_hook_fail_closed::command_prompt::{carried, watch_check, Programs};
#[cfg(windows)]
use crate::cursor_hook_command::Syntax;
#[cfg(windows)]
use crate::harness_adapter::hook_render::guarded_on_this_host;

/// A release that writes another text gives the file another name, since a
/// changed file counts as lost.
pub(super) const FILE: &str = "codex-hook-guard-v1.cmd";
const STATE_FOLDER: &str = "native-runtime";
#[cfg(windows)]
const MAX_BYTES: u64 = 16 * 1024;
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
        && guard_file(&tokens[3]).is_some_and(|file| same_file(&tokens[0], &file));
    if ours {
        tokens.remove(0);
    }
    tokens
}

/// Whether both name the batch file of one home. The home may stand in either
/// under its short name, also when the file itself is gone.
fn same_file(token: &str, file: &Path) -> bool {
    let written = |text: &str| text.replace('/', "\\");
    let (token, file) = (written(token), written(&file.to_string_lossy()));
    let end = format!("\\{STATE_FOLDER}\\{FILE}");
    let home = |path: &str| {
        let home = path.strip_suffix(end.as_str())?;
        guard_runtime_windows_process::long_path_name(home).or_else(|| Some(home.to_owned()))
    };
    token == file || home(&token).is_some_and(|own| Some(own) == home(&file))
}

/// `argv` behind the batch file, or `None` when this machine cannot run it,
/// which leaves the hook as earlier releases wrote it. Nothing is written:
/// status checks and dry runs ask for the same line. [`publish`] writes the
/// file.
#[cfg(windows)]
pub(super) fn wrap(argv: &[String]) -> Option<Vec<String>> {
    let file = guard_file(argv.get(2)?)?;
    if !carried(&argv[0]) || !carried(file.to_str()?) {
        return None;
    }
    script(Programs::find()?)?;
    let mut wrapped = vec![file.to_str()?.to_owned()];
    wrapped.extend_from_slice(argv);
    Some(wrapped)
}

/// The batch file under the short name of its home. The file's own short name
/// exists only once it is written, so a line with it would differ between a
/// dry run and the install.
#[cfg(windows)]
pub(super) fn short_name(file: &str) -> Option<String> {
    use guard_runtime_windows_process::{long_path_name, short_path_name};

    let home = Path::new(file).parent()?.parent()?.to_str()?;
    let short = short_path_name(home)?;
    (long_path_name(&short)? == home).then(|| format!("{short}\\{STATE_FOLDER}\\{FILE}"))
}

#[cfg(windows)]
fn tokens(command: &str) -> Option<Vec<String>> {
    Syntax::new(true, BTreeMap::new()).split_registered(command)
}

/// The batch file a registered `command` runs behind.
#[cfg(windows)]
fn behind(tokens: &[String]) -> Option<PathBuf> {
    (unwrap(tokens.to_vec()).len() < tokens.len()).then(|| guard_file(tokens.last()?))?
}

/// Whether the file holds what this release writes, and only Guard's user can
/// change it.
#[cfg(windows)]
fn intact(file: &Path) -> bool {
    let held = file.parent().and_then(Path::parent).and_then(|home| {
        crate::policy_store::read_private_file(file, MAX_BYTES, "codex_hook_guard", home).ok()?
    });
    let script = Programs::find().and_then(script);
    script.is_some_and(|script| held.as_deref() == Some(script.as_bytes()))
}

/// Write the batch file `command` runs behind. False when it cannot be put in
/// place, so the hook must not be registered.
#[cfg(windows)]
pub(super) fn publish(command: &str) -> bool {
    let Some(file) = tokens(command).and_then(|tokens| behind(&tokens)) else {
        return true;
    };
    intact(&file) || write(&file).is_some()
}

#[cfg(windows)]
fn write(file: &Path) -> Option<()> {
    let script = script(Programs::find()?)?;
    let folder = file.parent()?;
    let home = folder.parent()?;
    std::fs::create_dir_all(home).ok()?;
    crate::resident_state::ensure_private_directory_under(folder, home, true).ok()?;
    crate::policy_store::persist_private_bytes(
        file,
        script.as_bytes(),
        MAX_BYTES,
        "codex_hook_guard",
        home,
    )
    .ok()
}

/// True for a hook registered behind a batch file that is gone or changed, so
/// nothing would stop the call when Guard cannot run.
#[cfg(windows)]
pub(super) fn is_lost(command: &str) -> bool {
    tokens(command)
        .and_then(|tokens| behind(&tokens))
        .is_some_and(|file| !intact(&file))
}

/// True for Guard's hook `command` when it does not run behind the guard this
/// release writes, on a machine that can run it. A hook whose batch file is
/// gone or changed counts.
#[cfg(windows)]
pub(super) fn is_missing(command: &str) -> bool {
    if Programs::find().and_then(script).is_none() {
        return false;
    }
    let Some(tokens) = tokens(command) else {
        return true;
    };
    match behind(&tokens) {
        Some(file) => !intact(&file),
        // Without a line both shells read, the plain hook is the best one.
        None => tokens.len() != 3 || guarded_on_this_host(&tokens),
    }
}

#[cfg(test)]
#[path = "codex_hook_fail_closed_windows_tests.rs"]
mod tests;
