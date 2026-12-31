//! The guard around Claude Code's `PreToolUse` hook on Windows, run by
//! `cmd.exe`.
//!
//! Claude Code starts the command without a shell, so each part below is one
//! argument, quoted only when it holds a space, a tab or a quote. `cmd.exe`
//! then reads the whole line. Nothing it could act on is let through: the
//! settings travel as JSON whose special characters are written as `\uXXXX`,
//! and a path that cannot be carried unchanged leaves the hook unguarded, as
//! does a line longer than `cmd.exe` takes.
//!
//! The line waits a few seconds for a missing program, since an update
//! replaces it, and then runs it. `cmd.exe` cannot hold the answer back to
//! look at it, so a program that ends with 0 passes, whatever it printed; the
//! bridge always prints an answer under this guard. Any other ending is a
//! failure. PowerShell then reads the Watch files as the shell guard does, and
//! a failure of its own counts as "not in Watch". It is started for nothing
//! else, so an ordinary call never pays for it.

use std::fmt::Write as _;

use super::{GUARDED, STOPPED};

/// Longer lines are refused by `cmd.exe` at 8,191 characters.
const MAX_LINE: usize = 8_000;
/// About a second each.
const WAITS: &str = "(1,1,4)";
/// What `cmd.exe` reads as more than text, quoted or not.
const SPECIAL: &str = "&|<>^%()!";

/// The Windows programs the guard starts, by absolute path.
pub(crate) struct Programs {
    pub(crate) shell: String,
    pub(crate) ping: String,
    pub(crate) powershell: String,
}

impl Programs {
    /// `None` when one is missing or this machine does not run `cmd.exe`
    /// commands, where a guarded hook would stop every call.
    #[cfg(windows)]
    pub(crate) fn find() -> Option<&'static Self> {
        use crate::windows_trusted_directories::{command_prompt, ping, windows_powershell};

        static FOUND: std::sync::OnceLock<Option<Programs>> = std::sync::OnceLock::new();
        FOUND
            .get_or_init(|| {
                let found = Self {
                    shell: command_prompt()?,
                    ping: ping()?,
                    powershell: windows_powershell()?,
                };
                (0..2).any(|_| runs_commands(&found.shell)).then_some(found)
            })
            .as_ref()
    }
}

#[cfg(windows)]
fn runs_commands(shell: &str) -> bool {
    use std::os::windows::process::CommandExt as _;
    use std::process::{Command, Stdio};

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    Command::new(shell)
        .args(["/d", "/c", "exit", "7"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .is_ok_and(|status| status.code() == Some(7))
}

/// `[program, command, marker, config]` under the guard, or `None` when it
/// cannot be carried through `cmd.exe` unchanged.
pub(super) fn wrapped(programs: &Programs, state: &str, argv: &[String]) -> Option<Vec<String>> {
    let [program, command, marker, config] = argv else {
        return None;
    };
    let (home, _) = state.rsplit_once(['/', '\\'])?;
    let folder = format!(r"{home}\native-runtime");
    let paths = [
        program,
        &programs.shell,
        &programs.ping,
        &programs.powershell,
    ];
    if !paths.into_iter().all(|path| carried(path)) || folder.contains(['"', '%']) {
        return None;
    }
    let (program, command, marker) = (program.as_str(), command.as_str(), marker.as_str());
    let config = without_specials(config);
    let watched = watched_script(&folder);
    let mut line = vec![programs.shell.as_str()];
    line.extend(["/d", "/e:on", "/v:off", "/c"]);
    line.extend(["(for", "/l", "%i", "in", WAITS, "do", "@if", "not", "exist"]);
    line.extend([program, programs.ping.as_str()]);
    line.extend(["-n", "2", "127.0.0.1", ">nul", ")&"]);
    let mark = format!("{GUARDED}=1&");
    line.extend(["set", &mark]);
    line.extend([program, command, marker, &config, "2>nul", "||"]);
    line.extend([programs.powershell.as_str(), "-NoProfile"]);
    line.extend(["-NonInteractive", "-Command", &watched, "2>nul", "||"]);
    line.extend(["(", "echo"]);
    line.extend(STOPPED.split(' '));
    line.extend([">&2", "&", "exit", "2", ")"]);
    if line.iter().any(|part| part.contains(['\0', '\r', '\n'])) {
        return None;
    }
    let length: usize = line.iter().map(|part| quoted_length(part)).sum();
    (length <= MAX_LINE).then(|| line.into_iter().map(str::to_owned).collect())
}

/// Whether `cmd.exe` reads `path` as one word. The harness puts quotes around
/// it only when it holds a space.
pub(crate) fn carried(path: &str) -> bool {
    let quoted = path.contains([' ', '\t']);
    !path.contains(['"', '%'])
        && (quoted || !path.contains(['&', '|', '<', '>', '^', '(', ')', ',', ';', '=']))
}

/// The same JSON with every character `cmd.exe` could act on spelled as an
/// escape, and with an even number of quotes. A second pass changes nothing.
fn without_specials(config: &str) -> String {
    let mut text = String::with_capacity(config.len());
    let mut characters = config.chars();
    while let Some(character) = characters.next() {
        if character == '\\' {
            match characters.next() {
                Some('"') => text.push_str("\\u0022"),
                Some(next) => text.extend(['\\', next]),
                None => text.push('\\'),
            }
        } else if SPECIAL.contains(character) {
            let _ = write!(text, "\\u{:04x}", u32::from(character));
        } else {
            text.push(character);
        }
    }
    text
}

/// At least the UTF-16 length of `part` once quoted, with the space after it.
fn quoted_length(part: &str) -> usize {
    let escaped = part.chars().filter(|c| matches!(c, '"' | '\\')).count();
    part.encode_utf16().count() + escaped + 3
}

/// Ends with 0 when the harness that runs the hook is in Watch: the PowerShell
/// spelling of `define_watch_check`, `drain_the_input` and `pass_under_watch`.
/// It holds no double quote or percent sign, which `cmd.exe` would act on. A
/// machine that keeps PowerShell to its own commands refuses the .NET calls,
/// so there it reads the files with those commands.
fn watched_script(folder: &str) -> String {
    let folder = crate::harness_adapter::hook_render::powershell_literal(folder);
    let mut script = format!("$d={folder}; ");
    script.push_str(concat!(
        r"$f=$d+'\claude-code-watch-v1'; ",
        r"if ($env:CLAUDECODE -cne '1' -and ($env:CURSOR_VERSION+$env:CURSOR_PROJECT_DIR+",
        r"$env:CURSOR_TRACE_ID+$env:CURSOR_SESSION_ID+$env:CURSOR_TRANSCRIPT_PATH) ",
        r"-match '\S') { $f=$d+'\cursor-watch-v1' }; ",
    ));
    script.push_str(watch_check());
    script
}

/// The rest of [`watched_script`]: `$d` is the folder and `$f` the Watch file.
pub(crate) const fn watch_check() -> &'static str {
    concat!(
        r"$n=$ExecutionContext.SessionState.LanguageMode -ceq 'FullLanguage'; ",
        r"function w { try { $p=$d+'\policy-snapshot-v3.json'; ",
        r"if ($n) { if (-not [IO.File]::Exists($p)) { return $false }; ",
        r"$l=[IO.File]::ReadAllLines($f)[0]; ",
        r"$q=[IO.File]::GetLastWriteTimeUtc($p); $m=[IO.File]::GetLastWriteTimeUtc($f) } ",
        r"else { if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { return $false }; ",
        r"$l=[string](Get-Content -LiteralPath $f -TotalCount 1 -ErrorAction Stop); ",
        r"$q=(Get-Item -LiteralPath $p -Force -ErrorAction Stop).LastWriteTimeUtc; ",
        r"$m=(Get-Item -LiteralPath $f -Force -ErrorAction Stop).LastWriteTimeUtc }; ",
        r"$a=@($l.Split(' ')); ",
        r"if ($a.Count -ne 2 -or $a[0] -cne 'watch' -or $a[1] -cnotmatch '^[0-9]+$') ",
        r"{ return $false }; if ($q -gt $m) { return $false }; ",
        r"return ($a[1] -ceq '0' -or ",
        r"([datetime]::UtcNow-[datetime]'1970-01-01').TotalSeconds -lt [long]$a[1]) ",
        r"} catch { return $false } }; ",
        r"if ($n) { $null=[Console]::In.ReadToEnd() } else { $null=@($input) }; ",
        r"if (w) { exit 0 }; if ($n) { [Threading.Thread]::Sleep(1000) } ",
        r"else { Start-Sleep 1 }; if (w) { exit 0 }; exit 1",
    )
}

#[cfg(test)]
#[path = "claude_hook_fail_closed_windows_tests.rs"]
mod tests;
