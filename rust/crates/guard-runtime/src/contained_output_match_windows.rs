//! The Windows matcher for one stage of a contained command's output chain.
//!
//! Windows ships none of the text filters a pipeline names, but Git for
//! Windows carries the same GNU tools in its `usr\bin`. A stage runs as that
//! copy only when the install sits inside a Program Files directory as the
//! system reports it, the root Guard already requires of the `git.exe` it
//! trusts; a per-user or portable install, or none, answers as a shell's
//! missing program, as before. Native authority has already held the
//! arguments to the stdin-only grammar, so the tool reads the captured text on
//! its standard input and opens nothing.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const FILTER_TIMEOUT: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(10);
const LOCALE: [&str; 4] = ["LANG", "LC_ALL", "LC_CTYPE", "LC_COLLATE"];
/// The tools Git for Windows ships in `usr\bin`, by the name a stage spells.
/// `rg` is not among them, so it stays a missing program.
const GIT_USR_TOOLS: [&str; 10] = [
    "grep", "egrep", "fgrep", "cut", "wc", "cat", "sort", "uniq", "tr", "sed",
];

/// The stage's output, error output and status, or `None` when it could not
/// be run to completion within its deadline and output bound.
pub(crate) fn matched_within(
    input: &[u8],
    program: &str,
    arguments: &[String],
    stdout_limit: u64,
) -> Option<(Vec<u8>, Vec<u8>, i32)> {
    let (name, switch) = match program {
        "egrep" => ("grep", Some("-E")),
        "fgrep" => ("grep", Some("-F")),
        other => (other, None),
    };
    let Some(binary) = GIT_USR_TOOLS
        .contains(&program)
        .then(|| git_usr_tool(name))
        .flatten()
    else {
        let missing = format!("hol-guard: {program}: not found\n");
        return Some((Vec::new(), missing.into_bytes(), 127));
    };
    let mut command = Command::new(&binary);
    command.args(switch).args(arguments).env_clear();
    if let Some(directory) = binary.parent() {
        // The MSYS runtime the tools load sits beside them.
        command.env("PATH", directory);
    }
    if let Some(windows) = guard_runtime_windows_process::windows_directory() {
        command.env("SystemRoot", windows);
    }
    command
        .envs(
            LOCALE
                .iter()
                .filter_map(|name| Some((name, std::env::var_os(name)?))),
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let (stdout, stderr, code) = run(command, input, stdout_limit)?;
    Some((
        stdout,
        String::from_utf8_lossy(&stderr).into_owned().into_bytes(),
        code,
    ))
}

/// `<Program Files>\Git\usr\bin\<name>.exe`, for the first Program Files
/// directory the system reports that holds one.
fn git_usr_tool(name: &str) -> Option<PathBuf> {
    guard_runtime_windows_process::trusted_install_roots()
        .into_iter()
        .map(|root| {
            root.join("Git")
                .join("usr")
                .join("bin")
                .join(format!("{name}.exe"))
        })
        .find(|candidate| {
            std::fs::symlink_metadata(candidate).is_ok_and(|info| info.file_type().is_file())
        })
}

fn run(mut command: Command, input: &[u8], stdout_limit: u64) -> Option<(Vec<u8>, Vec<u8>, i32)> {
    let mut child = command.spawn().ok()?;
    let (Some(mut stdin), Some(mut stdout), Some(mut stderr)) =
        (child.stdin.take(), child.stdout.take(), child.stderr.take())
    else {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    };
    let input = input.to_vec();
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(&input);
    });
    let reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = (&mut stdout)
            .take(stdout_limit.saturating_add(1))
            .read_to_end(&mut bytes);
        bytes
    });
    let errors = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = stderr.read_to_end(&mut bytes);
        bytes
    });
    let deadline = Instant::now() + FILTER_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(POLL),
            _ => break None,
        }
    };
    let Some(status) = status else {
        let _ = child.kill();
        let _ = child.wait();
        let _ = (writer.join(), reader.join(), errors.join());
        return None;
    };
    let _ = writer.join();
    let stdout = reader.join().ok()?;
    let stderr = errors.join().ok()?;
    if stdout.len() as u64 > stdout_limit {
        return None;
    }
    Some((stdout, stderr, status.code().unwrap_or(1)))
}

#[cfg(test)]
#[path = "contained_output_match_windows_tests.rs"]
mod tests;
