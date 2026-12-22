//! The note a failed contained run gets when its output names a denial.
//!
//! The note names what the sandbox blocked: a write outside the workspace,
//! starting a program outside the allowed roots, a network connection, a read
//! outside the workspace, a pseudo-terminal, or the Docker socket. The first
//! output line that names one of those picks it; a denial with no clearer
//! cause gets the generic note. Every note is one sentence that names the
//! rule and what to do instead, and none carries an approval link or asks
//! the agent to wait: a denial in the box is an ordinary error, not a review.
//! Markers match whole words, so a path such as `/usr/libexec` or
//! `rewrite.log` names no cause, and only errors a sandbox denial produces name
//! one alone. The native sink reads its own output here, and the Python
//! sandboxes ask through the `contained_denial_note` runner-authority kind, so
//! both give the same note.

pub(crate) const WRITE_NOTE: &str = "HOL Guard's workspace sandbox blocked a write outside the workspace, because this command and every program it starts may write only to the workspace, $TMPDIR and a scratch $HOME; write the file there instead.";
pub(crate) const EXEC_NOTE: &str = "HOL Guard's workspace sandbox blocked starting a program outside the locations it allows, which are the workspace and the installed toolchains; run a program from one of those instead.";
pub(crate) const CONNECT_NOTE: &str = "HOL Guard's workspace sandbox blocked a network connection, because contained commands have no network access; work from the files and package caches already on this machine instead.";
pub(crate) const READ_NOTE: &str = "HOL Guard's workspace sandbox blocked a read outside the workspace, because contained commands never see the home directory or credential files; work with files inside the workspace instead.";
pub(crate) const PTY_NOTE: &str = "HOL Guard's workspace sandbox blocked opening a pseudo-terminal, because contained commands have no terminal; use the program's non-interactive form instead.";
pub(crate) const DOCKER_NOTE: &str = "HOL Guard's workspace sandbox blocked access to the Docker socket, because contained commands never reach a container runtime; run the step without Docker instead.";
#[cfg(unix)]
pub(crate) const PACKAGES_NOTE: &str = "HOL Guard's workspace sandbox hid installed package files of this project, because they are shared with a package store and do not match their package record, are not listed in it or are named like a credential; reinstall the package, or run the program with python directly so Guard can ask you first.";
pub(crate) const GENERIC_NOTE: &str = "HOL Guard's workspace sandbox denied an operation, because contained commands may write only to the workspace, $TMPDIR and a scratch $HOME and have no network, home directory, terminal or Docker access; keep the work inside the workspace instead.";
/// Words that make a line a denial at all.
const DENIAL_WORDS: [&[u8]; 4] = [
    b"eperm",
    b"eacces",
    b"operation not permitted",
    b"permission denied",
];
/// Per cause, in order: its note, markers that name it alone, then words
/// that name it on a line that also holds a denial word.
type Cause = (
    &'static str,
    &'static [&'static [u8]],
    &'static [&'static [u8]],
);
const CAUSES: [Cause; 6] = [
    (DOCKER_NOTE, &[], &[b"docker daemon"]),
    (
        PTY_NOTE,
        &[b"out of pty devices"],
        &[b"/dev/ptmx", b"openpty", b"forkpty", b"posix_openpt"],
    ),
    (
        EXEC_NOTE,
        &[b"spawn eperm", b"spawn eacces"],
        &[b"exec", b"execve", b"posix_spawn"],
    ),
    (
        CONNECT_NOTE,
        &[
            b"connect eperm",
            b"connect eacces",
            b"network is unreachable",
            b"enetunreach",
            b"getaddrinfo enotfound",
            b"could not resolve host",
            b"nodename nor servname",
        ],
        &[b"connect", b"socket"],
    ),
    (
        WRITE_NOTE,
        &[b"erofs", b"read-only file system"],
        &[
            b"mkdir",
            b"rename",
            b"unlink",
            b"rmdir",
            b"symlink",
            b"copyfile",
            b"write",
            b"utime",
            b"chmod",
        ],
    ),
    (
        READ_NOTE,
        &[],
        &[
            b"scandir",
            b"opendir",
            b"readdir",
            b"lstat",
            b"stat '",
            b"readlink",
        ],
    ),
];

/// Whether `marker` appears in `line` with no word or path characters joined
/// to either end.
fn holds(line: &[u8], marker: &[u8]) -> bool {
    let (Some(&first), Some(&last)) = (marker.first(), marker.last()) else {
        return false;
    };
    line.windows(marker.len())
        .enumerate()
        .any(|(start, window)| {
            let end = start + marker.len();
            window == marker
                && (start == 0 || !(word_byte(first) && word_byte(line[start - 1])))
                && (end == line.len() || !(word_byte(last) && word_byte(line[end])))
        })
}

fn word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"/._-".contains(&byte)
}

fn line_note(line: &[u8]) -> Option<&'static str> {
    let denial = DENIAL_WORDS.iter().any(|word| holds(line, word));
    CAUSES
        .iter()
        .find(|(_, alone, with_denial)| {
            alone.iter().any(|marker| holds(line, marker))
                || (denial && with_denial.iter().any(|word| holds(line, word)))
        })
        .map(|(note, _, _)| *note)
}

/// The note for `outputs`, read in order, or `None` when none names a denial.
pub(crate) fn denial_note(outputs: &[&[u8]]) -> Option<&'static str> {
    let mut denied = false;
    for output in outputs {
        let lowered = output.to_ascii_lowercase();
        for line in lowered.split(|byte| *byte == b'\n') {
            if let Some(note) = line_note(line) {
                return Some(note);
            }
            denied = denied || DENIAL_WORDS.iter().any(|word| holds(line, word));
        }
    }
    denied.then_some(GENERIC_NOTE)
}

/// The note for a failed import or package read in a `workspace` whose
/// installed packages the box hid: a file that did not match its `RECORD`, or
/// a command that reached Python without naming it.
#[cfg(unix)]
pub(crate) fn hidden_packages_note(
    outputs: &[&[u8]],
    workspace: &std::path::Path,
) -> Option<&'static str> {
    const FAILURES: [&[u8]; 3] = [b"modulenotfounderror", b"importerror", b"permissionerror"];
    let failed = outputs.iter().any(|output| {
        output
            .to_ascii_lowercase()
            .split(|byte| *byte == b'\n')
            .any(|line| {
                FAILURES.iter().any(|word| holds(line, word))
                    || line
                        .windows(b"site-packages".len())
                        .any(|part| part == b"site-packages")
            })
    });
    (cfg!(target_os = "linux")
        && failed
        && guard_command::restricted_pytest::venv_record::venv_links_hidden(workspace))
    .then_some(PACKAGES_NOTE)
}

/// Addresses that make a blocked connection one to this machine.
const LOOPBACK_MARKERS: [&[u8]; 3] = [b"127.0.0.1", b"localhost", b"::1"];

/// Whether a line of `outputs` names a blocked connection to this machine.
pub(crate) fn loopback_denied(outputs: &[&[u8]]) -> bool {
    outputs.iter().any(|output| {
        output
            .to_ascii_lowercase()
            .split(|byte| *byte == b'\n')
            .any(|line| {
                line_note(line) == Some(CONNECT_NOTE)
                    && LOOPBACK_MARKERS
                        .iter()
                        .any(|marker| holds_address(line, marker))
            })
    })
}

/// Like `holds`, but `::1` may not continue another IPv6 address: inside
/// `fe80::1` or `2001:db8::1:443` it names a remote host.
fn holds_address(line: &[u8], marker: &[u8]) -> bool {
    let ipv6 = marker.first() == Some(&b':');
    line.windows(marker.len())
        .enumerate()
        .any(|(start, window)| {
            let end = start + marker.len();
            let before = start.checked_sub(1).map(|index| line[index]);
            let after = line.get(end).copied();
            window == marker
                && before.is_none_or(|byte| {
                    !word_byte(byte) && !(ipv6 && (byte == b':' || byte.is_ascii_hexdigit()))
                })
                && if ipv6 && before == Some(b'[') {
                    // A bracketed address must close right after the marker.
                    after == Some(b']')
                } else {
                    after.is_none_or(|byte| !word_byte(byte))
                }
        })
}

#[cfg(test)]
#[path = "contained_workspace_sink_denial_tests.rs"]
mod tests;
