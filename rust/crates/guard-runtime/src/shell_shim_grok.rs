//! Grok's call form for the shell shim (GSB-T046, ADR 0028).
//!
//! Grok runs each tool call as `bash -O extglob -c WRAPPER --`. The wrapper
//! reads the command from descriptor 5 and Grok's environment snapshot from
//! descriptor 3, so the argument list never names the command. The shim
//! reads descriptor 5 itself, so it judges the same text Grok's hook saw.
//!
//! - The box route needs only the command: the wrapper's opening read is
//!   enough to know descriptor 5 holds it, and the box runs that text alone.
//! - The host route runs the wrapper itself, so it is taken only for a
//!   wrapper Guard knows. The shim cannot hand descriptor 5 back without
//!   unsafe code, so it rewrites only the wrapper's opening read to take the
//!   command from the first argument, and passes the command there. The rest
//!   of the wrapper, and descriptor 3, reach bash unchanged.
//! - An unknown wrapper, an oversized command or an unreadable descriptor
//!   never runs on the host.

use std::ffi::OsString;
use std::io::{BufRead, BufReader, Read};

use sha2::{Digest, Sha256};

/// The harness whose shell calls take this form.
pub(crate) const HARNESS: &str = "grok";
/// How every Grok wrapper starts: it reads the command from descriptor 5.
const READ_PREFIX: &str = "IFS= builtin read -r -d '' __grok_user_cmd <&5; exec 5<&-; ";
/// The opening the host route puts in its place: the command arrives as the
/// first argument and descriptor 5, already drained, is closed the same way.
const HOST_PREFIX: &str = "__grok_user_cmd=\"$1\"; builtin shift; exec 5<&-; ";
/// Wrappers Guard has read, as the SHA-256 of their normalized text. Grok
/// 1.0.112 on macOS (checked with a logging shell).
const KNOWN_WRAPPERS: [&str; 1] =
    ["08e5b76f591648d933354398e7ee7370e8ccec6110efcaebb999b6c909b98955"];
/// The largest command the shim reads. One argument holds at most 128 KiB
/// on Linux, terminating NUL included, so a larger command could not reach
/// bash on the host route.
pub(crate) const MAX_COMMAND: usize = 128 * 1024 - 1;
/// Grok fills in the path of its `bfs` and `ugrep` helpers when it has one.
const HELPER_PATH: &str = "local __grok_bin='";

/// The wrapper of a Grok call: exactly `-O extglob -c WRAPPER --`, with a
/// wrapper that reads its command from descriptor 5.
pub(crate) fn wrapper(arguments: &[OsString]) -> Option<&str> {
    let words: Vec<&str> = arguments
        .iter()
        .map(|word| word.to_str())
        .collect::<Option<_>>()?;
    match words.as_slice() {
        ["-O", "extglob", "-c", wrapper, "--"] if wrapper.starts_with(READ_PREFIX) => Some(wrapper),
        _ => None,
    }
}

/// The command Grok wrote to descriptor 5, as its wrapper reads it: up to
/// the first NUL byte, or the end. Reading stops at the NUL, so data after it
/// is never read or waited for. `None` for a command over [`MAX_COMMAND`]
/// bytes or one that is not UTF-8.
pub(crate) fn read_command(source: impl Read) -> Option<String> {
    let mut bytes = Vec::new();
    BufReader::new(source.take(MAX_COMMAND as u64 + 1))
        .read_until(0, &mut bytes)
        .ok()?;
    if bytes.last() == Some(&0) {
        bytes.pop();
    }
    if bytes.len() > MAX_COMMAND {
        return None;
    }
    String::from_utf8(bytes).ok()
}

/// The command on this process's descriptor 5.
pub(crate) fn command_from_descriptor() -> Option<String> {
    read_command(std::fs::File::open("/dev/fd/5").ok()?)
}

/// The arguments that run `wrapper` on the host with `command`, or `None`
/// when Guard does not know the wrapper.
pub(crate) fn host_arguments(wrapper: &str, command: &str) -> Option<Vec<OsString>> {
    if !known(wrapper) {
        return None;
    }
    let rest = wrapper.strip_prefix(READ_PREFIX)?;
    Some(
        [
            "-O",
            "extglob",
            "-c",
            &format!("{HOST_PREFIX}{rest}"),
            "--",
            command,
        ]
        .map(OsString::from)
        .to_vec(),
    )
}

/// Whether `wrapper` is one Guard has read, once the helper paths Grok
/// fills in are blanked.
pub(crate) fn known(wrapper: &str) -> bool {
    let Some(normalized) = normalized(wrapper) else {
        return false;
    };
    let digest = hex::encode(Sha256::digest(normalized.as_bytes()));
    KNOWN_WRAPPERS.contains(&digest.as_str())
}

/// `wrapper` with each helper path blanked. A helper path must be an
/// absolute path of plain characters; anything else is not normalized.
fn normalized(wrapper: &str) -> Option<String> {
    let mut out = String::with_capacity(wrapper.len());
    let mut rest = wrapper;
    while let Some(start) = rest.find(HELPER_PATH) {
        let (head, tail) = rest.split_at(start + HELPER_PATH.len());
        out.push_str(head);
        let end = tail.find('\'')?;
        let path = &tail[..end];
        let plain = path.is_empty()
            || (path.starts_with('/')
                && path.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'_' | b'-' | b'+')
                }));
        if !plain {
            return None;
        }
        rest = &tail[end..];
    }
    out.push_str(rest);
    Some(out)
}

#[cfg(test)]
#[path = "shell_shim_grok_tests.rs"]
mod tests;
