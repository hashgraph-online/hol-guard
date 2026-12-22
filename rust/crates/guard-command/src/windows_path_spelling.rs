//! The text Python's `os.path.realpath` gives for a path `canonicalize`
//! resolved on Windows.
//!
//! `canonicalize` keeps the `\\?\` prefix that `GetFinalPathNameByHandle`
//! adds, and realpath drops it where the plain spelling names the same
//! directory. Every Rust site that settles a path the Python side also
//! settles (the direct hook lane, the MCP relay lane, launch identity and the
//! contained sink) spells it through here, so both sides compare the same
//! text. The string work runs on every platform so its vectors are tested
//! everywhere; only `realpath_spelling` applies it, and only on Windows.

use std::path::{Path, PathBuf};

/// `resolved` as realpath spells it for a caller that asked for `original`.
/// On platforms other than Windows both spellings already agree.
#[cfg(windows)]
pub fn realpath_spelling(original: &Path, resolved: PathBuf) -> PathBuf {
    match (original.to_str(), resolved.to_str()) {
        (Some(original), Some(resolved)) => PathBuf::from(strip_generated_extended_prefix(
            original,
            resolved.to_owned(),
        )),
        _ => resolved,
    }
}

/// `resolved` as realpath spells it for a caller that asked for `original`.
/// On platforms other than Windows both spellings already agree.
#[cfg(not(windows))]
pub fn realpath_spelling(_original: &Path, resolved: PathBuf) -> PathBuf {
    resolved
}

/// Drops a `\\?\` prefix `canonicalize` generated: `\\?\C:\x` becomes `C:\x`
/// and `\\?\UNC\server\share` becomes `\\server\share`. A prefix the caller
/// spelled is kept, as realpath keeps it, and so is one whose plain spelling
/// would name another directory (see `reads_the_same_without_prefix`) or that
/// has no plain spelling at all (a volume GUID path, or a path too long for
/// Win32), where realpath also falls back to the prefixed path.
pub fn strip_generated_extended_prefix(original: &str, mut resolved: String) -> String {
    if original.starts_with("\\\\?\\") {
        return resolved;
    }
    let (prefix_len, replacement) = if resolved.starts_with("\\\\?\\UNC\\") {
        (8, "\\\\")
    } else if resolved.starts_with("\\\\?\\") {
        (4, "")
    } else {
        return resolved;
    };
    let rest = &resolved[prefix_len..];
    // Only a drive or a share spells the same without the prefix; a volume
    // GUID path has no plain spelling.
    let names_a_drive_or_share = !replacement.is_empty()
        || matches!(rest.as_bytes(), [drive, b':', ..] if drive.is_ascii_alphabetic());
    let plain_len = rest.encode_utf16().count() + replacement.len();
    if !names_a_drive_or_share
        || plain_len >= WINDOWS_MAX_PATH
        || !reads_the_same_without_prefix(rest)
    {
        return resolved;
    }
    resolved.replace_range(..prefix_len, replacement);
    resolved
}

/// The longest plain path Win32 opens, counting UTF-16 units and the
/// terminating NUL.
const WINDOWS_MAX_PATH: usize = 260;

/// A prefixed path is read literally, but a plain one goes through Win32 path
/// normalization: a trailing dot or space is dropped from a name and a device
/// name such as `NUL` or `COM1` (with or without an extension) opens the
/// device. Stripping the prefix from such a path would name another directory.
fn reads_the_same_without_prefix(rest: &str) -> bool {
    rest.split('\\')
        .filter(|name| !name.is_empty() && !name.ends_with(':'))
        .all(|name| {
            if name.ends_with('.') || name.ends_with(' ') {
                return false;
            }
            let stem = name.split('.').next().unwrap_or(name).trim_end();
            let device = ["CON", "PRN", "AUX", "NUL"]
                .iter()
                .any(|device| stem.eq_ignore_ascii_case(device))
                || numbered_port(stem);
            !device
        })
}

/// `COM1`-`COM9` and `LPT1`-`LPT9`, and the superscript `COM¹`, `COM²`,
/// `COM³` (and `LPT` forms) Windows also reserves.
fn numbered_port(stem: &str) -> bool {
    let (Some(port), Some(number)) = (stem.get(..3), stem.get(3..)) else {
        return false;
    };
    (port.eq_ignore_ascii_case("COM") || port.eq_ignore_ascii_case("LPT"))
        && matches!(
            number,
            "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "\u{b9}" | "\u{b2}" | "\u{b3}"
        )
}

#[cfg(test)]
#[path = "windows_path_spelling_tests.rs"]
mod tests;
