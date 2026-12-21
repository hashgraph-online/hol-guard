//! BPN-T067: a shell command never opens Guard's own surfaces (PRD C15).
//!
//! The browser routes already refuse Guard's approval center (R-SELF). A shell command can reach
//! the same places without a browser tool: `open`, `xdg-open`, `start` or a browser binary can
//! open an approval page, a Desktop link (`hol-guard-desktop:`) that shows a pending request in
//! the person's signed-in window, or a `file:` address inside Guard's folder, and `curl` or `wget`
//! can read or answer the approval center directly. Each is refused outright, the way a fetch
//! tool naming the daemon is.
//!
//! Only a command that opens or fetches an address is read, so a search for the scheme in source
//! (`grep 'hol-guard-desktop:' src`) or a link written into a file stays with the other checks.

use std::path::{Path, PathBuf};

use crate::browser_guard_origin::{current_guard_home, is_guard_origin};

/// The scheme HOL Guard Desktop registers for its request links.
pub(crate) const DESKTOP_LINK_SCHEME: &str = "hol-guard-desktop";

/// Programs that open or fetch an address handed to them.
const OPENERS: &[&str] = &[
    "brave",
    "brave-browser",
    "chrome",
    "chromium",
    "chromium-browser",
    "cmd",
    "curl",
    "explorer",
    "firefox",
    "gio",
    "gnome-open",
    "google-chrome",
    "google-chrome-stable",
    "kde-open",
    "kde-open5",
    "microsoft-edge",
    "msedge",
    "open",
    "osascript",
    "powershell",
    "pwsh",
    "rundll32",
    "safari",
    "sensible-browser",
    "start",
    "start-process",
    "wget",
    "wslview",
    "www-browser",
    "x-www-browser",
    "xdg-open",
];

/// Words that run the program after them.
const PREFIXES: &[&str] = &["command", "env", "exec", "nohup", "sudo", "time"];

/// Whether `command` opens or fetches one of Guard's own surfaces.
pub(super) fn opens_guard_surface(command: &str) -> bool {
    let homes = guard_homes();
    segments(command).any(|words| {
        opener(&words)
            && words
                .iter()
                .flat_map(|word| addresses(word))
                .any(|address| guard_surface(address, &homes))
    })
}

/// The command's simple commands, each as its words with quotes removed.
fn segments(command: &str) -> impl Iterator<Item = Vec<String>> + '_ {
    command
        .split(['\n', ';', '|', '&', '(', ')', '`'])
        .map(|segment| {
            segment
                .split_whitespace()
                .map(|word| word.trim_matches(['\'', '"', '\\']).to_owned())
                .filter(|word| !word.is_empty())
                .collect::<Vec<_>>()
        })
        .filter(|words| !words.is_empty())
}

/// Whether the program a segment runs, past assignments and prefixes, opens addresses.
fn opener(words: &[String]) -> bool {
    words
        .iter()
        .map(|word| program_name(word))
        .find(|name| !name.contains('=') && !PREFIXES.contains(&name.as_str()))
        .is_some_and(|name| OPENERS.contains(&name.as_str()))
}

fn program_name(word: &str) -> String {
    let base = word.rsplit(['/', '\\']).next().unwrap_or(word);
    let base = base.to_ascii_lowercase();
    base.strip_suffix(".exe").unwrap_or(&base).to_owned()
}

/// The addresses inside one word, from each scheme to the end of the word.
fn addresses(word: &str) -> Vec<&str> {
    let lower = word.to_ascii_lowercase();
    let mut found = Vec::new();
    let mut from = 0;
    while let Some(at) = lower[from..].find(':').map(|at| from + at) {
        let start = lower[..at]
            .rfind(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')))
            .map_or(0, |before| before + 1);
        if start < at && lower.as_bytes()[start].is_ascii_alphabetic() {
            found.push(&word[start..]);
        }
        from = at + 1;
    }
    found
}

fn guard_surface(address: &str, homes: &[PathBuf]) -> bool {
    let lower = address.to_ascii_lowercase();
    if lower.starts_with(&format!("{DESKTOP_LINK_SCHEME}:")) {
        return true;
    }
    if lower.starts_with("file:") {
        return file_in_guard_home(address, homes);
    }
    is_guard_origin(address)
}

/// Whether a `file:` address names a path in the Guard home, as written or resolved.
fn file_in_guard_home(address: &str, homes: &[PathBuf]) -> bool {
    let Some(path) = url::Url::parse(address)
        .ok()
        .and_then(|url| url.to_file_path().ok())
    else {
        return false;
    };
    let named = folded(&path);
    let resolved = std::fs::canonicalize(&path).ok();
    homes.iter().any(|home| {
        named.starts_with(home) || resolved.as_ref().is_some_and(|real| real.starts_with(home))
    })
}

fn guard_homes() -> Vec<PathBuf> {
    let Some(home) = current_guard_home() else {
        return Vec::new();
    };
    let mut homes = vec![folded(&home)];
    homes.extend(std::fs::canonicalize(&home).ok());
    homes
}

/// `path` with `.` and `..` folded away, without touching the disk.
fn folded(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
#[path = "generic_shell_self_tests.rs"]
mod tests;
