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
    segments(command).iter().any(|words| {
        opener(words)
            && words
                .iter()
                .flat_map(|word| addresses(word))
                .any(|address| guard_surface(address, &homes))
    })
}

/// The command's simple commands, each as its program and arguments. The shell parser keeps
/// here-document bodies and quoted text out of the command words, so a link written into a file
/// is not read as one opened; where it cannot parse the text, every line and operator splits it.
fn segments(command: &str) -> Vec<Vec<String>> {
    let command = without_data_heredocs(command);
    let command = command.as_str();
    let request = crate::CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".to_owned(),
        transport: "shell_string".to_owned(),
        extraction_provenance: "pre-tool-generic".to_owned(),
    };
    match crate::parse_command_unbound(&request) {
        Ok(parsed) if !parsed.segments.is_empty() => parsed
            .segments
            .into_iter()
            .map(|segment| {
                segment
                    .executable
                    .into_iter()
                    .chain(segment.arguments)
                    .collect()
            })
            .collect(),
        _ => command
            .split(['\n', ';', '|', '&', '(', ')', '`'])
            .map(|segment| {
                segment
                    .split_whitespace()
                    .map(|word| word.trim_matches(['\'', '"', '\\']).to_owned())
                    .filter(|word| !word.is_empty())
                    .collect()
            })
            .collect(),
    }
}

/// `command` without the bodies of its here-documents that only feed text: a quoted delimiter,
/// or a body with no command substitution. A body the shell would expand stays, and so does every
/// command line. An unclosed here-document runs to the end, as in the shell.
fn without_data_heredocs(command: &str) -> String {
    let mut kept = Vec::new();
    let mut lines = command.split('\n');
    while let Some(line) = lines.next() {
        kept.push(line);
        let Some((quoted, strip_tabs, delimiter)) = heredoc_delimiter(line) else {
            continue;
        };
        let mut body = Vec::new();
        for body_line in lines.by_ref() {
            let end = if strip_tabs {
                body_line.trim_start_matches('\t')
            } else {
                body_line
            };
            if end == delimiter {
                break;
            }
            body.push(body_line);
        }
        if !quoted
            && body
                .iter()
                .any(|line| line.contains("$(") || line.contains('`'))
        {
            kept.extend(body);
        }
    }
    kept.join("\n")
}

/// The first here-document a line opens: whether its delimiter is quoted, whether `<<-` strips
/// leading tabs, and the delimiter.
fn heredoc_delimiter(line: &str) -> Option<(bool, bool, String)> {
    let at = line
        .match_indices("<<")
        .find(|(at, _)| !line[at + 2..].starts_with('<'))?
        .0;
    let rest = &line[at + 2..];
    let strip_tabs = rest.starts_with('-');
    let rest = rest.strip_prefix('-').unwrap_or(rest).trim_start();
    let word: String = rest
        .chars()
        .take_while(|c| !c.is_whitespace() && !matches!(c, ';' | '|' | '&' | '<' | '>' | ')'))
        .collect();
    let quoted = word.contains(['\'', '"', '\\']);
    let delimiter: String = word
        .chars()
        .filter(|c| !matches!(c, '\'' | '"' | '\\'))
        .collect();
    (!delimiter.is_empty()).then_some((quoted, strip_tabs, delimiter))
}

/// Whether the program a segment runs opens addresses. Assignments, the prefixes in
/// [`PREFIXES`] and their options (`env --`, `sudo -u name`) are passed over; after an option the
/// word that may be its value and the word after it are both read as the program.
fn opener(words: &[String]) -> bool {
    let mut after_prefix = false;
    let mut after_option = false;
    for word in words {
        let name = program_name(word);
        if PREFIXES.contains(&name.as_str()) {
            after_prefix = true;
            continue;
        }
        if name.contains('=') && !name.starts_with('-') {
            continue;
        }
        if after_prefix && name.starts_with('-') {
            after_option = true;
            continue;
        }
        if OPENERS.contains(&name.as_str()) {
            return true;
        }
        if !after_option {
            return false;
        }
        after_option = false;
    }
    false
}

fn program_name(word: &str) -> String {
    let base = word.rsplit(['/', '\\']).next().unwrap_or(word);
    let base = base.to_ascii_lowercase();
    base.strip_suffix(".exe").unwrap_or(&base).to_owned()
}

/// The addresses inside an argument, each from its scheme to the end of its word.
fn addresses(text: &str) -> Vec<&str> {
    text.split(|c: char| c.is_whitespace() || matches!(c, '\'' | '"'))
        .flat_map(word_addresses)
        .collect()
}

fn word_addresses(word: &str) -> Vec<&str> {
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
