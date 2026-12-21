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
    // A command that names the Desktop scheme and hands an opener a variable cannot be told
    // apart from one that opens the link through it, so it counts as opening it.
    let names_scheme = command
        .replace(['\'', '"', '\\'], "")
        .to_ascii_lowercase()
        .contains(&format!("{DESKTOP_LINK_SCHEME}:"));
    segments(command).iter().any(|words| {
        opener(words).is_some_and(|program| {
            let mut operands = operands(&program, words);
            operands.any(|word| {
                (names_scheme && word.contains('$'))
                    || addresses(word)
                        .iter()
                        .any(|address| guard_surface(address, &homes))
            })
        })
    })
}

/// The fetchers whose [`VALUE_OPTIONS`] are read as such. Other openers spell their options
/// differently (`open -u` names the address), so every word of theirs is read.
const FETCHERS: &[&str] = &["curl", "wget"];

/// Options of a fetcher whose value is data it sends or a file it writes, not an address it
/// opens.
const VALUE_OPTIONS: &[&str] = &[
    "-A",
    "-F",
    "-H",
    "-b",
    "-d",
    "-e",
    "-o",
    "-u",
    "--body-data",
    "--cookie",
    "--data",
    "--data-ascii",
    "--data-binary",
    "--data-raw",
    "--data-urlencode",
    "--form",
    "--form-string",
    "--header",
    "--json",
    "--output",
    "--post-data",
    "--referer",
    "--user",
    "--user-agent",
];

/// The words of a segment that may name what it opens: for a fetcher, every word but the values
/// of [`VALUE_OPTIONS`], whether given as the next word, after `=` or, for a short option,
/// joined; for any other opener, every word.
fn operands<'a>(program: &str, words: &'a [String]) -> impl Iterator<Item = &'a String> {
    let fetcher = FETCHERS.contains(&program);
    let mut skip_next = false;
    words.iter().filter(move |word| {
        if !fetcher {
            return true;
        }
        if std::mem::take(&mut skip_next) {
            return false;
        }
        if VALUE_OPTIONS.contains(&word.as_str()) {
            skip_next = true;
            return false;
        }
        !VALUE_OPTIONS.iter().any(|option| {
            word.strip_prefix(option).is_some_and(|rest| {
                rest.starts_with('=') || (!option.starts_with("--") && !rest.is_empty())
            })
        })
    })
}

/// The command's simple commands, each as its program and arguments, with here-document bodies
/// that only feed text left out and quoted text kept inside its word, so a link written into a
/// file is not read as one opened.
fn segments(command: &str) -> Vec<Vec<String>> {
    let command = without_data_heredocs(command);
    let command = command.as_str();
    let request = crate::CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".to_owned(),
        transport: "shell_string".to_owned(),
        extraction_provenance: "pre-tool-generic".to_owned(),
    };
    // The parser reads escapes and quoting forms the plain splitter does not; the splitter
    // finds a substitution inside double quotes, which the parser keeps in one word. Either one
    // finding an opener is enough.
    let mut segments = quote_aware_segments(command);
    if let Ok(parsed) = crate::parse_command_unbound(&request) {
        segments.extend(parsed.segments.into_iter().map(|segment| {
            segment
                .executable
                .into_iter()
                .chain(segment.arguments)
                .collect::<Vec<_>>()
        }));
    }
    // `env -S 'open …'` runs the words of its string as a command.
    let split: Vec<Vec<String>> = segments
        .iter()
        .filter_map(|words| env_split_string(words))
        .flat_map(|text| quote_aware_segments(&text))
        .collect();
    segments.extend(split);
    segments
}

/// The string an `env -S` (`--split-string`) in `words` runs as a command, if any. Every word
/// after `env` is read, so an option value before `-S` does not hide it.
fn env_split_string(words: &[String]) -> Option<String> {
    let at = words.iter().position(|word| program_name(word) == "env")?;
    let mut rest = words[at + 1..].iter();
    while let Some(word) = rest.next() {
        if word == "-S" || word == "--split-string" {
            return rest.next().cloned();
        }
        if let Some(text) = word.strip_prefix("--split-string=") {
            return Some(text.to_owned());
        }
        if let Some(text) = word.strip_prefix("-S").filter(|_| !word.starts_with("--")) {
            return Some(text.to_owned());
        }
    }
    None
}

/// Splits `command` into simple commands and words: at newlines and
/// operators outside quotes and at a substitution inside double quotes, then at blanks outside
/// quotes, with the quotes removed. An unclosed quote runs to the end.
fn quote_aware_segments(command: &str) -> Vec<Vec<String>> {
    let mut segments = Vec::new();
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote: Option<char> = None;
    // The quotes to return to when a substitution opened inside one ends.
    let mut resume: Vec<char> = Vec::new();
    let mut chars = command.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(open), c) if c == open => quote = None,
            (Some('"'), '\\') => word.extend(chars.next()),
            // A substitution inside double quotes still runs: its text is read unquoted, and
            // the quote resumes where the substitution ends.
            (Some('"'), '`') | (Some('"'), '$')
                if c == '`' || chars.clone().next() == Some('(') =>
            {
                if c == '$' {
                    chars.next();
                }
                if !word.is_empty() {
                    words.push(std::mem::take(&mut word));
                }
                segments.push(std::mem::take(&mut words));
                resume.push('"');
                quote = None;
            }
            (Some(_), c) => word.push(c),
            (None, '\'' | '"') => quote = Some(c),
            (None, '\\') => word.extend(chars.next()),
            (None, c) if c.is_whitespace() || "\n;|&()`".contains(c) => {
                if !word.is_empty() {
                    words.push(std::mem::take(&mut word));
                }
                if !c.is_whitespace() || c == '\n' {
                    segments.push(std::mem::take(&mut words));
                }
                if matches!(c, ')' | '`') {
                    quote = resume.pop();
                }
            }
            (None, c) => word.push(c),
        }
    }
    if !word.is_empty() {
        words.push(word);
    }
    segments.push(words);
    segments.retain(|words| !words.is_empty());
    segments
}

/// `command` without the bodies of its here-documents that only feed text: a quoted delimiter,
/// or a body with no command substitution. A body the shell would expand stays, and so does every
/// command line. An unclosed here-document runs to the end, as in the shell.
fn without_data_heredocs(command: &str) -> String {
    let mut kept = Vec::new();
    let mut quote = None;
    let mut lines = command.split('\n');
    while let Some(line) = lines.next() {
        kept.push(line);
        let delimiters;
        (delimiters, quote) = heredoc_delimiters(line, quote);
        for (quoted, strip_tabs, delimiter) in delimiters {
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
    }
    kept.join("\n")
}

/// The here-documents a line opens, in order: whether each delimiter is quoted, whether `<<-`
/// strips leading tabs, and the delimiter. Only shell syntax counts: a `<<` inside quotes or a
/// comment opens nothing. `quote` is the quote open where the line starts; the one open where it
/// ends is returned with the list.
fn heredoc_delimiters(
    line: &str,
    mut quote: Option<char>,
) -> (Vec<(bool, bool, String)>, Option<char>) {
    let chars: Vec<char> = line.chars().collect();
    let mut found = Vec::new();
    let mut at = 0;
    while at < chars.len() {
        let c = chars[at];
        at += 1;
        match (quote, c) {
            (Some(open), c) if c == open => quote = None,
            (Some('"'), '\\') => at += 1,
            (Some(_), _) => {}
            (None, '\\') => at += 1,
            (None, '\'' | '"') => quote = Some(c),
            (None, '#')
                if at == 1 || chars[at - 2].is_whitespace() || ";|&(".contains(chars[at - 2]) =>
            {
                break
            }
            (None, '<') if chars.get(at) == Some(&'<') => {
                at += 1;
                if chars.get(at) == Some(&'<') {
                    at += 1;
                    continue;
                }
                let strip_tabs = chars.get(at) == Some(&'-');
                if strip_tabs {
                    at += 1;
                }
                while chars.get(at).is_some_and(|c| *c == ' ' || *c == '\t') {
                    at += 1;
                }
                let start = at;
                while chars
                    .get(at)
                    .is_some_and(|c| !c.is_whitespace() && !";|&<>()".contains(*c))
                {
                    at += 1;
                }
                let word: String = chars[start..at].iter().collect();
                let quoted = word.contains(['\'', '"', '\\']);
                let delimiter: String = word
                    .chars()
                    .filter(|c| !matches!(c, '\'' | '"' | '\\'))
                    .collect();
                if !delimiter.is_empty() {
                    found.push((quoted, strip_tabs, delimiter));
                }
            }
            (None, _) => {}
        }
    }
    (found, quote)
}

/// The opener a segment runs, if it runs one. Assignments, the prefixes in
/// [`PREFIXES`] and their options (`env --`, `sudo -u name`) are passed over; after an option the
/// word that may be its value and the word after it are both read as the program.
fn opener(words: &[String]) -> Option<String> {
    let mut after_prefix = false;
    let mut after_option = false;
    let mut options_done = false;
    for word in words {
        let name = program_name(word);
        if PREFIXES.contains(&name.as_str()) {
            after_prefix = true;
            options_done = false;
            continue;
        }
        if name.contains('=') && !name.starts_with('-') {
            continue;
        }
        if after_prefix && !options_done && name == "--" {
            // End of options: the next word is the program.
            options_done = true;
            after_option = false;
            continue;
        }
        if after_prefix && !options_done && name.starts_with('-') {
            after_option = true;
            continue;
        }
        if OPENERS.contains(&name.as_str()) {
            return Some(name);
        }
        if !after_option {
            return None;
        }
        after_option = false;
    }
    None
}

fn program_name(word: &str) -> String {
    let base = word.rsplit(['/', '\\']).next().unwrap_or(word);
    let base = base.to_ascii_lowercase();
    base.strip_suffix(".exe").unwrap_or(&base).to_owned()
}

/// The addresses inside an argument, each from its scheme to the end of its word.
fn addresses(text: &str) -> Vec<String> {
    // The shell joins quoted pieces of one word, so `scheme''://` is `scheme://`.
    text.split_whitespace()
        .map(|word| word.replace(['\'', '"', '\\'], ""))
        .flat_map(|word| {
            word_addresses(&word)
                .into_iter()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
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
