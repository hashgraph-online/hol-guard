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

#[path = "generic_shell_heredoc.rs"]
mod heredoc;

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
    let command = heredoc::without_data_heredocs(command);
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
    // `env -S 'open …'`, `eval 'open …'` and `sh -c 'open …'` run their text as a command,
    // and that text may nest another one.
    let mut pending: Vec<Vec<String>> = segments.clone();
    for _ in 0..NESTING_DEPTH {
        let nested: Vec<Vec<String>> = pending
            .iter()
            .filter_map(|words| nested_command(words))
            .flat_map(|text| quote_aware_segments(&text))
            .collect();
        if nested.is_empty() {
            break;
        }
        segments.extend(nested.iter().cloned());
        pending = nested;
    }
    segments
}

/// How many commands inside commands are read.
const NESTING_DEPTH: usize = 4;

/// The shells whose `-c` runs the text that follows as a command.
const SHELLS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh"];

/// The text `words` runs as a command of its own, if any: the string of `env -S`
/// (`--split-string`), the words after `eval`, or the text after a shell's `-c`. The program is
/// found after assignments, [`PREFIXES`] and their options, and an `env` that runs another
/// prefix or program is followed into it. A program that only reads its words, such as
/// `printf`, runs nothing.
fn nested_command(words: &[String]) -> Option<String> {
    let mut words = words.iter();
    let mut after_option = false;
    while let Some(word) = words.next() {
        let name = program_name(word);
        if name == "eval" {
            let text: Vec<&str> = words.map(String::as_str).collect();
            return (!text.is_empty()).then(|| text.join(" "));
        }
        if SHELLS.contains(&name.as_str()) {
            return shell_command_text(words);
        }
        if name == "env" {
            match env_options(&mut words) {
                EnvOptions::Split(text) => return Some(text),
                EnvOptions::Program(program) => {
                    let rest: Vec<String> =
                        std::iter::once(program).chain(words.cloned()).collect();
                    return nested_command(&rest);
                }
                EnvOptions::End => return None,
            }
        }
        let passed = PREFIXES.contains(&name.as_str())
            || word.starts_with('-')
            || is_assignment(word)
            || std::mem::take(&mut after_option);
        if !passed {
            return None;
        }
        after_option = word.starts_with('-');
    }
    None
}

/// What `env` does after its own options.
enum EnvOptions {
    /// `-S` hands it this string to run.
    Split(String),
    /// It runs this program with the words that follow.
    Program(String),
    /// Nothing runs.
    End,
}

/// Reads `env`'s options from `words`, leaving the words after the program in it.
fn env_options<'a>(words: &mut impl Iterator<Item = &'a String>) -> EnvOptions {
    while let Some(word) = words.next() {
        if word == "-S" || word == "--split-string" {
            return words
                .next()
                .cloned()
                .map_or(EnvOptions::End, EnvOptions::Split);
        }
        if let Some(text) = word.strip_prefix("--split-string=") {
            return EnvOptions::Split(text.to_owned());
        }
        if let Some(text) = word.strip_prefix("-S").filter(|_| !word.starts_with("--")) {
            return EnvOptions::Split(text.to_owned());
        }
        if word == "--" {
            return words
                .next()
                .cloned()
                .map_or(EnvOptions::End, EnvOptions::Program);
        }
        if ENV_VALUE_OPTIONS.contains(&word.as_str()) {
            words.next();
        } else if !(word.starts_with('-') || is_assignment(word)) {
            return EnvOptions::Program(word.clone());
        }
    }
    EnvOptions::End
}

/// The text a shell runs from the words after its name: the first operand when `-c` is among
/// its options (`-c`, `-lc`), and nothing when it runs a script file.
fn shell_command_text<'a>(words: impl Iterator<Item = &'a String>) -> Option<String> {
    let mut runs_text = false;
    let mut words = words;
    while let Some(word) = words.next() {
        if word == "--" {
            break;
        }
        if word == "-o" || word == "+o" {
            words.next();
        } else if let Some(flags) = word.strip_prefix('-').filter(|_| !word.starts_with("--")) {
            runs_text |= flags.contains('c');
        } else if !word.starts_with("--") && !word.starts_with('+') {
            return runs_text.then(|| word.clone());
        }
    }
    words.next().filter(|_| runs_text).cloned()
}

/// The `env` options whose value is the next word.
const ENV_VALUE_OPTIONS: &[&str] = &["-u", "--unset", "-C", "--chdir"];

/// Whether `word` is a `NAME=value` assignment.
fn is_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty()
            && name.chars().all(|c| c == '_' || c.is_ascii_alphanumeric())
            && !name.starts_with(|c: char| c.is_ascii_digit())
    })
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
            // A comment runs to the end of its line and runs nothing.
            (None, '#') if word.is_empty() => {
                if chars.by_ref().any(|c| c == '\n') {
                    if !words.is_empty() {
                        segments.push(std::mem::take(&mut words));
                    }
                }
            }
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
