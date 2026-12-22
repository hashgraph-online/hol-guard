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

#[path = "generic_shell_self_assignments.rs"]
mod assignments;
#[path = "generic_shell_heredoc.rs"]
mod heredoc;
#[path = "generic_shell_nested.rs"]
mod nested;

use assignments::with_assignments_expanded;
use nested::{is_assignment, nested_command, runs_interpreter, NESTING_DEPTH};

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
pub(super) const PREFIXES: &[&str] = &["command", "env", "exec", "nohup", "sudo", "time"];

/// Whether `command` opens or fetches one of Guard's own surfaces.
pub(super) fn opens_guard_surface(command: &str) -> bool {
    let homes = guard_homes();
    let commands = segments(command);
    if opens_in(command, &commands, &homes) {
        return true;
    }
    if !command.contains('$') || !command.contains('=') {
        return false;
    }
    let inputs = projection_inputs(&commands);
    match with_assignments_expanded(command, &commands, &inputs) {
        Ok(Some(expanded)) => opens_in(&expanded, &segments(&expanded), &homes),
        Ok(None) => false,
        // A partial projection cannot establish that the shell stays away from Guard.
        Err(()) => true,
    }
}

/// An opener can use a projected executable or destination. A known inline interpreter can
/// use projected code or arguments. A command that only receives ordinary data does not make
/// the Guard-surface screen responsible for all shell expansions in the surrounding script.
fn projection_inputs(commands: &[Vec<String>]) -> Vec<&str> {
    let mut inputs = Vec::new();
    let mut reads_input = false;
    for words in commands {
        let start = words.iter().take_while(|word| is_assignment(word)).count();
        let execution = &words[start..];
        let Some(program) = execution.first() else {
            continue;
        };
        let name = program_name(program);
        let first_program = execution
            .iter()
            .enumerate()
            .find(|(_, word)| {
                !PREFIXES.contains(&program_name(word).as_str()) && !is_assignment(word)
            })
            .map(|(index, word)| (index, program_name(word)));
        let launched = first_program
            .as_ref()
            .is_some_and(|(_, name)| LAUNCHERS.contains(&name.as_str()));
        reads_input |= first_program.as_ref().is_some_and(|(index, name)| {
            matches!(name.as_str(), "xargs" | "parallel")
                && execution[index + 1..].iter().any(|word| {
                    OPENERS.contains(&program_name(word).as_str()) || word.starts_with('$')
                })
        });
        if let Some(opener) = opener(execution) {
            inputs.extend(operands(&opener, execution).map(String::as_str));
        } else if program.contains('$')
            || PREFIXES.contains(&name.as_str())
            || launched
            || runs_interpreter(execution)
            || nested_command(execution).is_some()
        {
            inputs.extend(
                execution
                    .iter()
                    .filter(|word| !is_assignment(word))
                    .map(String::as_str),
            );
        }
    }
    if reads_input {
        // A pipeline producer can put an expanded destination in the launcher’s stdin.
        inputs.extend(commands.iter().flat_map(|words| {
            words
                .iter()
                .skip_while(|word| is_assignment(word))
                .map(String::as_str)
        }));
    }
    inputs
}

fn opens_in(command: &str, commands: &[Vec<String>], homes: &[PathBuf]) -> bool {
    // A command that names the Desktop scheme and hands an opener a variable, or runs an
    // interpreter, cannot be told apart from one that opens the link through it, so it counts
    // as opening it.
    let names_scheme = command
        .replace(['\'', '"', '\\'], "")
        .to_ascii_lowercase()
        .contains(&format!("{DESKTOP_LINK_SCHEME}:"));
    // Code handed to an interpreter can open any address it names.
    let names_surface = names_scheme
        || names_guard_address(&command.replace(['(', ')', ',', ';', '[', ']'], " "), homes);
    commands.iter().any(|words| {
        (names_surface && (runs_interpreter(words) || launches_opener(words, homes)))
            || opener(words).is_some_and(|program| {
                let mut operands = operands(&program, words);
                operands.any(|word| {
                    (names_scheme && word.contains('$')) || names_guard_address(word, homes)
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
            .flat_map(|text| quote_aware_segments(&heredoc::without_data_heredocs(&text)))
            .collect();
        if nested.is_empty() {
            break;
        }
        segments.extend(nested.iter().cloned());
        pending = nested;
    }
    segments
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
                if chars.by_ref().any(|c| c == '\n') && !words.is_empty() {
                    segments.push(std::mem::take(&mut words));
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

/// Programs that run another program named among their arguments (`xargs open`,
/// `find . -exec open {} +`, `timeout 5 open …`).
const LAUNCHERS: &[&str] = &[
    "busybox",
    "chronic",
    "doas",
    "find",
    "flock",
    "ionice",
    "nice",
    "parallel",
    "setsid",
    "stdbuf",
    "taskpolicy",
    "timeout",
    "watch",
    "xargs",
];

/// Whether a segment hands an opener or fetcher to a launcher. Fetcher
/// arguments retain the direct operand screen, so a body mentioning a Guard
/// address is not confused with a request to it. Input-driven launchers and
/// dynamic address operands stay conservative when the command names a surface.
fn launches_opener(words: &[String], homes: &[PathBuf]) -> bool {
    let mut names = words
        .iter()
        .enumerate()
        .map(|(index, word)| (index, program_name(word)));
    let Some((_, first)) =
        names.find(|(_, name)| !PREFIXES.contains(&name.as_str()) && !name.contains('='))
    else {
        return false;
    };
    if !LAUNCHERS.contains(&first.as_str()) {
        return false;
    }
    names.any(|(index, name)| {
        if !OPENERS.contains(&name.as_str()) {
            return false;
        }
        if !FETCHERS.contains(&name.as_str()) || matches!(first.as_str(), "xargs" | "parallel") {
            return true;
        }
        operands(&name, &words[index..]).any(|word| {
            word.contains('$') || word.contains("{}") || names_guard_address(word, homes)
        })
    })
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

pub(super) fn program_name(word: &str) -> String {
    let base = word.rsplit(['/', '\\']).next().unwrap_or(word);
    let base = base.to_ascii_lowercase();
    base.strip_suffix(".exe").unwrap_or(&base).to_owned()
}

/// Inspect one candidate at a time; collecting overlapping suffixes could allocate a
/// quadratic number of bytes before the first address is checked.
fn names_guard_address(text: &str, homes: &[PathBuf]) -> bool {
    text.split_whitespace().any(|word| {
        let normalized;
        let word = if word.contains(['\'', '"', '\\']) {
            normalized = word.replace(['\'', '"', '\\'], "");
            normalized.as_str()
        } else {
            word
        };
        word.match_indices(':').any(|(colon, _)| {
            let start = word[..colon]
                .char_indices()
                .rfind(|(_, c)| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')))
                .map_or(0, |(before, c)| before + c.len_utf8());
            let scheme = &word[start..colon];
            if scheme.eq_ignore_ascii_case(DESKTOP_LINK_SCHEME) {
                return true;
            }
            if scheme.eq_ignore_ascii_case("file") {
                return file_in_guard_home(&word[start..], homes);
            }
            ["http", "https", "ws", "wss"]
                .iter()
                .any(|known| scheme.eq_ignore_ascii_case(known))
                && is_guard_origin(&word[start..])
        })
    })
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
