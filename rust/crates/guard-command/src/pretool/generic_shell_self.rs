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

use assignments::{scheme_from_shell, with_assignments_expanded, TooLarge};
use nested::{launches_opener, runs_interpreter, takes_text, with_nested};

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
    // `A=hol-guard-desktop; open "$A://…"` opens the link the text never spells, so the check
    // also reads the command with its own plain assignments substituted.
    match with_assignments_expanded(command, &commands) {
        Ok(readings) => {
            readings
                .texts
                .iter()
                .any(|reading| opens_in(reading, &segments(reading), &homes))
                || opens_in_a_mix(readings.commands, &commands, &homes)
        }
        // A command too large to read through cannot be shown to stay away from Guard.
        Err(TooLarge) => true,
    }
}

/// Whether one of `mixes`, each the words of a single command, opens a Guard surface itself or
/// writes down one that another of `commands` could open. The words stay as they are: a `;`
/// inside a quoted word separates nothing.
fn opens_in_a_mix(mixes: Vec<Vec<String>>, commands: &[Vec<String>], homes: &[PathBuf]) -> bool {
    // What the other commands do depends only on what the mix names, so it is read once.
    let mut others: [Option<bool>; 2] = [None; 2];
    mixes.into_iter().any(|words| {
        let text = words.join(" ");
        let named = Named::of(&text, homes);
        opens_with(named, &with_nested(vec![words]), homes)
            || (named.surface
                && *others[usize::from(named.scheme)].get_or_insert_with(|| {
                    // Their own variables were read with the whole command.
                    let named = Named {
                        words: false,
                        ..named
                    };
                    opens_with(named, commands, homes)
                }))
    })
}

/// What a text names of Guard's surfaces.
#[derive(Clone, Copy)]
struct Named {
    /// The Desktop scheme with its colon.
    scheme: bool,
    /// The words of the scheme, wherever they stand (`A=hol-guard; A+=-desktop`).
    words: bool,
    /// A colon a variable could hold, beyond those of web addresses and `${A:-b}`.
    colon: bool,
    /// Any of the surfaces.
    surface: bool,
}

impl Named {
    fn of(text: &str, homes: &[PathBuf]) -> Self {
        let plain = text.replace(['\'', '"', '\\'], "").to_ascii_lowercase();
        let scheme = plain.contains(&format!("{DESKTOP_LINK_SCHEME}:"));
        Self {
            scheme,
            words: plain.contains("hol-guard") && plain.contains("desktop"),
            colon: ["https://", "http://", ":-"]
                .iter()
                .fold(plain.clone(), |text, known| text.replace(known, ""))
                .contains(':'),
            surface: scheme || names_surface(text, homes),
        }
    }
}

/// Whether `command` holds the address of a Guard surface anywhere: code handed to an interpreter can
/// open any address it names.
fn names_surface(command: &str, homes: &[PathBuf]) -> bool {
    any_address(
        &command.replace(['(', ')', ',', ';', '[', ']'], " "),
        |address| guard_surface(address, homes),
    )
}

fn opens_in(command: &str, commands: &[Vec<String>], homes: &[PathBuf]) -> bool {
    opens_with(Named::of(command, homes), commands, homes)
}

/// [`opens_in`] for text already read.
fn opens_with(named: Named, commands: &[Vec<String>], homes: &[PathBuf]) -> bool {
    // `"$(echo x)://…"` is split where its substitution ends, and no command starts like the rest.
    let rest_of_a_link = named.words
        && commands.iter().any(|words| {
            words[0].starts_with("//") || words[0].len() > 1 && words[0].starts_with(':')
        });
    // A command that names the Desktop scheme and hands an opener a variable, or runs an
    // interpreter, cannot be told apart from one that opens the link through it, so it counts
    // as opening it.
    commands.iter().any(|words| {
        (named.surface && (runs_interpreter(words) || launches_opener(words)))
            // `for A in hol-guard-desktop; do open "$A://…"` fills in the scheme where this
            // check cannot follow, so naming its words is enough.
            || (named.words
                && opens_a_link(words)
                && ((rest_of_a_link && takes_text(words))
                    || words.iter().any(|word| scheme_from_shell(word, named.colon))))
            || opener(words).is_some_and(|program| {
                // A fetcher's request to the approval center is the approval-forgery case the
                // other checks already decide; this check covers what a fetcher could only open.
                let fetcher = FETCHERS.contains(&program.as_str());
                let mut operands = operands(&program, words);
                operands.any(|word| {
                    (named.scheme && word.contains('$'))
                        || any_address(word, |address| {
                            guard_surface(address, homes) && !(fetcher && is_guard_origin(address))
                        })
                })
            })
    })
}

/// Whether `words` runs or launches an opener that can open a Desktop link, which a fetcher cannot.
fn opens_a_link(words: &[String]) -> bool {
    launches_opener(words)
        || opener(words).is_some_and(|program| !FETCHERS.contains(&program.as_str()))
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
pub(in crate::pretool) fn segments(command: &str) -> Vec<Vec<String>> {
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
    with_nested(segments)
}

/// Splits `command` into simple commands and words: at newlines and
/// operators outside quotes and at a substitution inside double quotes, then at blanks outside
/// quotes, with the quotes removed. A `$` stays in the word a substitution was part of. An
/// unclosed quote runs to the end.
fn quote_aware_segments(command: &str) -> Vec<Vec<String>> {
    let mut segments = Vec::new();
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote: Option<char> = None;
    // The quotes to return to when a substitution opened inside one ends.
    let mut resume: Vec<char> = Vec::new();
    let mut in_backticks = false;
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
                } else {
                    in_backticks = true;
                }
                word.push('$');
                words.push(std::mem::take(&mut word));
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
                if c == '`' {
                    in_backticks = !in_backticks;
                    if in_backticks {
                        word.push('$');
                    }
                }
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

pub(super) fn program_name(word: &str) -> String {
    let base = word.rsplit(['/', '\\']).next().unwrap_or(word);
    let base = base.to_ascii_lowercase();
    base.strip_suffix(".exe").unwrap_or(&base).to_owned()
}

/// Bytes of address text one argument may have read. Addresses overlap (`a:b:c` holds two), so
/// without a limit a long word of them costs the square of its length.
const ADDRESS_BUDGET: usize = 32 * crate::MAX_COMMAND_BYTES;

/// Whether `surface` holds for an address inside `text`, each read from its scheme to the end
/// of its word. Only the schemes [`guard_surface`] knows are read, one at a time and without
/// copying. Text with more of them than [`ADDRESS_BUDGET`] counts as naming one.
fn any_address(text: &str, surface: impl Fn(&str) -> bool) -> bool {
    let mut budget = ADDRESS_BUDGET;
    text.split_whitespace().any(|word| {
        // The shell joins quoted pieces of one word, so `scheme''://` is `scheme://`.
        let word = word.replace(['\'', '"', '\\'], "");
        let mut from = 0;
        word.match_indices(':').any(|(colon, _)| {
            let start = word[from..colon]
                .rfind(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')))
                .map_or(from, |before| {
                    from + before
                        + word[from + before..]
                            .chars()
                            .next()
                            .map_or(1, char::len_utf8)
                });
            from = colon + 1;
            if !SURFACE_SCHEMES
                .iter()
                .any(|scheme| word[start..colon].eq_ignore_ascii_case(scheme))
            {
                return false;
            }
            let address = authority(&word[start..], colon - start);
            match budget.checked_sub(address.len()) {
                Some(left) => budget = left,
                None => return true,
            }
            surface(address)
        })
    })
}

/// The schemes [`guard_surface`] tells apart; an address with any other is not Guard's.
const SURFACE_SCHEMES: &[&str] = &[DESKTOP_LINK_SCHEME, "file", "http", "https", "ws", "wss"];

/// `address` up to the end of its host and port, which is all that decides a web address. A
/// `file:` address is kept whole, for its path.
fn authority(address: &str, colon: usize) -> &str {
    if address[..colon].eq_ignore_ascii_case("file") {
        return address;
    }
    let rest = &address[colon + 1..];
    let host = rest.trim_start_matches(['/', '\\']);
    let end = host.find(['/', '\\', '?', '#']).unwrap_or(host.len());
    &address[..address.len() - host.len() + end]
}

fn guard_surface(address: &str, homes: &[PathBuf]) -> bool {
    let scheme = address.split(':').next().unwrap_or_default();
    if scheme.eq_ignore_ascii_case(DESKTOP_LINK_SCHEME) {
        return true;
    }
    if scheme.eq_ignore_ascii_case("file") {
        return file_in_guard_home(address, homes);
    }
    is_guard_origin(address)
}

/// Whether a `file:` address names a path in the Guard home, as written or resolved.
fn file_in_guard_home(address: &str, homes: &[PathBuf]) -> bool {
    let Some(path) = url::Url::parse(address)
        .ok()
        .and_then(|url| crate::runtime_read_paths::file_url_path(&url))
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
