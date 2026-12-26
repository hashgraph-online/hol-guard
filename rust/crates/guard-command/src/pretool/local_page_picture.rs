//! `playwright screenshot` or `playwright pdf` of one page on this machine.
//!
//! `npx playwright screenshot http://localhost:4173/ shots/home.png` is how a
//! session looks at what its dev server renders. The browser automation rule
//! asks about every such launch, because the same command also opens a public
//! page, a page in a file, or a browser with saved sign-ins. This proof names
//! the one shape that does none of that, and the rule then leaves it to the
//! judgment any other local tool gets.
//!
//! It holds only for the whole command, started through `npx`, `bunx`,
//! `pnpm exec` or the binary the project installed. Every word has to be on a
//! short list, the one address has to be a loopback `http` or `https` page,
//! and the one file has to be a picture or a PDF in the workspace or in a
//! private temporary folder, where a plain write may put it too. A value the
//! shell could turn into other words is refused. Options that load or save a sign-in, record traffic, pick a proxy or
//! use a real browser profile are not on the list, so they keep the review.

use crate::CanonicalCommandV1;

const LAUNCHER: &str = "node_modules/.bin/playwright";

/// Switches without a value.
const SWITCHES: &[&str] = &["--full-page", "--ignore-https-errors"];

/// Options with one value that only change how the page is drawn or how long
/// the browser waits for it.
const DRAWING_OPTIONS: &[&str] = &[
    "-b",
    "--browser",
    "--color-scheme",
    "--device",
    "--lang",
    "--paper-format",
    "--timeout",
    "--timezone",
    "--viewport-size",
    "--wait-for-selector",
    "--wait-for-timeout",
];

/// Whether `command` is exactly one picture or PDF of one page on this
/// machine, saved where a plain write may save it.
pub(crate) fn exact_local_page_picture(
    command: &CanonicalCommandV1,
    context: super::PathContext<'_>,
) -> bool {
    let [segment] = command.segments.as_slice() else {
        return false;
    };
    if command.confidence != "exact"
        || command.path_overridden
        || !command.wrapper_chain.is_empty()
        || !segment.environment_names.is_empty()
        || segment.text.contains(['<', '>', '$', '`'])
    {
        return false;
    }
    segment
        .executable
        .as_deref()
        .and_then(|executable| playwright_words(executable, &segment.arguments, context))
        .is_some_and(|words| one_local_picture(words, &segment.text, context))
}

/// The words after `playwright`, when the launch runs the project's own
/// installed copy and fetches nothing.
fn playwright_words<'a>(
    executable: &str,
    arguments: &'a [String],
    context: super::PathContext<'_>,
) -> Option<&'a [String]> {
    let words = match (executable, arguments) {
        ("npx" | "bunx", [flag, tool, words @ ..])
            if flag == "--no-install" && tool == "playwright" =>
        {
            words
        }
        ("npx" | "bunx", [tool, words @ ..]) if tool == "playwright" => words,
        ("pnpm", [exec, tool, words @ ..]) if exec == "exec" && tool == "playwright" => words,
        (path, words) if path.strip_prefix("./").unwrap_or(path) == LAUNCHER => words,
        _ => return None,
    };
    context
        .cwd
        .is_some_and(|cwd| std::path::Path::new(cwd).join(LAUNCHER).is_file())
        .then_some(words)
}

fn one_local_picture(words: &[String], text: &str, context: super::PathContext<'_>) -> bool {
    local_picture_file(words, text)
        .is_some_and(|file| super::headless_browser_captures::output_target(file, context))
}

/// The file `playwright` writes, when `words` ask for one picture or PDF of
/// one page on this machine. Where the file lands is the caller's question.
/// `text` is the command as written, or empty when the caller does not have it.
pub(crate) fn local_picture_file<'a>(words: &'a [String], text: &str) -> Option<&'a str> {
    let [verb, rest @ ..] = words else {
        return None;
    };
    let extensions = match verb.as_str() {
        "screenshot" => &[".png", ".jpg", ".jpeg"][..],
        "pdf" => &[".pdf"][..],
        _ => return None,
    };
    let mut operands = Vec::new();
    let mut words = rest.iter().map(String::as_str);
    while let Some(word) = words.next() {
        if SWITCHES.contains(&word) {
            continue;
        }
        if !word.starts_with('-') {
            operands.push(word);
            continue;
        }
        let value = match word.split_once('=') {
            Some((option, value)) if DRAWING_OPTIONS.contains(&option) => Some(value),
            None if DRAWING_OPTIONS.contains(&word) => words.next(),
            _ => return None,
        };
        if value.is_none_or(|value| {
            value.is_empty()
                || value.starts_with('-')
                || (value.contains(['*', '?', '[', '{']) && !is_quoted(value, text))
        }) {
            return None;
        }
    }
    let [address, file] = operands.as_slice() else {
        return None;
    };
    (super::headless_browser_reads::loopback_address(address)
        && super::headless_browser_captures::named_like(file, extensions))
    .then_some(*file)
}

/// Whether each place `text` holds `value` is a whole word, or a whole value after `=`, in one pair
/// of quotes. The shell then passes it on as it is, and does not fill in file names.
fn is_quoted(value: &str, text: &str) -> bool {
    let mut places = text.match_indices(value).peekable();
    places.peek().is_some()
        && places.all(|(at, _)| {
            let mut before = text[..at].chars().rev();
            let mut after = text[at + value.len()..].chars();
            let quote = before.next();
            matches!(quote, Some('\'' | '"'))
                && after.next() == quote
                && before
                    .next()
                    .is_some_and(|mark| mark == '=' || mark.is_whitespace())
                && after.next().is_none_or(char::is_whitespace)
        })
}

#[cfg(test)]
#[path = "local_page_picture_tests.rs"]
mod tests;
