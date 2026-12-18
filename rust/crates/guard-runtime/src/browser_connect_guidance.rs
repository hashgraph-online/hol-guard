//! What an agent is told when the person asks for browser work and no
//! browser driver is connected to their AI tool.
//!
//! Without this, an agent missing its browser tools tells the person to add
//! an MCP server by hand. The prompt hook instead hands the agent the signed
//! link to Guard's connect page, where the person reviews the exact settings
//! change and confirms it once (`browser_driver_connect.rs`).

use std::path::Path;

use crate::browser_driver_connect::{self as connect, Environment, DRIVERS};

/// Words that name a browser driver on their own.
const DRIVER_WORDS: [&str; 6] = [
    "playwright",
    "puppeteer",
    "chrome devtools",
    "chrome-devtools",
    "devtools mcp",
    "browser mcp",
];
/// Browser work, or setting up browser tools, when the same sentence also
/// says "browser". Each entry is whole words; a single word also matches its
/// longer forms ("click" matches "clicking"), except where `EXACT_TASKS`
/// lists it.
const BROWSER_TASKS: [&[&str]; 15] = [
    &["automate"],
    &["navigate"],
    &["click"],
    &["screenshot"],
    &["open"],
    &["test"],
    &["e2e"],
    &["scrape"],
    &["log", "in"],
    &["fill"],
    &["set", "up"],
    &["setup"],
    &["connect"],
    &["install"],
    &["enable"],
];
/// Task words that match only as written: "open" must not match "openssl",
/// "test" must not match "tests" in a description of a unit-test change.
const EXACT_TASKS: [&str; 2] = ["open", "test"];

/// Whether the prompt asks for work that needs browser tools.
///
/// A driver name anywhere is enough. Otherwise "browser" and a browser task
/// must share a sentence, so a bug report that mentions how browsers read a
/// URL in one sentence and "an open redirect" in the next is not browser work.
pub(crate) fn asks_for_browser(prompt: &str) -> bool {
    let prompt = prompt.to_ascii_lowercase();
    DRIVER_WORDS.iter().any(|word| prompt.contains(word))
        || sentences(&prompt).any(sentence_asks_for_browser)
}

/// Sentences, split where a line ends or `!`, `?` or `;` falls, and at a `.`
/// followed by whitespace, so `example.com` and `v1.2` stay in one sentence.
fn sentences(text: &str) -> impl Iterator<Item = &str> {
    let mut chars = text.char_indices().peekable();
    let mut start = 0;
    std::iter::from_fn(move || {
        while let Some((at, c)) = chars.next() {
            let ends = match c {
                '!' | '?' | ';' | '\n' => true,
                '.' => chars.peek().is_some_and(|(_, next)| next.is_whitespace()),
                _ => false,
            };
            if ends {
                let sentence = &text[start..at];
                start = at + c.len_utf8();
                return Some(sentence);
            }
        }
        (start <= text.len()).then(|| {
            let sentence = &text[start..];
            start = text.len() + 1;
            sentence
        })
    })
}

fn sentence_asks_for_browser(sentence: &str) -> bool {
    // `-` and `_` join a compound into one word, so `browser-note` or
    // `browser_connect` (names of things) do not count as "browser". Edge
    // `-`/`_` are trimmed, so Markdown `_browser_` still reads as the word.
    let words: Vec<&str> = sentence
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
        .map(|word| word.trim_matches(['-', '_']))
        .filter(|word| !word.is_empty())
        .collect();
    // A headless browser runs from its own command line, so a sentence
    // asking for one needs no driver, unless it asks to connect one or to set
    // up, install or enable a driver or extension it does not do without.
    let headless_run = words.contains(&"headless") && !asks_to_attach_tools(&words);
    words
        .iter()
        .any(|word| matches!(*word, "browser" | "browsers"))
        && !headless_run
        && BROWSER_TASKS
            .iter()
            .any(|task| (0..words.len()).any(|at| task_at(&words[at..], task)))
}

/// Whether `words` ask to connect browser tools, or to set up, install or
/// enable a driver or an extension. `connectivity` is no connection, and a
/// driver named only to say the work goes "without a driver" is not asked for.
fn asks_to_attach_tools(words: &[&str]) -> bool {
    let connect = words
        .iter()
        .any(|word| matches!(*word, "connect" | "connects" | "connecting" | "connected"));
    let set_up = words.windows(2).any(|pair| pair == ["set", "up"])
        || words.iter().any(|word| {
            matches!(
                *word,
                "setup" | "install" | "installs" | "installing" | "enable" | "enables" | "enabling"
            )
        });
    let tool = words.iter().enumerate().any(|(at, word)| {
        matches!(*word, "driver" | "drivers" | "extension" | "extensions")
            && !words[at.saturating_sub(3)..at]
                .iter()
                .any(|before| matches!(*before, "without" | "no"))
    });
    connect || (set_up && tool)
}

fn task_at(words: &[&str], task: &[&str]) -> bool {
    match task {
        [single] if !EXACT_TASKS.contains(single) => {
            words.first().is_some_and(|word| word.starts_with(single))
        }
        _ => words.len() >= task.len() && words.iter().zip(task).all(|(word, part)| word == part),
    }
}

/// The note for the agent, or `None` when the prompt is not browser work,
/// the AI tool is not one Guard connects, or a driver is already connected.
pub(crate) fn note(harness: &str, prompt: &str, guard_home: &Path) -> Option<String> {
    connect::harness_label(harness)?;
    if !asks_for_browser(prompt) {
        return None;
    }
    let environment = Environment::current()?;
    note_for(harness, &environment, &|driver| {
        connect::locator_connect_link(guard_home, driver, harness)
    })
}

pub(crate) fn note_for(
    harness: &str,
    environment: &Environment,
    link: &dyn Fn(&connect::Driver) -> Option<String>,
) -> Option<String> {
    let label = connect::harness_label(harness)?;
    let mut offers = Vec::new();
    for driver in &DRIVERS {
        let plan = connect::plan(driver.id, harness, environment).ok()?;
        if plan.server.action == "already_connected" {
            return None;
        }
        if plan.writes() {
            offers.push((driver, link(driver)));
        }
    }
    let (first, _) = offers.first()?;
    let mut text = format!(
        "HOL Guard: no browser driver is connected to {label}. If this task needs browser \
         tools, do not tell the user to edit MCP settings by hand. Give them a HOL Guard \
         link to review the change and connect the driver with one confirmation:"
    );
    for (driver, url) in &offers {
        let target = url.clone().unwrap_or_else(|| {
            format!(
                "run `hol-guard browser connect {} --harness {harness}` and pass on the link it prints",
                driver.server
            )
        });
        text.push_str(&format!("\n- {}: {target}", driver.label));
    }
    text.push_str(&format!(
        "\nRecommend {} unless the user asks for another. {}",
        first.label,
        connect::restart_note(harness)
    ));
    Some(text)
}

#[cfg(test)]
#[path = "browser_connect_guidance_tests.rs"]
mod tests;
