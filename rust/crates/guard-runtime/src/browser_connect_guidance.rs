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
/// Browser work, or setting up browser tools, when the prompt also says "browser".
const BROWSER_TASKS: [&str; 15] = [
    "automate",
    "navigate",
    "click",
    "screenshot",
    "open ",
    "test ",
    "e2e",
    "scrape",
    "log in",
    "fill",
    "set up",
    "setup",
    "connect",
    "install",
    "enable",
];

/// Whether the prompt asks for work that needs browser tools.
pub(crate) fn asks_for_browser(prompt: &str) -> bool {
    let prompt = prompt.to_ascii_lowercase();
    DRIVER_WORDS.iter().any(|word| prompt.contains(word))
        || (prompt.contains("browser") && BROWSER_TASKS.iter().any(|task| prompt.contains(task)))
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
        connect::connect_link(guard_home, driver, harness)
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
