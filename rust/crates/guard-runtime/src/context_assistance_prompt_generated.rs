//! Turns the app writes itself, not the person or agent at the keyboard.
//!
//! Claude Code sends some of its own messages through the prompt hook: a
//! background task finishing, a stop hook's feedback, a goal check-in, a
//! reminder block, and the summary that continues a compacted session. None
//! of them asks for code. In real sessions the agent opened a file from a note
//! on these turns about once in a hundred, and every note stays in the
//! conversation, sent again with each later request. CIGAR leaves them alone.
//!
//! Two more kinds read like a person's turn but are not one. A command run in
//! Claude Code's shell mode (`!`) comes back as its input and output, and no
//! model reads that turn, so a note on it is only paid for later. A CI
//! watcher's event wraps GitHub text other people wrote in the watcher's own
//! fixed wording, so a note on it was ranked on that wording.
//!
//! A `/loop` run wakes the agent on a timer with the loop's own instructions
//! ("# Autonomous loop tick", "# Autonomous loop check"), sometimes after a
//! one-line count of earlier quiet wakeups. Ranked on those instructions, a
//! note matched whatever workspace file shared their wording.

/// How each of those messages starts.
const OPENINGS: [&str; 9] = [
    "<task-notification>",
    "<system-reminder>",
    "Stop hook feedback:",
    "Goal check-in:",
    "This session is being continued from a previous conversation",
    "<bash-input>",
    "<bash-stdout>",
    "<bash-stderr>",
    "<ci-monitor-event>",
];

/// The headings a `/loop` wakeup opens with, alone on their line or followed
/// by a parenthesised mode such as `(dynamic pacing)`.
const LOOP_HEADINGS: [&str; 2] = ["# Autonomous loop tick", "# Autonomous loop check"];

/// Whether the app, not a person or agent, wrote this prompt.
pub(crate) fn by_app(prompt: &str) -> bool {
    let start = without_wakeup_count(prompt.trim_start()).trim_start();
    OPENINGS.iter().any(|opening| start.starts_with(opening)) || loop_heading(start)
}

/// Whether the first line of `prompt` is a `/loop` heading.
fn loop_heading(prompt: &str) -> bool {
    let first = prompt.lines().next().unwrap_or("").trim_end();
    LOOP_HEADINGS.iter().any(|heading| {
        first
            .strip_prefix(heading)
            .is_some_and(|rest| rest.is_empty() || (rest.starts_with(" (") && rest.ends_with(')')))
    })
}

/// `prompt` after the `[N prior /loop wakeup(s) ...]` line the loop writes
/// above its instructions once earlier wakeups found nothing to do.
fn without_wakeup_count(prompt: &str) -> &str {
    let (first, rest) = prompt.split_once('\n').unwrap_or((prompt, ""));
    let count = first
        .trim_end()
        .strip_prefix('[')
        .and_then(|line| line.strip_suffix(']'))
        .and_then(|line| line.split_once(' '))
        .filter(|(number, _)| !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()))
        .is_some_and(|(_, words)| words.starts_with("prior /loop wakeup"));
    if count {
        rest
    } else {
        prompt
    }
}

#[cfg(test)]
#[path = "context_assistance_prompt_generated_tests.rs"]
mod tests;
