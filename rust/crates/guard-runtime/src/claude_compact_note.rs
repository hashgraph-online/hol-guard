//! What a Claude Code session gets back right after its history was summed up.
//!
//! A summary can leave out what the user said earlier, and where the job in
//! progress stands. Both are still in the session's own transcript, so they
//! are read from there and handed to the same session again.
//!
//! The text belongs to the user. It goes to the hook's output only: nothing
//! here logs it, stores it or puts it in an error.

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, Read};

use serde_json::Value;

/// Claude Code cuts one hook's context at 10,000 characters.
const MESSAGES_BUDGET: usize = 8_000;
const EDITS_BUDGET: usize = 3_000;
const SHORTEST_MESSAGE: usize = 80;
const REMOVED_LINES: usize = 300;
const ADDED_LINES: usize = 600;
const TEST_COMMAND: usize = 300;
const TEST_END: usize = 700;
const READ_FILES: usize = 6;
/// One transcript line above this is skipped: it holds a pasted file or image.
const LONGEST_LINE: u64 = 8 * 1024 * 1024;

const MESSAGES_HEAD: &str = "The user's own earlier messages in this session, oldest first, \
shortened. The summary may have left out details they gave:";
const JOB_HEAD: &str = "Where the job in progress stands. These edits are already in the files, \
so there is no need to look for them again:";

struct Edit {
    path: String,
    /// `None` for a file written whole.
    old: Option<String>,
    new: String,
}

struct TestRun {
    command: String,
    output: String,
}

enum Call {
    Edit(Edit),
    Read { path: String, range: String },
    Test(String),
}

#[derive(Default)]
pub(crate) struct Session {
    messages: Vec<String>,
    said: HashSet<String>,
    calls: HashMap<String, Call>,
    edits: Vec<Edit>,
    reads: Vec<(String, Vec<String>)>,
    test: Option<TestRun>,
}

impl Session {
    pub(crate) fn read(mut transcript: impl BufRead) -> Self {
        let mut session = Self::default();
        let mut line = Vec::new();
        loop {
            line.clear();
            match transcript
                .by_ref()
                .take(LONGEST_LINE)
                .read_until(b'\n', &mut line)
            {
                Ok(0) | Err(_) => return session,
                // The rest of a longer line does not parse either.
                Ok(_) => {
                    if let Ok(row) = serde_json::from_slice::<Value>(&line) {
                        session.row(&row);
                    }
                }
            }
        }
    }

    fn row(&mut self, row: &Value) {
        if flag(row, "isSidechain") {
            return;
        }
        if let Some(text) = user_text(row) {
            self.message(&text);
            return;
        }
        let Some(blocks) = row.pointer("/message/content").and_then(Value::as_array) else {
            return;
        };
        for block in blocks {
            match text(block, "type") {
                "tool_use" => {
                    if let Some(call) = call(block) {
                        self.calls.insert(text(block, "id").to_owned(), call);
                    }
                }
                "tool_result" => self.result(block),
                _ => {}
            }
        }
    }

    /// A new message starts a new job. What it repeats is left out.
    fn message(&mut self, message: &str) {
        self.calls.clear();
        self.edits.clear();
        self.reads.clear();
        self.test = None;
        let kept: Vec<String> = sentences(message)
            .into_iter()
            .filter(|sentence| self.said.insert(sentence.clone()))
            .collect();
        if !kept.is_empty() {
            self.messages.push(kept.join(" "));
        }
    }

    fn result(&mut self, block: &Value) {
        let Some(call) = self.calls.remove(text(block, "tool_use_id")) else {
            return;
        };
        let failed = flag(block, "is_error");
        match call {
            // A failed test run is what the job has to continue from.
            Call::Test(command) => {
                self.test = Some(TestRun {
                    command,
                    output: block.get("content").map(plain).unwrap_or_default(),
                });
            }
            _ if failed => {}
            Call::Edit(edit) => self.edits.push(edit),
            Call::Read { path, range } => {
                let mut ranges = self
                    .reads
                    .iter()
                    .position(|(read, _)| *read == path)
                    .map(|at| self.reads.remove(at).1)
                    .unwrap_or_default();
                if !ranges.contains(&range) {
                    ranges.push(range);
                }
                self.reads.push((path, ranges));
            }
        }
    }

    /// The user's messages, the longest ones cut so that all of them fit.
    pub(crate) fn messages_note(&self) -> Option<String> {
        if self.messages.is_empty() {
            return None;
        }
        let sizes: Vec<usize> = self.messages.iter().map(|m| m.chars().count()).collect();
        let needed =
            |longest: usize| -> usize { sizes.iter().map(|size| (*size).min(longest) + 3).sum() };
        let (mut longest, mut above) = (SHORTEST_MESSAGE, MESSAGES_BUDGET);
        while above - longest > 1 {
            let middle = longest.midpoint(above);
            if needed(middle) <= MESSAGES_BUDGET {
                longest = middle;
            } else {
                above = middle;
            }
        }
        let mut room = MESSAGES_BUDGET;
        let mut lines = Vec::new();
        // Too many for even the shortest cut: the oldest go first.
        for message in self.messages.iter().rev() {
            let line = format!("- {}", cut_middle(message, longest));
            let size = line.chars().count() + 1;
            if size > room {
                break;
            }
            room -= size;
            lines.push(line);
        }
        lines.push(MESSAGES_HEAD.to_owned());
        lines.reverse();
        Some(lines.join("\n"))
    }

    pub(crate) fn job_note(&self) -> Option<String> {
        if self.edits.is_empty() && self.test.is_none() {
            return None;
        }
        let mut lines = vec![JOB_HEAD.to_owned()];
        let mut room = EDITS_BUDGET;
        let mut named = HashSet::new();
        for edit in self.edits.iter().rev() {
            let shown = edit.shown();
            let size = shown.chars().count();
            if size <= room {
                room -= size;
                named.insert(&edit.path);
                lines.push(shown);
            } else if named.insert(&edit.path) {
                let line = format!("- {}: edited", edit.path);
                room = room.saturating_sub(line.chars().count());
                if room > 0 {
                    lines.push(line);
                }
            }
        }
        if let Some(test) = &self.test {
            lines.push(format!(
                "Last test run: `{}`\nIt ended with:\n{}",
                cut_end(&test.command, TEST_COMMAND),
                prefixed(&cut_start(&test.output, TEST_END), "  ")
            ));
        }
        if !self.reads.is_empty() {
            let from = self.reads.len().saturating_sub(READ_FILES);
            let files: Vec<String> = self.reads[from..]
                .iter()
                .map(|(path, ranges)| {
                    let last = ranges.len().saturating_sub(READ_FILES);
                    format!("{path} ({})", ranges[last..].join(", "))
                })
                .collect();
            lines.push(format!("Already read: {}", files.join("; ")));
        }
        Some(lines.join("\n"))
    }
}

impl Edit {
    /// The changed lines, without the unchanged ones around them.
    fn shown(&self) -> String {
        let Some(old) = &self.old else {
            return format!(
                "- {}: new file, {} lines",
                self.path,
                self.new.lines().count()
            );
        };
        let old: Vec<&str> = old.lines().collect();
        let new: Vec<&str> = self.new.lines().collect();
        let same = |pairs: &mut dyn Iterator<Item = (&&str, &&str)>| {
            pairs.take_while(|(a, b)| a == b).count()
        };
        let start = same(&mut old.iter().zip(&new));
        let (old, new) = (&old[start..], &new[start..]);
        let end = same(&mut old.iter().rev().zip(new.iter().rev()));
        let side = |lines: &[&str], mark: &str, limit: usize| {
            (!lines.is_empty()).then(|| cut_end(&prefixed(&lines.join("\n"), mark), limit))
        };
        let removed = side(&old[..old.len() - end], "  - ", REMOVED_LINES);
        let added = side(&new[..new.len() - end], "  + ", ADDED_LINES);
        let parts: Vec<String> = [Some(format!("- {}:", self.path)), removed, added]
            .into_iter()
            .flatten()
            .collect();
        parts.join("\n")
    }
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or("")
}

fn flag(value: &Value, key: &str) -> bool {
    value.get(key).and_then(Value::as_bool).unwrap_or(false)
}

/// The text blocks of a message or a tool result.
fn plain(content: &Value) -> String {
    match content {
        Value::String(text) => text.clone(),
        Value::Array(blocks) => blocks
            .iter()
            .filter(|block| text(block, "type") == "text")
            .map(|block| text(block, "text"))
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

/// What the user typed, not what Claude Code or a tool wrote in their name.
fn user_text(row: &Value) -> Option<String> {
    if text(row, "type") != "user"
        || flag(row, "isMeta")
        || flag(row, "isCompactSummary")
        || row
            .get("toolUseResult")
            .is_some_and(|result| !result.is_null())
    {
        return None;
    }
    let content = row.pointer("/message/content")?;
    if content
        .as_array()
        .is_some_and(|blocks| blocks.iter().any(|b| text(b, "type") == "tool_result"))
    {
        return None;
    }
    let said = plain(content);
    let start = said.trim_start();
    (!start.is_empty() && !start.starts_with('<') && !start.starts_with("[Request")).then_some(said)
}

fn call(block: &Value) -> Option<Call> {
    let input = block.get("input")?;
    let path = || text(input, "file_path").to_owned();
    match text(block, "name") {
        "Edit" => Some(Call::Edit(Edit {
            path: path(),
            old: Some(text(input, "old_string").to_owned()),
            new: text(input, "new_string").to_owned(),
        })),
        "Write" => Some(Call::Edit(Edit {
            path: path(),
            old: None,
            new: text(input, "content").to_owned(),
        })),
        "Read" => {
            let number = |key| input.get(key).and_then(Value::as_u64).filter(|n| *n > 0);
            let first = number("offset").unwrap_or(1);
            let range = match number("limit") {
                Some(limit) => format!("{first}-{}", first.saturating_add(limit - 1)),
                None if first == 1 => "whole".to_owned(),
                None => format!("{first}-end"),
            };
            Some(Call::Read {
                path: path(),
                range,
            })
        }
        "Bash" => {
            let command = text(input, "command");
            runs_tests(command).then(|| Call::Test(command.to_owned()))
        }
        _ => None,
    }
}

fn runs_tests(command: &str) -> bool {
    let words: Vec<&str> = command
        .split(|c: char| c.is_whitespace() || ";|&()".contains(c))
        .filter(|word| !word.is_empty())
        .collect();
    words.iter().enumerate().any(|(at, word)| {
        let next = words.get(at + 1).copied().unwrap_or("");
        let tool = word.rsplit('/').next().unwrap_or(word);
        match tool {
            "pytest" | "unittest" | "vitest" | "jest" => true,
            "cargo" | "go" | "npm" | "pnpm" | "yarn" | "bun" => {
                next == "test" || (next == "run" && words.get(at + 2) == Some(&"test"))
            }
            "node" => next == "--test",
            "python" | "python3" => {
                let script = next.rsplit('/').next().unwrap_or(next);
                script.ends_with(".py") && (script.contains("test") || script.contains("check"))
            }
            _ => false,
        }
    })
}

fn sentences(message: &str) -> Vec<String> {
    let mut found = Vec::new();
    for line in message.lines() {
        let mut sentence: Vec<&str> = Vec::new();
        for word in line.split_whitespace() {
            sentence.push(word);
            if word.ends_with(['.', '!', '?']) {
                found.push(std::mem::take(&mut sentence).join(" "));
            }
        }
        if !sentence.is_empty() {
            found.push(sentence.join(" "));
        }
    }
    found
}

fn prefixed(text: &str, mark: &str) -> String {
    let lines: Vec<String> = text.lines().map(|line| format!("{mark}{line}")).collect();
    lines.join("\n")
}

fn cut_end(text: &str, limit: usize) -> String {
    if text.chars().count() <= limit {
        return text.to_owned();
    }
    let head: String = text.chars().take(limit).collect();
    format!("{} …", head.trim_end())
}

fn cut_start(text: &str, limit: usize) -> String {
    let text = text.trim();
    let size = text.chars().count();
    if size <= limit {
        return text.to_owned();
    }
    let tail: String = text.chars().skip(size - limit).collect();
    format!("… {}", tail.trim_start())
}

fn cut_middle(text: &str, limit: usize) -> String {
    let size = text.chars().count();
    if size <= limit {
        return text.to_owned();
    }
    let head = limit * 2 / 3;
    let tail = limit.saturating_sub(head + 3);
    let start: String = text.chars().take(head).collect();
    let end: String = text.chars().skip(size - tail).collect();
    format!("{} … {}", start.trim_end(), end.trim_start())
}

#[cfg(test)]
#[path = "claude_compact_note_tests.rs"]
mod tests;
