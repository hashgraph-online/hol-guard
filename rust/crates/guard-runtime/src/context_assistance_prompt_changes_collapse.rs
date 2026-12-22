//! A rename across many files makes the session's diff too long to show,
//! and a note without it sent agents reviewing the session to run `git diff`
//! file by file: after one rename, review steps took half again as many tool
//! calls as with the diff in the note. Most of such a diff is hunks whose
//! changed lines differ only in that one name. Those hunks are left out and
//! named in one line, so the rest of the diff, the part worth reading, fits.
//! A hunk changing anything else stays whole.
use super::super::{clean, shown_files};
use super::{Whole, MAX_WHOLE_DIFF};
use std::collections::BTreeMap;

/// The fewest hunks one rename must account for before they are left out.
const MIN_RENAMED_HUNKS: usize = 3;
/// The most files the line about the left-out hunks names.
const MAX_NAMED: usize = 6;

/// What `git diff -U1` printed for `command`, when it is small once any
/// hunks that only rename one name are left out, every file it changes is
/// one Guard's read accepted, and what is shown holds no secret.
pub(super) fn small(
    diff: String,
    texts: &[(String, String)],
    command: String,
    rest: Option<String>,
) -> Option<Whole> {
    if diff.is_empty() || !shown_files(&diff, texts) {
        return None;
    }
    let (diff, left, named_all) = if size(&diff) > MAX_WHOLE_DIFF {
        let (kept, left, named_all) = without_renames(&diff)?;
        (kept, Some(left), named_all)
    } else {
        (diff, None, true)
    };
    let screened = format!("{diff}\n{}", left.as_deref().unwrap_or(""));
    if size(&diff) > MAX_WHOLE_DIFF || !clean(&screened) {
        return None;
    }
    Some(Whole {
        command,
        diff,
        rest,
        left,
        named_all,
        everything: false,
    })
}

impl Whole {
    /// What the summary of the diff says it leaves out.
    pub(super) fn except(&self) -> &str {
        if self.left.is_some() {
            ", except lines whose only change is one word replaced by another"
        } else {
            ""
        }
    }

    /// The diff as the note ends with it.
    pub(super) fn shown(&self) -> String {
        let left = (self.left.as_ref()).map_or(String::new(), |left| format!("\n{left}"));
        let block = if self.diff.is_empty() {
            String::new()
        } else {
            format!("\n{}", diff_block(&self.diff))
        };
        format!("\n\n`{}` prints:{left}{block}", self.command)
    }
}

/// `diff` as a block whose fence is longer than any run of backticks in it,
/// so a changed file cannot close it.
pub(super) fn diff_block(diff: &str) -> String {
    let fence = super::super::super::excerpts::fence_for(diff);
    format!("{fence}diff\n{diff}\n{fence}")
}

/// How long `diff` is in its block, over the usual three-backtick fence.
fn size(diff: &str) -> usize {
    let fence = super::super::super::excerpts::fence_for(diff);
    diff.len() + 2 * fence.len().saturating_sub(3)
}

/// `diff` without the hunks whose changed lines differ only in one renamed
/// name, a line naming that rename and the files those hunks were in, and
/// whether that line names every one of them. A file header that records
/// more than the file's name, such as a mode change, stays. Nothing when no
/// one rename accounts for enough hunks.
fn without_renames(diff: &str) -> Option<(String, String, bool)> {
    let files = split(diff);
    let mut counts: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    for (_, hunks) in &files {
        for pair in hunks.iter().filter_map(|hunk| renamed(hunk)) {
            *counts.entry(pair).or_insert(0) += 1;
        }
    }
    // On a tie, the last pair in name order.
    let (pair, count) = counts.into_iter().max_by_key(|(_, count)| *count)?;
    if count < MIN_RENAMED_HUNKS {
        return None;
    }
    let mut kept = String::new();
    let mut named: Vec<&str> = Vec::new();
    let mut lines = 0;
    for (header, hunks) in &files {
        let (left, shown): (Vec<&&str>, Vec<&&str>) =
            (hunks.iter()).partition(|hunk| renamed(hunk) == Some(pair));
        lines += left
            .iter()
            .map(|hunk| changed(hunk).count() / 2)
            .sum::<usize>();
        if !left.is_empty() {
            named.push(path(header));
        }
        if !shown.is_empty() || more_than_names(header) {
            kept.push_str(header);
            shown.iter().for_each(|hunk| kept.push_str(hunk));
        }
    }
    let more = named.len().saturating_sub(MAX_NAMED);
    let mut files = named[..named.len().min(MAX_NAMED)].join(", ");
    if more > 0 {
        files.push_str(&format!(" and {more} more"));
    }
    let (old, new) = pair;
    let left = format!(
        "(left out: {lines} changed lines whose only change is the word `{old}` replaced by `{new}`, in {files})"
    );
    Some((kept.trim_end_matches('\n').to_owned(), left, more == 0))
}

/// Each file's header and its hunks, every part but the last ending in its
/// newline. A header or hunk line cannot start a changed or context line.
fn split(diff: &str) -> Vec<(&str, Vec<&str>)> {
    let mut marks: Vec<usize> = Vec::new();
    let mut at = 0;
    for line in diff.split_inclusive('\n') {
        if line.starts_with("diff --git ") || line.starts_with("@@ ") {
            marks.push(at);
        }
        at += line.len();
    }
    marks.push(diff.len());
    let mut files: Vec<(&str, Vec<&str>)> = Vec::new();
    for pair in marks.windows(2) {
        let part = &diff[pair[0]..pair[1]];
        if part.starts_with("diff --git ") {
            files.push((part, Vec::new()));
        } else if let Some((_, hunks)) = files.last_mut() {
            hunks.push(part);
        }
    }
    files
}

/// Whether a file header has a line besides the four every changed file
/// has: a mode change, a new or deleted file, a copy or a move.
fn more_than_names(header: &str) -> bool {
    let usual = ["diff --git ", "index ", "--- ", "+++ "];
    (header.lines()).any(|line| !usual.iter().any(|start| line.starts_with(start)))
}

/// The path a file header names after `b/`.
fn path(header: &str) -> &str {
    let first = header.lines().next().unwrap_or("");
    first.rsplit_once(" b/").map_or(first, |(_, path)| path)
}

/// The removed and added lines of a hunk, without their marks.
fn changed(hunk: &str) -> impl Iterator<Item = &str> {
    (hunk.lines().skip(1)).filter(|line| line.starts_with('-') || line.starts_with('+'))
}

/// The one name, old and new, that every run of removed lines in `hunk`
/// changes into the run of added lines after it, line for line, when that is
/// all the hunk changes.
fn renamed(hunk: &str) -> Option<(&str, &str)> {
    let mut pair = None;
    let mut removed: Vec<&str> = Vec::new();
    let mut added: Vec<&str> = Vec::new();
    // Split on `\n` alone: a line that only loses its `\r` is a change.
    for line in hunk.split('\n').skip(1).chain([" "]) {
        // A change to the final newline is more than a rename.
        if line.starts_with('\\') {
            return None;
        }
        if let Some(old) = line.strip_prefix('-').filter(|_| added.is_empty()) {
            removed.push(old);
            continue;
        }
        if let Some(new) = line.strip_prefix('+') {
            added.push(new);
            continue;
        }
        if removed.len() != added.len() {
            return None;
        }
        for (old, new) in removed.drain(..).zip(added.drain(..)) {
            let (old, new) = (tokens(old), tokens(new));
            if old.len() != new.len() {
                return None;
            }
            for (at, (a, b)) in (old.iter().zip(&new).enumerate()).filter(|(_, (a, b))| a != b) {
                if !name(a)
                    || !name(b)
                    || in_value(&old[..at])
                    || pair.is_some_and(|pair| pair != (*a, *b))
                {
                    return None;
                }
                pair = Some((*a, *b));
            }
        }
        // A removed line right after added ones starts a new run.
        if let Some(old) = line.strip_prefix('-') {
            removed.push(old);
        }
    }
    pair
}

/// `line` as words (names, or numbers such as `0x10`) and single other
/// characters.
fn tokens(line: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut chars = line.char_indices().peekable();
    while let Some((start, c)) = chars.next() {
        let mut end = start + c.len_utf8();
        if c == '_' || c.is_ascii_alphanumeric() {
            while let Some(&(at, next)) = chars.peek() {
                if next != '_' && !next.is_ascii_alphanumeric() {
                    break;
                }
                end = at + next.len_utf8();
                chars.next();
            }
        }
        out.push(&line[start..end]);
    }
    out
}

/// Whether the word after `before` is part of a value rather than a name:
/// inside a string opened on this line (tracking which quote mark opened it
/// and backslash escapes), or the rest of a number such as the `e3` of
/// `1.e3`. A word inside a string opened on an earlier line can still be
/// taken; the note then says exactly which word replaced which.
fn in_value(before: &[&str]) -> bool {
    let mut open: Option<&str> = None;
    let mut escaped = false;
    for token in before {
        match open {
            Some(_) if escaped => escaped = false,
            Some(_) if *token == "\\" => escaped = true,
            Some(quote) if *token == quote => open = None,
            None if ["\"", "'", "`"].contains(token) => open = Some(token),
            _ => {}
        }
    }
    let number = match before {
        [.., digits, "."] => digits.starts_with(|c: char| c.is_ascii_digit()),
        _ => false,
    };
    open.is_some() || number
}

/// Words that are values, not names: changing one is not a rename.
const LITERALS: [&str; 9] = [
    "True",
    "False",
    "None",
    "true",
    "false",
    "null",
    "nil",
    "undefined",
    "NULL",
];

fn name(token: &str) -> bool {
    token.starts_with(|c: char| c == '_' || c.is_ascii_alphabetic()) && !LITERALS.contains(&token)
}

/// A commit subject in quotes it cannot close: whoever wrote the commit chose
/// its words, so they must not read as the note's own.
pub(super) fn quoted(subject: &str) -> String {
    let subject = subject.trim();
    if subject.is_empty() {
        return String::new();
    }
    format!(" \"{}\"", subject.replace('"', "'"))
}

#[cfg(test)]
#[path = "context_assistance_prompt_changes_collapse_tests.rs"]
mod tests;
