//! Choosing and shortening the text of the notes after a summary. Sizes are
//! UTF-16 units, as Claude Code counts them.

use std::collections::HashSet;

use serde_json::Value;

/// How the blocks begin that Claude Code or a hook writes in the user's name.
const NOT_TYPED: [&str; 15] = [
    "[Request interrupted",
    "<bash-",
    "<channel ",
    "<command-",
    "<cross-session-message",
    "<fork-boilerplate",
    "<ide_",
    "<local-command-",
    "<new-diagnostics",
    "<system-reminder",
    "<task-notification",
    "<teammate-message",
    "<tick>",
    "<user-memory-",
    "<user-prompt-submit-hook",
];

/// What the user typed in the `content` of a message.
pub(super) fn typed(content: &Value) -> Option<String> {
    let blocks: Vec<&str> = match content {
        Value::String(text) => vec![text],
        Value::Array(blocks) => blocks
            .iter()
            .filter(|block| super::text(block, "type") == "text")
            .map(|block| super::text(block, "text"))
            .collect(),
        _ => Vec::new(),
    };
    let typed: Vec<&str> = blocks
        .into_iter()
        .filter(|block| {
            let start = block.trim_start();
            !start.is_empty() && !NOT_TYPED.iter().any(|mark| start.starts_with(mark))
        })
        .collect();
    (!typed.is_empty()).then(|| typed.join("\n"))
}

/// A sentence, or a line whose layout counts.
struct Piece {
    text: String,
    starts_line: bool,
    /// An indented line or one of a fenced block.
    code: bool,
}

/// `messages` in their order, each without the sentences a later one says
/// again: the last word on something is the one that counts.
pub(super) fn unrepeated(messages: &[String]) -> Vec<String> {
    let mut whole = HashSet::new();
    let mut said: HashSet<String> = HashSet::new();
    let mut kept = Vec::new();
    for message in messages.iter().rev() {
        if !whole.insert(message.trim()) {
            continue;
        }
        let pieces = pieces(message);
        let mut text = String::new();
        for piece in &pieces {
            if !piece.code && said.contains(&piece.text) {
                continue;
            }
            if !text.is_empty() {
                text.push_str(if piece.starts_line { "\n  " } else { " " });
            }
            text.push_str(&piece.text);
        }
        // Code a later message shows does not say it again.
        let prose = pieces.into_iter().filter(|piece| !piece.code);
        said.extend(prose.map(|piece| piece.text));
        if !text.is_empty() {
            kept.push(text);
        }
    }
    kept.reverse();
    kept
}

/// The mark and length of a line that starts or ends a fenced block, and
/// what stands after it.
fn fence(line: &str) -> Option<(char, usize, &str)> {
    let line = line.trim_start();
    let mark = line.chars().next().filter(|mark| "`~".contains(*mark))?;
    let after = line.trim_start_matches(mark);
    let length = line.len() - after.len();
    (length >= 3 && !(mark == '`' && after.contains('`'))).then_some((mark, length, after))
}

/// Blank lines and repeated spaces are left out of prose, not of code.
fn pieces(message: &str) -> Vec<Piece> {
    let mut found = Vec::new();
    let mut open: Option<(char, usize)> = None;
    for line in message.lines() {
        if line.trim().is_empty() && open.is_none() {
            continue;
        }
        let fence = fence(line);
        if fence.is_some() || open.is_some() || line.starts_with([' ', '\t']) {
            open = match (open, fence) {
                (None, Some((mark, length, _))) => Some((mark, length)),
                (Some((mark, length)), Some((same, longer, after)))
                    if same == mark && longer >= length && after.trim().is_empty() =>
                {
                    None
                }
                (open, _) => open,
            };
            found.push(Piece {
                text: line.to_owned(),
                starts_line: true,
                code: true,
            });
            continue;
        }
        let mut sentence: Vec<&str> = Vec::new();
        let mut starts_line = true;
        let mut words = line.split_whitespace().peekable();
        while let Some(word) = words.next() {
            sentence.push(word);
            if word.ends_with(['.', '!', '?']) || words.peek().is_none() {
                found.push(Piece {
                    text: std::mem::take(&mut sentence).join(" "),
                    starts_line: std::mem::take(&mut starts_line),
                    code: false,
                });
            }
        }
    }
    found
}

pub(crate) fn units(text: &str) -> usize {
    text.encode_utf16().count()
}

/// The start of `text`, at most `limit` long.
pub(crate) fn head(text: &str, limit: usize) -> &str {
    let mut size = 0;
    for (at, character) in text.char_indices() {
        size += character.len_utf16();
        if size > limit {
            return &text[..at];
        }
    }
    text
}

/// The end of `text`, at most `limit` long.
fn tail(text: &str, limit: usize) -> &str {
    let mut size = 0;
    for (at, character) in text.char_indices().rev() {
        size += character.len_utf16();
        if size > limit {
            return &text[at + character.len_utf8()..];
        }
    }
    text
}

pub(super) fn prefixed(text: &str, mark: &str) -> String {
    let lines: Vec<String> = text.lines().map(|line| format!("{mark}{line}")).collect();
    lines.join("\n")
}

pub(super) fn cut_end(text: &str, limit: usize) -> String {
    if units(text) <= limit {
        return text.to_owned();
    }
    format!("{} …", head(text, limit).trim_end())
}

pub(super) fn cut_start(text: &str, limit: usize) -> String {
    let text = text.trim();
    if units(text) <= limit {
        return text.to_owned();
    }
    format!("… {}", tail(text, limit).trim_start())
}

pub(super) fn cut_middle(text: &str, limit: usize) -> String {
    if units(text) <= limit {
        return text.to_owned();
    }
    let start = limit * 2 / 3;
    let end = tail(text, limit.saturating_sub(start + 3));
    format!("{} … {}", head(text, start).trim_end(), end.trim_start())
}
