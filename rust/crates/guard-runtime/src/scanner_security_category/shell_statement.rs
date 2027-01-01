//! Conservative static shell statement boundary proof. No shell is executed.
use std::collections::BTreeSet;
#[derive(Default)]
struct Context {
    quote: Option<char>,
    parentheses: usize,
    word_start: bool,
    parameter: bool,
}
impl Context {
    fn new(parameter: bool) -> Self {
        Self {
            word_start: true,
            parameter,
            ..Self::default()
        }
    }
}
fn prefix(chars: &[char], index: usize, pattern: &str) -> bool {
    chars.get(index..).is_some_and(|tail| {
        tail.iter()
            .copied()
            .zip(pattern.chars())
            .all(|(a, b)| a == b)
            && tail.len() >= pattern.chars().count()
    })
}
fn variable_end(chars: &[char], index: usize) -> Option<usize> {
    if chars.get(index) != Some(&'$')
        || !chars
            .get(index + 1)
            .is_some_and(|c| c.is_ascii_alphabetic() || *c == '_')
    {
        return None;
    }
    let mut end = index + 2;
    while chars
        .get(end)
        .is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_')
    {
        end += 1;
    }
    Some(end)
}
fn conditional(chars: &[char], index: usize) -> bool {
    let mut p = index + 2;
    if !chars
        .get(p)
        .is_some_and(|c| c.is_ascii_alphabetic() || *c == '_')
    {
        return false;
    }
    p += 1;
    while chars
        .get(p)
        .is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_')
    {
        p += 1;
    }
    chars.get(p) == Some(&':') && matches!(chars.get(p + 1), Some('+' | '-'))
}
#[cfg(test)]
fn accepted_positions(
    text: &str,
    start: usize,
    end: usize,
    candidates: &BTreeSet<usize>,
) -> Option<Vec<usize>> {
    accepted_positions_chars(&text.chars().collect::<Vec<_>>(), start, end, candidates)
}
pub fn accepted_positions_chars(
    chars: &[char],
    start: usize,
    end: usize,
    candidates: &BTreeSet<usize>,
) -> Option<Vec<usize>> {
    if start > end || end > chars.len() || candidates.iter().any(|p| *p < start || *p >= end) {
        return None;
    }
    if candidates.is_empty() {
        return Some(vec![]);
    }
    let mut contexts = vec![Context::new(false)];
    let mut statement_start = start;
    let mut reads = vec![];
    let mut index = start;
    while index < end {
        let top_level =
            contexts.len() == 1 && contexts[0].quote.is_none() && contexts[0].parentheses == 0;
        let char = chars[index];
        let context = contexts.last_mut()?;
        if top_level && (index == statement_start || char == ';') && candidates.contains(&index) {
            reads.push(index);
        }
        if context.quote == Some('\'') {
            if char == '\'' {
                context.quote = None;
            }
            index += 1;
            continue;
        }
        if context.parameter && (matches!(char, '\'' | '\\') || prefix(chars, index, "$(")) {
            break;
        }
        if char == '\\' {
            if index + 1 < end && chars[index + 1] != '\n' {
                context.word_start = false;
            }
            index += 2;
            continue;
        }
        if char == '#' && context.quote.is_none() && context.word_start && !context.parameter {
            index = chars[index..end]
                .iter()
                .position(|c| *c == '\n')
                .map_or(end, |p| index + p);
            continue;
        }
        if char == '`'
            || (context.quote.is_none()
                && ["$'", "$\"", "<<"]
                    .iter()
                    .any(|pattern| prefix(chars, index, pattern)))
        {
            break;
        }
        if context.parameter && char == '$' && !prefix(chars, index, "${") {
            let Some(next) = variable_end(chars, index) else {
                break;
            };
            index = next;
            continue;
        }
        if prefix(chars, index, "${") {
            let Some(closing) = chars
                .get(index + 2..end)
                .and_then(|s| s.iter().position(|c| *c == '}'))
                .map(|p| index + 2 + p)
            else {
                break;
            };
            let mut p = index + 2;
            let mut complex = false;
            while p < closing {
                if let Some(next) = variable_end(&chars[..closing], p) {
                    p = next;
                    continue;
                }
                if matches!(chars[p], '\'' | '"' | '`' | '{' | '}' | '\\' | '$') {
                    complex = true;
                    break;
                }
                p += 1;
            }
            if complex {
                let quote = context.quote;
                if quote.is_some() || contexts.len() >= 64 || !conditional(chars, index) {
                    break;
                }
                contexts.last_mut()?.word_start = false;
                contexts.push(Context::new(true));
                index += 2;
                continue;
            }
            context.word_start = false;
            index = closing + 1;
            continue;
        }
        if prefix(chars, index, "$(") {
            if contexts.len() >= 64 {
                break;
            }
            contexts.last_mut()?.word_start = false;
            contexts.push(Context::new(false));
            index += 2;
            continue;
        }
        if char == '"' {
            context.quote = if context.quote == Some('"') {
                None
            } else {
                Some('"')
            };
            context.word_start = false;
        } else if char == '\'' && context.quote.is_none() {
            context.quote = Some('\'');
            context.word_start = false;
        } else if context.quote.is_none() {
            let mut pop = false;
            if char == '}' && context.parameter {
                pop = true;
            } else if char == '(' && !context.parameter {
                context.parentheses += 1;
            } else if char == ')' && !context.parameter {
                if context.parentheses > 0 {
                    context.parentheses -= 1;
                } else {
                    pop = true;
                }
            }
            if char == '\n' && top_level {
                statement_start = index + 1;
            }
            context.word_start = " \t\n;|&()<>".contains(char);
            if pop && contexts.len() > 1 {
                contexts.pop();
            }
        }
        index += 1;
    }
    Some(reads)
}
#[test]
fn synthetic_boundaries() {
    let s = "first\nsecond\n";
    assert_eq!(
        accepted_positions(s, 0, s.chars().count(), &BTreeSet::from([0, 6])),
        Some(vec![0, 6])
    );
    assert!(accepted_positions(s, 0, 1, &BTreeSet::from([2])).is_none());
}

/// Complete explicitly shell-tagged fences; unclosed or ambiguous content is
/// not marked as shell and remains in the ordinary scanner's inspection.
pub fn shell_ranges(suffix: &str, content: &str) -> Vec<(usize, usize)> {
    let chars = content.chars().collect::<Vec<_>>();
    let ext = suffix.to_lowercase();
    if matches!(ext.as_str(), ".sh" | ".bash") {
        return vec![(0, chars.len())];
    }
    if !matches!(ext.as_str(), ".md" | ".mdx" | ".markdown") {
        return vec![];
    }
    let whitespace = |c: char| c.is_whitespace() || matches!(c, '\u{001c}'..='\u{001f}');
    let mut opened: Option<(char, usize, usize, bool)> = None;
    let mut ranges = vec![];
    let mut start = 0;
    loop {
        let end = chars[start..]
            .iter()
            .position(|c| *c == '\n')
            .map_or(chars.len(), |p| start + p);
        let line = &chars[start..end];
        let indentation = line.iter().take_while(|c| matches!(c, ' ' | '\t')).count();
        if indentation <= 3 && !line.contains(&'\r') {
            if let Some(marker @ ('`' | '~')) = line.get(indentation).copied() {
                let count = line[indentation..]
                    .iter()
                    .take_while(|c| **c == marker)
                    .count();
                if count >= 3 {
                    let info = line[indentation + count..].iter().collect::<String>();
                    let info = info.trim_matches(whitespace);
                    if let Some((prior, length, open_end, shell)) = opened {
                        if info.is_empty() && prior == marker && count >= length {
                            if shell {
                                ranges.push((open_end, start));
                            }
                            opened = None;
                        }
                    } else {
                        let lang = info.split(whitespace).next().unwrap_or("");
                        opened =
                            Some((marker, count, end, matches!(lang, "bash" | "sh" | "shell")));
                    }
                }
            }
        }
        if end == chars.len() {
            break;
        }
        start = end + 1;
    }
    ranges
}
