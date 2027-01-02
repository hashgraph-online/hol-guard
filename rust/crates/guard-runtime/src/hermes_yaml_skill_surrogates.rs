//! Retain PyYAML's lone UTF-16 surrogates without interpreting YAML syntax
//! ourselves. A length-preserving probe lets the parser identify actual
//! double-quoted scalar spans, then only those escapes are rewritten.
use super::{fail, Built, Failure, ERR_UNREPRESENTABLE, MAX_DEPTH, MAX_NODES};
use crate::pyjson::{SURROGATE_ESCAPE, SURROGATE_PLANE_BASE};
use saphyr_parser::{Event, Parser, ScalarStyle};
use std::{borrow::Cow, collections::HashSet};

fn surrogate(chars: &[char], offset: usize) -> Option<(u32, usize)> {
    if chars.get(offset) != Some(&'\\') {
        return None;
    }
    let count = match chars.get(offset + 1)? {
        'u' => 4,
        'U' => 8,
        _ => return None,
    };
    let end = offset.checked_add(count + 2)?;
    let digits = chars.get(offset + 2..end)?;
    let mut value = 0u32;
    for c in digits {
        value = value * 16 + c.to_digit(16)?;
    }
    (0xd800..0xe000).contains(&value).then_some((value, end))
}

pub(super) fn prepare(content: &str) -> Built<(Cow<'_, str>, Option<char>)> {
    if !content.contains("\\u") && !content.contains("\\U") {
        return Ok(Ok((Cow::Borrowed(content), None)));
    }
    let original: Vec<char> = content.chars().collect();
    let mut probe = original.clone();
    let mut any = false;
    for i in 0..original.len() {
        if let Some((_, end)) = surrogate(&original, i) {
            // D800..DFFF -> E800..EFFF. Keep the same number of characters
            // so the parser's span indices refer to the original document.
            probe[end - 4] = 'E';
            any = true;
        }
    }
    if !any {
        return Ok(Ok((Cow::Borrowed(content), None)));
    }
    let probe: String = probe.into_iter().collect();
    let mut spans = Vec::new();
    let mut occupied = HashSet::new();
    let mut nodes = 0usize;
    let mut depth = 0usize;
    for next in Parser::new_from_str(&probe) {
        let Ok((event, span)) = next else {
            return fail(Failure::Parse);
        };
        match event {
            Event::Scalar(value, style, _, _) => {
                nodes += 1;
                occupied.extend(
                    value
                        .chars()
                        .filter(|c| (0x100000..=0x10fffd).contains(&(*c as u32))),
                );
                if style == ScalarStyle::DoubleQuoted {
                    spans.push((span.start.index(), span.end.index()));
                }
            }
            Event::Alias(_) => nodes += 1,
            Event::SequenceStart(_, _) | Event::MappingStart(_, _) => {
                nodes += 1;
                depth += 1;
                if depth > MAX_DEPTH {
                    return fail(Failure::Depth);
                }
            }
            Event::SequenceEnd | Event::MappingEnd => depth = depth.saturating_sub(1),
            _ => {}
        }
        if nodes > MAX_NODES {
            return fail(Failure::Nodes);
        }
    }
    // A character absent from *all decoded probe scalars* cannot collide
    // with literal text or an escape already declared in the document.
    let Some(sentinel) = (0x100000..=0x10fffd)
        .filter_map(char::from_u32)
        .find(|c| !occupied.contains(c))
    else {
        return Err(ERR_UNREPRESENTABLE);
    };
    let mut edits = Vec::new();
    for (start, end) in spans {
        let Some(scalar) = original.get(start..end) else {
            return Err(ERR_UNREPRESENTABLE);
        };
        // A scalar span begins at its opening quote. Escape pairs are
        // consumed together, so an escaped backslash is never interpreted.
        if scalar.first() != Some(&'"') {
            return Err(ERR_UNREPRESENTABLE);
        }
        let mut i = start + 1;
        while i < end {
            if original[i] != '\\' {
                i += 1;
                continue;
            }
            if let Some((value, next)) = surrogate(&original, i).filter(|(_, next)| *next <= end) {
                edits.push((i, next, value));
                i = next;
            } else {
                i += 2;
            }
        }
    }
    if edits.is_empty() {
        return Ok(Ok((Cow::Borrowed(content), None)));
    }
    edits.sort_unstable();
    let mut rewritten = String::with_capacity(content.len());
    let mut previous = 0;
    use std::fmt::Write as _;
    for (start, end, value) in edits {
        if start < previous {
            return Err(ERR_UNREPRESENTABLE);
        }
        rewritten.extend(original[previous..start].iter());
        // Encode as two legal escapes, which cannot alter surrounding syntax.
        write!(
            rewritten,
            "\\U{:08X}\\U{:08X}",
            sentinel as u32,
            SURROGATE_PLANE_BASE + value - 0xd800
        )
        .map_err(|_| ERR_UNREPRESENTABLE)?;
        previous = end;
    }
    rewritten.extend(original[previous..].iter());
    Ok(Ok((Cow::Owned(rewritten), Some(sentinel))))
}

pub(super) fn encode(value: &str, sentinel: Option<char>) -> String {
    let mut encoded = String::with_capacity(value.len());
    for c in value.chars() {
        if Some(c) == sentinel {
            encoded.push(SURROGATE_ESCAPE);
        } else {
            if c == SURROGATE_ESCAPE {
                encoded.push(c);
            }
            encoded.push(c);
        }
    }
    encoded
}
