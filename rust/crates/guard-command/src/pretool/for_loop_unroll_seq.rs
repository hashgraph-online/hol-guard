//! A `for` loop over `$(seq …)`, the other usual way to count passes besides
//! a brace sequence such as `{1..60}`.

/// The most digits a `seq` bound may have, matching the brace sequence bound.
const MAX_SEQ_DIGITS: usize = 6;

/// A `$(seq LAST)`, `$(seq FIRST LAST)` or `$(seq FIRST STEP LAST)` of plain
/// numbers standing as a whole word. `seq` prints every number from FIRST
/// (default 1) up to LAST, one per line, and the shell splits that output into
/// one word per number. It returns the numbers, up to `limit + 1` so a longer
/// run still reads as too long to write out per word, and the length of the
/// text it consumed.
///
/// Only a rising run is read: GNU `seq 3 1` prints nothing while the BSD one
/// counts down, so a falling run keeps the review. So do options such as
/// `-w` or `-s`, a leading zero, a sign, a fraction, and anything else inside
/// the parentheses.
pub(super) fn seq_words(text: &str, limit: usize) -> Option<(Vec<String>, usize)> {
    const OPEN: &str = "$(seq ";
    let inner = text.strip_prefix(OPEN)?;
    let close = inner.find(')')?;
    let after = inner[close + 1..].chars().next();
    if !matches!(after, None | Some(' ' | '\t' | '\n' | ';')) {
        return None;
    }
    let parts: Vec<&str> = inner[..close]
        .split([' ', '\t'])
        .filter(|part| !part.is_empty())
        .collect();
    let number = |part: &str| {
        (part.len() <= MAX_SEQ_DIGITS
            && part.bytes().all(|byte| byte.is_ascii_digit())
            && (part == "0" || !part.starts_with('0')))
        .then(|| part.parse::<u64>().ok())
        .flatten()
    };
    let (first, step, last) = match parts.as_slice() {
        [last] => (1, 1, number(last)?),
        [first, last] => (number(first)?, 1, number(last)?),
        [first, step, last] => (number(first)?, number(step)?, number(last)?),
        _ => return None,
    };
    if step == 0 || first > last {
        return None;
    }
    let count = (last - first) / step + 1;
    let numbers = (0..count.min(limit as u64 + 1))
        .map(|pass| (first + pass * step).to_string())
        .collect();
    Some((numbers, OPEN.len() + close + 1))
}

/// A brace sequence `{FIRST..LAST}` or `{FIRST..LAST..STEP}` of plain numbers
/// standing as a whole word, as bash and zsh both expand it: every number from
/// FIRST to LAST, counting down when LAST is smaller. It returns the numbers,
/// up to `limit + 1` so a longer sequence still reads as too long to write out
/// per word, and the length of the text it consumed.
///
/// A bound with a leading zero pads every number to its width and a signed
/// bound counts through zero; neither is read here, so both keep the review,
/// as does any other text in braces.
pub(super) fn brace_sequence(text: &str, limit: usize) -> Option<(Vec<String>, usize)> {
    let close = text.find('}')?;
    let after = text[close + 1..].chars().next();
    if !matches!(after, None | Some(' ' | '\t' | '\n' | ';')) {
        return None;
    }
    let parts: Vec<&str> = text[1..close].split("..").collect();
    let number = |part: &str| {
        (!part.is_empty()
            && part.len() <= MAX_SEQ_DIGITS
            && part.bytes().all(|byte| byte.is_ascii_digit())
            && (part == "0" || !part.starts_with('0')))
        .then(|| part.parse::<u64>().ok())
        .flatten()
    };
    let (first, last, step) = match parts.as_slice() {
        [first, last] => (number(first)?, number(last)?, 1),
        [first, last, step] => (number(first)?, number(last)?, number(step)?),
        _ => return None,
    };
    if step == 0 {
        return None;
    }
    let count = first.abs_diff(last) / step + 1;
    let numbers = (0..count.min(limit as u64 + 1))
        .map(|pass| {
            if first <= last {
                first + pass * step
            } else {
                first - pass * step
            }
            .to_string()
        })
        .collect();
    Some((numbers, close + 1))
}

#[cfg(test)]
#[path = "for_loop_unroll_seq_tests.rs"]
mod tests;
