//! The Python contained sink's complete bounded output chain, over bytes.
//!
//! Up to one matcher may be combined with head/tail stages. That is exactly
//! the single matcher reply budget: line and byte cuts never expand a stream.
//! Multiple matchers use the existing older-client sequence before selection.
use super::{invalid, matched_bounded, MATCHERS};
use base64ct::{Base64, Encoding};
use serde::Deserialize;
use serde_json::{json, Value};

pub(super) const SCHEMA: &str = "contained-output-chain.v1";
const MAX_INPUT: usize = 128 * 1024 * 1024;
const MAX_REPLY: usize = 384 * 1024 * 1024;
const MAX_STAGES: usize = 3;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Request {
    schema: String,
    stages: Vec<Vec<String>>,
    input: String,
}

#[derive(Debug)]
enum Stage<'a> {
    Bound {
        head: bool,
        bytes: bool,
        count: usize,
    },
    Matcher {
        program: &'a str,
        arguments: &'a [String],
    },
}

fn stage(words: &[String]) -> Option<Stage<'_>> {
    let (program, arguments) = words.split_first()?;
    if matches!(program.as_str(), "head" | "tail") {
        let (bytes, count) = match arguments {
            [count] => (false, count),
            [flag, count] if flag == "-c" => (true, count),
            _ => return None,
        };
        if count.is_empty() || count.len() > 6 || !count.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        return Some(Stage::Bound {
            head: program == "head",
            bytes,
            count: count.parse().ok()?,
        });
    }
    if !MATCHERS.contains(&program.as_str())
        || !guard_command::pretool::contained_matcher_stage(program, arguments)
    {
        return None;
    }
    Some(Stage::Matcher { program, arguments })
}

/// A line boundary of Python str.splitlines(keepends=True) after UTF-8 with
/// surrogateescape. A multibyte ending starts with a lead byte, never with a
/// byte continuing another valid character.
pub(crate) fn line_ending(rest: &[u8]) -> usize {
    match rest {
        [b'\r', b'\n', ..] | [0xc2, 0x85, ..] => 2,
        [0xe2, 0x80, 0xa8 | 0xa9, ..] => 3,
        [b'\n' | b'\r' | 0x0b | 0x0c | 0x1c | 0x1d | 0x1e, ..] => 1,
        _ => 0,
    }
}

fn line_ends(text: &[u8]) -> impl Iterator<Item = usize> + '_ {
    let mut index = 0;
    std::iter::from_fn(move || {
        if index >= text.len() {
            return None;
        }
        while index < text.len() {
            let ending = line_ending(&text[index..]);
            index += ending.max(1);
            if ending != 0 {
                return Some(index);
            }
        }
        Some(index)
    })
}

fn bound(text: &mut Vec<u8>, head: bool, bytes: bool, count: usize) {
    if count == 0 {
        text.clear();
        return;
    }
    if bytes {
        if head {
            text.truncate(count);
        } else {
            text.drain(..text.len().saturating_sub(count));
        }
        return;
    }
    if head {
        let end = line_ends(text).nth(count - 1).unwrap_or(text.len());
        text.truncate(end);
    } else {
        let dropped = line_ends(text).count().saturating_sub(count);
        if dropped != 0 {
            let start = line_ends(text).nth(dropped - 1).unwrap_or(0);
            text.drain(..start);
        }
    }
}

fn diagnostic(program: &str, message: &str) -> String {
    format!("hol-guard: {program}: {message}\n")
}

/// Number of JSON string bytes (excluding its quotes) after the lossy UTF-8
/// decode the old matcher answer uses. Count before allocating a replacement
/// string, so a giant malformed diagnostic can never inflate the reply.
fn diagnostic_json_bytes(stderr: &[u8]) -> usize {
    stderr.utf8_chunks().fold(0usize, |total, chunk| {
        let count = chunk.valid().bytes().fold(0usize, |count, byte| {
            count.saturating_add(match byte {
                b'"' | b'\\' | b'\n' | b'\r' | b'\t' | 8 | 12 => 2,
                0..=31 => 6,
                _ => 1,
            })
        });
        total
            .saturating_add(count)
            .saturating_add(if chunk.invalid().is_empty() { 0 } else { 3 })
    })
}

fn reply_fits(stdout: &[u8], stderr: &[u8], status: i32, cap: usize) -> bool {
    // Same wire shape as the single-stage matcher, including CLI newline.
    let envelope = json!({"stdout":"","stderr":"","status":status})
        .to_string()
        .len()
        + 1;
    envelope
        .saturating_add(stdout.len().div_ceil(3).saturating_mul(4))
        .saturating_add(diagnostic_json_bytes(stderr))
        <= cap
}

fn apply(
    mut text: Vec<u8>,
    stages: &[Stage<'_>],
    matcher: impl Fn(&[u8], &str, &[String]) -> Option<(Vec<u8>, Vec<u8>, i32)>,
) -> (Vec<u8>, String, i32) {
    let mut diagnostics = String::new();
    let mut status = 0;
    for stage in stages {
        match stage {
            Stage::Bound { head, bytes, count } => {
                bound(&mut text, *head, *bytes, *count);
                status = 0;
            }
            Stage::Matcher { program, arguments } => {
                if text.len() > MAX_INPUT {
                    text.clear();
                    diagnostics = diagnostic(program, "the captured output is too large to filter");
                    status = 2;
                } else {
                    match matcher(&text, program, arguments) {
                        Some((stdout, stderr, code))
                            if reply_fits(&stdout, &stderr, code, MAX_REPLY) =>
                        {
                            text = stdout;
                            diagnostics = String::from_utf8_lossy(&stderr).into_owned();
                            status = code;
                        }
                        _ => {
                            text.clear();
                            diagnostics = diagnostic(program, "the output filter did not finish");
                            status = 2;
                        }
                    }
                }
            }
        }
    }
    (text, diagnostics, status)
}

pub(super) fn run(request: Request) -> Result<Value, String> {
    if request.schema != SCHEMA || request.stages.is_empty() || request.stages.len() > MAX_STAGES {
        return Err(invalid());
    }
    let stages = request
        .stages
        .iter()
        .map(|words| stage(words))
        .collect::<Option<Vec<_>>>()
        .ok_or_else(invalid)?;
    if stages
        .iter()
        .filter(|stage| matches!(stage, Stage::Matcher { .. }))
        .count()
        > 1
    {
        return Err(invalid());
    }
    if request.input.len() > MAX_INPUT.div_ceil(3) * 4 {
        return Err(invalid());
    }
    let input = Base64::decode_vec(&request.input).map_err(|_| invalid())?;
    if input.len() > MAX_INPUT {
        return Err(invalid());
    }
    let (stdout, stderr, status) = apply(input, &stages, matched_bounded);
    // Subsequent line/byte bounds never expand stdout. A change from a negative
    // or nonzero matcher status to 0 also cannot widen the old reply frame.
    if !reply_fits(&stdout, stderr.as_bytes(), status, MAX_REPLY) {
        return Err(invalid());
    }
    Ok(json!({"stdout": Base64::encode_string(&stdout), "stderr":stderr, "status":status}))
}

#[cfg(test)]
#[path = "contained_output_chain_tests.rs"]
mod tests;
