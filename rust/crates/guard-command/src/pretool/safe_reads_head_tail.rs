//! `head` and `tail`: the option grammar both share, and the operand
//! proof each target meets. Split out of `safe_reads.rs` so the file that
//! holds the other read provers stays readable.

use super::{command_read_target, MAX_PLAIN_FILE_TARGETS};

/// `head -n 3 a b` prints what `head -n 3 a; head -n 3 b` prints, with a
/// `==> a <==` line before each, so every operand gets the single-file proof
/// that `cat a b` gives its operands, up to the same bound.
///
/// `follow` is set for `tail`, the only one of the two that takes `-f`. The
/// flag changes when the program stops reading, not what it reads: it keeps
/// the same descriptor open and prints what is appended to it. `head` has no
/// such option, so the spelling stays unproven there.
pub(in crate::pretool) fn safe_head_tail_arguments(
    arguments: &[String],
    piped_input: bool,
    context: crate::pretool::PathContext<'_>,
    follow: bool,
) -> bool {
    safe_head_tail_with_targets(arguments, piped_input, context, true, follow)
}

pub(in crate::pretool) fn safe_head_tail_stdin_arguments(arguments: &[String]) -> bool {
    safe_head_tail_with_targets(
        arguments,
        true,
        crate::pretool::PathContext::default(),
        false,
        false,
    )
}

/// The files `head` or `tail` opens, using the same option grammar as the
/// read proof. `None` means that grammar does not accept the line.
pub(in crate::pretool) fn head_tail_file_operands(
    arguments: &[String],
    follow: bool,
) -> Option<Vec<&str>> {
    let mut operands = Vec::new();
    let mut expect_count = false;
    let mut after_options = false;
    for argument in arguments {
        if expect_count {
            if !head_tail_count(argument) {
                return None;
            }
            expect_count = false;
            continue;
        }
        if after_options {
            operands.push(argument.as_str());
            continue;
        }
        if argument == "--" {
            after_options = true;
            continue;
        }
        if matches!(argument.as_str(), "-n" | "--lines" | "-c" | "--bytes") {
            expect_count = true;
            continue;
        }
        if follow && follow_option(argument) {
            continue;
        }
        if let Some(count_follows) = header_cluster(argument) {
            expect_count = count_follows;
            continue;
        }
        if let Some(value) = argument
            .strip_prefix("--lines=")
            .or_else(|| argument.strip_prefix("--bytes="))
        {
            if !head_tail_count(value) {
                return None;
            }
            continue;
        }
        if let Some(value) = argument.strip_prefix('-') {
            if value.strip_prefix(['n', 'c']).is_some_and(head_tail_count)
                || (!value.starts_with('+') && head_tail_count(value))
            {
                continue;
            }
        }
        if argument.starts_with(['-', '+']) {
            return None;
        }
        operands.push(argument.as_str());
    }
    (!expect_count).then_some(operands)
}

/// A `tail` option that keeps reading the file this proof checked: `-f` and
/// its long spellings. The descriptor stays open, so what is printed is what
/// is appended to the same file, and nothing is written, moved or truncated.
///
/// The name-following spellings -- `-F`, `--follow=name` and `--retry` -- are
/// deliberately absent. They re-resolve the path after the proof read it, and
/// reopen whatever the name points at later: a rotation, a replacement, or a
/// symlink planted by another process into a world-writable directory. The
/// single-file proof admits operands that do not exist yet, so a name-follow
/// would wait for one to appear and then stream a file the proof never saw.
/// Only the descriptor this proof checked is proven here.
///
/// The options that take a value -- `--pid` and `--sleep-interval` -- are left
/// out too, so a value is never read here as one of these.
fn follow_option(argument: &str) -> bool {
    matches!(argument, "-f" | "--follow" | "--follow=descriptor")
}

/// A header option, alone or clustered ahead of a count: `-q`, `-v`, `-qn1`,
/// `-vc10`, or `-qn` with the count in the next word. `-q` drops the
/// `==> name <==` line printed before each file and `-v` prints it for a
/// single file too. Neither changes which file is read or how much of it, so
/// the operands still meet the same proof. `Some(true)` asks for the count in
/// the next word. Any other letter in the cluster is not read here.
fn header_cluster(argument: &str) -> Option<bool> {
    match argument {
        "--quiet" | "--silent" | "--verbose" => return Some(false),
        _ => {}
    }
    let letters = argument.strip_prefix('-')?;
    let rest = letters.trim_start_matches(['q', 'v']);
    if rest.len() == letters.len() {
        return None;
    }
    match rest {
        "" => Some(false),
        "n" | "c" => Some(true),
        _ => rest
            .strip_prefix(['n', 'c'])
            .is_some_and(head_tail_count)
            .then_some(false),
    }
}

/// A head/tail count: `20`, or `+31` for "from line 31" (`tail -n +31`).
fn head_tail_count(value: &str) -> bool {
    let digits = value.strip_prefix('+').unwrap_or(value);
    !digits.is_empty() && digits.len() <= 6 && digits.bytes().all(|byte| byte.is_ascii_digit())
}

fn safe_head_tail_with_targets(
    arguments: &[String],
    piped_input: bool,
    context: crate::pretool::PathContext<'_>,
    allow_target: bool,
    follow: bool,
) -> bool {
    let Some(operands) = head_tail_file_operands(arguments, follow) else {
        return false;
    };
    let following = follow
        && arguments
            .iter()
            .take_while(|argument| argument.as_str() != "--")
            .any(|argument| follow_option(argument));
    let mut targets = 0usize;
    for argument in operands {
        if argument == "-" {
            if allow_target {
                return false;
            }
            targets += 1;
            continue;
        }
        if !allow_target || !command_read_target(argument, context, false) {
            return false;
        }
        targets += 1;
    }
    // Following a named file prints what is appended to it and ends when the
    // session ends. Following standard input is a different command: the
    // producer's end closes nothing, so the pipeline never finishes and the
    // session's shell is held open on a read nothing will complete. That
    // spelling stays unproven, as it was before `tail` learned to follow here.
    if following && targets == 0 {
        return false;
    }
    targets <= MAX_PLAIN_FILE_TARGETS && (targets > 0 || piped_input)
}

#[cfg(test)]
#[path = "safe_reads_head_tail_tests.rs"]
mod head_tail_tests;
