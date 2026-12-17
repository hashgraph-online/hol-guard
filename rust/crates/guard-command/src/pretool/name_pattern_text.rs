//! Text a command matches against names it already lists or collects: the
//! pattern of a `find` name test, the expression of `pytest -k`, and the
//! test-name filter of a contained Vitest or Jest run (`-t`,
//! `--testNamePattern`).
//!
//! `find examples -name "*password*"` prints the names the walk visits that
//! match the pattern, and `pytest -k password` selects which collected tests
//! run. Neither opens a file the pattern names, so a credential word there is
//! not a secret read. `vitest run -t "masks the secret field"` and its Jest
//! twin likewise choose among the test titles the runner collects. The rest
//! of the command still meets every screen, and the run itself still goes to
//! its contained runner.
//!
//! The names `find` prints can still be handed to a program that opens them,
//! as in `find . -name "*password*" | xargs cat`. The patterns are therefore
//! set aside only when every later stage of the pipeline reads nothing but
//! its standard input: `head`, `tail` or `wc` with no operand, or a `grep` or
//! `rg` filter. A `find` expression with an action such as `-exec` or
//! `-fprint` keeps its patterns in view.

use crate::{CanonicalCommandV1, CommandSegmentV1};

#[path = "test_filter_text.rs"]
mod test_filter;

/// `find` tests whose value is a pattern compared against each visited name.
const FIND_NAME_TESTS: &[&str] = &[
    "-name",
    "-iname",
    "-path",
    "-ipath",
    "-wholename",
    "-iwholename",
];

/// Shell text that makes a word do more than carry its pattern: a redirect
/// opens a file and a substitution brings in text no screen has seen.
///
/// A `|` is not among them. The parser ends a word at a pipe the shell would
/// act on, so a `|` still inside a word was quoted or escaped and reaches the
/// program as text: the alternation in `vitest run -t "loads|saves"` or
/// `find . -name 'a|b'`.
const UNSAFE: [char; 6] = ['<', '>', '$', '`', ';', '&'];

/// The segment's text with its name patterns left out, or `None` when the
/// segment is not a `find` listing or `pytest` run whose patterns may be set
/// aside.
pub(super) fn segment_without_patterns(model: &CanonicalCommandV1, index: usize) -> Option<String> {
    let segment = model.segments.get(index)?;
    let executable = super::executable_basename(segment.executable.as_deref()?);
    if segment.pipeline_index != 0
        || !segment.environment_names.is_empty()
        || !segment.wrapper_chain.is_empty()
        || segment.path_overridden
        || segment.tokens.len() != segment.arguments.len() + 1
        || !later_stages_read_stdin_only(model, index)
    {
        return None;
    }
    let masked = match executable {
        "find" => find_patterns(&segment.arguments)?,
        _ => pytest_keyword_values(executable, &segment.arguments)
            .or_else(|| runner_test_name_values(segment))
            .or_else(|| test_filter::name_values(executable, &segment.arguments))?,
    };
    if masked.is_empty()
        || masked
            .iter()
            .any(|&position| segment.tokens[position + 1].contains(UNSAFE))
    {
        return None;
    }
    Some(
        segment
            .tokens
            .iter()
            .enumerate()
            .filter(|(position, _)| *position == 0 || !masked.contains(&(position - 1)))
            .map(|(_, token)| token.as_str())
            .collect::<Vec<_>>()
            .join(" "),
    )
}

/// The argument positions holding a name test's pattern, when the whole
/// expression only matches and prints names.
fn find_patterns(arguments: &[String]) -> Option<Vec<usize>> {
    if !super::find_reads::prints_names_only(arguments) {
        return None;
    }
    Some(
        arguments
            .iter()
            .enumerate()
            .filter(|(_, argument)| FIND_NAME_TESTS.contains(&argument.as_str()))
            .map(|(position, _)| position + 1)
            .filter(|position| *position < arguments.len())
            .collect(),
    )
}

/// The `-k` expressions of a `pytest` or `python -m pytest` run.
pub(crate) fn pytest_keyword_expressions(executable: &str, arguments: &[String]) -> Vec<String> {
    pytest_keyword_values(executable, arguments)
        .unwrap_or_default()
        .into_iter()
        .map(|position| arguments[position].clone())
        .collect()
}

/// The argument positions holding a `-k` expression of `pytest` or
/// `python -m pytest`. pytest reads every `-k` before a `--` as its own
/// option, so a value-taking option before it cannot swallow it.
fn pytest_keyword_values(executable: &str, arguments: &[String]) -> Option<Vec<usize>> {
    let start = match executable {
        "pytest" | "py.test" => 0,
        name if python(name) => (arguments.get(..2)? == ["-m", "pytest"]).then_some(2)?,
        _ => return None,
    };
    let end = arguments
        .iter()
        .position(|argument| argument == "--")
        .unwrap_or(arguments.len());
    Some(
        (start..end)
            .filter(|&position| arguments[position] == "-k")
            .map(|position| position + 1)
            .filter(|&position| position < end)
            .collect(),
    )
}

/// Options of Vitest and Jest whose value filters collected tests by title.
const TEST_NAME_OPTIONS: &[&str] = &["-t", "--testNamePattern", "--test-name-pattern"];

/// The argument positions holding a test-name filter of a Vitest or Jest run
/// the contained runner recognises. A value that could be read as a file
/// operand instead (a path separator, or a leading `.` or `~`) is never
/// masked, so `vitest run -t .env` keeps its screen whatever the runner
/// makes of it. A `-t=value` spelling masks the whole word.
fn runner_test_name_values(segment: &CommandSegmentV1) -> Option<Vec<usize>> {
    let (tool, tail) = crate::contained_argv::contained_runner_invocation(&segment.tokens).ok()?;
    if !matches!(tool, "vitest" | "jest") || tail.len() > segment.arguments.len() {
        return None;
    }
    let start = segment.arguments.len() - tail.len();
    if segment.arguments[start..] != tail[..] {
        return None;
    }
    let end = segment.arguments[start..]
        .iter()
        .position(|argument| argument == "--")
        .map_or(segment.arguments.len(), |offset| start + offset);
    let mut masked = Vec::new();
    for position in start..end {
        let argument = segment.arguments[position].as_str();
        if TEST_NAME_OPTIONS.contains(&argument) {
            let value = position + 1;
            if value >= end || !title_filter(&segment.arguments[value]) {
                return None;
            }
            masked.push(value);
        } else if let Some((option, value)) = argument.split_once('=') {
            if TEST_NAME_OPTIONS.contains(&option) {
                if !title_filter(value) {
                    return None;
                }
                masked.push(position);
            }
        }
    }
    Some(masked)
}

/// Whether a test-name value reads only as a title pattern, never as a path.
fn title_filter(value: &str) -> bool {
    !value.is_empty() && !value.starts_with(['.', '~', '-']) && !value.contains(['/', '\\'])
}

fn python(name: &str) -> bool {
    name == "python"
        || name.strip_prefix("python3").is_some_and(|version| {
            version.is_empty()
                || version.strip_prefix('.').is_some_and(|minor| {
                    !minor.is_empty() && minor.bytes().all(|b| b.is_ascii_digit())
                })
        })
}

/// Whether every stage after `index` in its pipeline reads only its standard
/// input: a pipeline filter whose patterns may be masked, or `head`, `tail`
/// or `wc` with no operand.
fn later_stages_read_stdin_only(model: &CanonicalCommandV1, index: usize) -> bool {
    model.segments[index + 1..]
        .iter()
        .take_while(|segment| segment.pipeline_index > 0)
        .all(|segment| {
            super::filter_pattern_text::segment_without_patterns(segment).is_some()
                || trimmer(segment)
        })
}

/// `head`, `tail` or `wc` reading only its standard input, with or without
/// options. A bare stage carries no word that could hide shell syntax.
fn trimmer(segment: &CommandSegmentV1) -> bool {
    let plain = if segment.arguments.is_empty() {
        segment.pipeline_index > 0
            && segment.tokens.len() == 1
            && segment.environment_names.is_empty()
            && segment.wrapper_chain.is_empty()
            && !segment.path_overridden
    } else {
        super::filter_pattern_text::maskable_filter_segment(segment)
    };
    plain
        && match segment
            .executable
            .as_deref()
            .map(super::executable_basename)
        {
            Some("head" | "tail") => {
                super::safe_reads::safe_head_tail_stdin_arguments(&segment.arguments)
            }
            Some("wc") => super::safe_reads::safe_word_count_stdin_arguments(&segment.arguments),
            _ => false,
        }
}

#[cfg(test)]
#[path = "name_pattern_text_tests.rs"]
mod tests;
