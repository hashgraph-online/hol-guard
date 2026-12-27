//! Whether a segment of a command can put a file where a missing search root
//! is. The screen above asks it before it admits a root nothing is at, so the
//! answer has to hold for every program the segment can start.

use crate::CommandSegmentV1;

/// A peer that cannot create a filesystem entry: no output redirect beyond
/// `/dev/null`, and a program that only changes directory, prints, or opens
/// paths to read them. `ln -s <dir> <repo>/cfg && grep -rn . <repo>/cfg/` is
/// the shape this refuses, because `ln` puts a tree where the proof measured
/// nothing. `grep -rln needle app; cat notes.md` is the shape it admits: an
/// agent sweeps for a name it guessed at and prints a file it knows is there,
/// and without the redirect already refused above, `cat` can no more create
/// the missing root than `cd` or `echo` can.
pub(in crate::pretool) fn creates_nothing(segment: &CommandSegmentV1) -> bool {
    if !redirects_to_no_file(segment) {
        return false;
    }
    match segment.executable.as_deref() {
        Some("cd") => true,
        // A GitHub CLI read prints what it fetches and names no local path:
        // `gh api <logs>` or `gh pr view 7`. `--cache` keeps a response on
        // disk, and `gh run view --log` / `--log-failed` saves the run's log
        // archive in a local cache, so both are left out.
        Some("gh") => {
            crate::pretool::chain_temporary::gh_read(segment)
                && !segment.arguments.iter().any(|argument| {
                    argument.starts_with("--cache") || argument.starts_with("--log")
                })
        }
        Some(executable) => {
            reads_only(executable)
                || pathless_builtin(executable)
                // A `sed` or `find` whose script or expression is screened
                // to write nothing, with every word reaching it as written.
                // No home is trusted here, so a `~` or `$HOME` word refuses.
                || crate::pretool::write_free_steps::writes_nothing(
                    segment,
                    crate::pretool::PathContext::default(),
                )
                || (segment.pipeline_index > 0
                    && crate::pretool::segment_proof::stdin_filter_segment(segment))
        }
        None => false,
    }
}

/// No output redirect beyond `/dev/null`, no wrapper and no changed `PATH`,
/// so the shell itself creates no file and the program is the one named.
pub(in crate::pretool) fn redirects_to_no_file(segment: &CommandSegmentV1) -> bool {
    let text = ["2>&1", "2>/dev/null", ">/dev/null"]
        .iter()
        .fold(segment.text.clone(), |text, quiet| text.replace(quiet, ""));
    !without_single_quoted(&text).contains('>')
        && segment.wrapper_chain.is_empty()
        && !segment.path_overridden
}

/// The text with every single-quoted span removed. Nothing inside single
/// quotes is a redirect, so `grep -o '<title>.*</title>'` names no output
/// file. A quote inside double quotes is an ordinary character, and a
/// backslash outside single quotes escapes the next one, so neither opens a
/// span. An unclosed span keeps the rest of the text.
fn without_single_quoted(text: &str) -> String {
    let mut kept = String::with_capacity(text.len());
    let mut span = String::new();
    let (mut double, mut single, mut escaped) = (false, false, false);
    for c in text.chars() {
        if single {
            span.push(c);
            if c == '\'' {
                single = false;
                span.clear();
            }
            continue;
        }
        if escaped {
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == '"' {
            double = !double;
        } else if c == '\'' && !double {
            single = true;
            span.push(c);
            continue;
        }
        kept.push(c);
    }
    kept + &span
}

/// A program that opens the paths it is given only to read them, and writes
/// what it finds to standard output. None of them takes an option that names
/// a file to write, so the redirect screen above is the whole write surface.
///
/// That last condition is what keeps the list short rather than the reading
/// itself. `sed` and `awk` read a named file and print it, but `sed -i` and
/// `print > "name"` both put bytes on disk; `sort -o`, `uniq OUT`, macOS
/// `base64 -o` and `file -C` each name an output file as an ordinary operand
/// or option. A command whose write surface is wider than the redirect screen
/// does not belong here even when the spelling in hand only reads.
fn reads_only(executable: &str) -> bool {
    matches!(
        executable,
        "basename"
            | "cat"
            | "cut"
            | "diff"
            | "dirname"
            | "du"
            | "echo"
            | "egrep"
            | "fgrep"
            | "grep"
            | "head"
            | "jq"
            | "ls"
            | "nl"
            | "printf"
            | "pwd"
            | "readlink"
            | "realpath"
            | "rg"
            | "stat"
            | "tail"
            | "test"
            | "tr"
            | "true"
            | "wc"
    )
}

/// A program that writes nothing and opens no path: its operands are words it
/// prints or compares, never names it creates. Without a redirect, which the
/// caller has already refused, it cannot put an entry where a missing root is.
fn pathless_builtin(executable: &str) -> bool {
    matches!(
        crate::pretool::executable_basename(executable),
        "echo" | "printf" | "pwd" | "true" | "false" | ":"
    )
}

#[cfg(test)]
mod tests {
    use super::without_single_quoted;

    #[test]
    fn only_single_quoted_spans_drop() {
        assert_eq!(without_single_quoted("grep -o '<t>.*</t>' a"), "grep -o  a");
        assert_eq!(
            without_single_quoted("echo \"it's\" > out"),
            "echo \"it's\" > out"
        );
        assert_eq!(without_single_quoted("echo \\' > out"), "echo \\' > out");
        assert_eq!(
            without_single_quoted("echo 'open > out"),
            "echo 'open > out"
        );
    }
}
