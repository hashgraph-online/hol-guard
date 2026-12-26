//! The proven reads a command runs before its only `cd`.

use super::super::super::{executable_basename, PathContext};
use super::super::exact_safe_segment_with_context;
use super::cwd_read_executable;
use crate::CanonicalCommandV1;

/// The command from its only `cd` onward, when everything before that `cd`
/// is a proven read that neither depends on nor changes the directory or Git
/// state the rest reads. `ls /tmp/a && cd /tmp/a/app && git status` and
/// `sleep 30; cd /tmp/a/app && git status` then get the same decision as
/// `cd /tmp/a/app && git status`: after `;` the `cd` runs whatever the prefix
/// returned, and the rest still runs only once it succeeded. A fallback such as
/// `ls /tmp/a/x || echo none; cd /tmp/a/app && git status` is the same. The prefix keeps its
/// own proof against the original directory; Git segments stay out of it so
/// the Git execution floor always sees every Git read with its directory.
///
/// `test -f a && cd sub; cat b` is different when the test fails: the shell
/// skips the `cd` and still runs `cat b`, in the starting folder. Those later
/// steps must be proven there too; see [`runs_without_the_cd`].
pub(in crate::pretool) fn after_read_prefix(
    model: &CanonicalCommandV1,
    context: PathContext<'_>,
) -> Option<CanonicalCommandV1> {
    if model.confidence != "exact" || model.path_overridden || !model.wrapper_chain.is_empty() {
        return None;
    }
    let mut changes = model
        .segments
        .iter()
        .enumerate()
        .filter(|(_, segment)| segment.executable.as_deref() == Some("cd"));
    let (start, _) = changes.next()?;
    if start == 0 || changes.next().is_some() {
        return None;
    }
    for index in 1..=start {
        // A `||` inside the prefix only picks which proven read runs. Right
        // before the `cd` it would group as `(<prefix> || cd <dir>) && <rest>`
        // and run the rest in the starting folder, and a `|` there runs the
        // `cd` in a subshell.
        let last = index == start;
        let separator = separator(model, index)?;
        let separator = separator.as_str();
        if (last && matches!(separator, "|" | "||"))
            || !matches!(separator, "&&" | "|" | ";" | "||")
        {
            return None;
        }
    }
    let proven = model.segments[..start].iter().all(|segment| {
        segment.environment_names.is_empty()
            && segment.wrapper_chain.is_empty()
            && !segment.path_overridden
            // `$((PATH=10))` assigns as it expands, which the steps after the
            // `cd` would see.
            && !super::super::super::shell_arithmetic::arithmetic_assigns(&segment.text)
            && segment
                .executable
                .as_deref()
                .is_some_and(|executable| executable_basename(executable) != "git")
            && cwd_read_executable(segment.executable.as_deref())
            && exact_safe_segment_with_context(model, segment, false, context)
    });
    if !proven {
        return None;
    }
    if separator(model, start)? == "&&" && !always_succeeds(model, start - 1, start) {
        let mut later = (start + 1..model.segments.len())
            .skip_while(|index| !runs_without_the_cd(model, *index));
        if later.any(|index| !safe_where_it_started(model, index, context)) {
            return None;
        }
    }
    let mut rest = model.clone();
    rest.segments = model.segments[start..].to_vec();
    Some(rest)
}

/// The operator between the segment at `index` and the one before it.
fn separator(model: &CanonicalCommandV1, index: usize) -> Option<String> {
    let (previous, next) = (&model.segments[index - 1], &model.segments[index]);
    let length = next.span.start.checked_sub(previous.span.end)?;
    // Parser spans count Unicode characters, not UTF-8 byte offsets.
    let text: String = model
        .normalized_text
        .chars()
        .skip(previous.span.end)
        .take(length)
        .collect();
    Some(super::super::super::safe_reads::joiner(&text).to_owned())
}

/// `&&` and `|` carry a skipped `cd` forward, so what they join is skipped
/// with it. After any other operator the shell runs the step either way.
fn runs_without_the_cd(model: &CanonicalCommandV1, index: usize) -> bool {
    !separator(model, index).is_some_and(|text| matches!(text.as_str(), "&&" | "|"))
}

/// Whether the list that ends at `index` returns success whatever its
/// commands find, so the `cd` at `cd` behind its `&&` always runs.
///
/// A heading such as `echo status` cannot fail, and `test -d sub` holds when
/// `sub` is the very folder the `cd` names, which was verified to exist.
fn always_succeeds(model: &CanonicalCommandV1, index: usize, cd: usize) -> bool {
    let segment = &model.segments[index];
    let folder = model.segments[cd].arguments.first().map(String::as_str);
    let words: Vec<&str> = segment.arguments.iter().map(String::as_str).collect();
    let succeeds = match (segment.executable.as_deref(), words.as_slice()) {
        (Some("echo" | "true" | ":"), _) | (Some("pwd"), []) => true,
        (Some("test"), ["-d" | "-e", name]) | (Some("["), ["-d" | "-e", name, "]"]) => {
            Some(*name) == folder
        }
        _ => false,
    };
    succeeds
        && (index == 0
            || match separator(model, index).as_deref() {
                // `a || echo none` succeeds through one side or the other.
                Some(";" | "||") => true,
                Some("&&") => always_succeeds(model, index - 1, cd),
                _ => false,
            })
}

/// Whether the step at `index` is also a proven read in the folder the
/// command started in. A Git read is proven against the repository of one
/// folder, so it cannot be answered for both.
fn safe_where_it_started(
    model: &CanonicalCommandV1,
    index: usize,
    context: PathContext<'_>,
) -> bool {
    let segment = &model.segments[index];
    segment
        .executable
        .as_deref()
        .is_some_and(|name| executable_basename(name) != "git")
        && exact_safe_segment_with_context(model, segment, false, context)
}
