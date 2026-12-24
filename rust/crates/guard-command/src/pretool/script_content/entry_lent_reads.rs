//! A Python program's full paths into what its run is lent
//! ([`crate::contained_box_view::lends`]), read as paths in the workspace.
//!
//! Only a whole string literal counts, plain and with no prefix: the path is
//! then the one the literal spells. A formatted string, an escape or a path
//! the run is not lent stays as written and is judged as any outside path is,
//! and so does a literal that is only part of a longer text.
//! What the program does with the path is not excused here. The screens that
//! find a write, a delete or a started program read the program as written.

use std::borrow::Cow;

use super::host_reach;

pub(super) fn as_local(program: &str) -> Cow<'_, str> {
    let mut local = String::new();
    let mut kept = 0;
    for (start, end) in host_reach::literal_spans(program) {
        let literal = &program[start..end];
        let Some(path) = plain_path(literal) else {
            continue;
        };
        if is_part_of_a_text(&program[..start], &program[end..])
            || !crate::contained_box_view::lends(path)
        {
            continue;
        }
        let quote = &literal[..1];
        local.push_str(&program[kept..start]);
        local.push_str(&format!("{quote}lent{path}{quote}"));
        kept = end;
    }
    if kept == 0 {
        return Cow::Borrowed(program);
    }
    local.push_str(&program[kept..]);
    Cow::Owned(local)
}

/// Whether the literal between `before` and `after` is joined to another text
/// or changed before it is used, so the path it spells is not the one opened.
fn is_part_of_a_text(before: &str, after: &str) -> bool {
    let blank = |c: char| c.is_whitespace() || c == '\\';
    let mut before = before.trim_end_matches(blank);
    let mut after = after.trim_start_matches(blank);
    if after.starts_with(['.', '[']) {
        return true;
    }
    loop {
        if before.ends_with(['+', '%', '*', '"', '\''])
            || after.starts_with(['+', '%', '*', '"', '\'', '#'])
        {
            return true;
        }
        // Brackets of its own, not those of a call, change nothing.
        let (Some(outer), Some(rest)) = (before.strip_suffix('('), after.strip_prefix(')')) else {
            return false;
        };
        let called = |c: char| c.is_alphanumeric() || "_)]".contains(c);
        before = outer.trim_end_matches(blank);
        if before.ends_with(called) {
            return false;
        }
        after = rest.trim_start_matches(blank);
        if after.starts_with(['.', '[']) {
            return true;
        }
    }
}

/// The full path a literal such as `'/work/other/a.csv'` spells.
fn plain_path(literal: &str) -> Option<&str> {
    let quote = literal.chars().next().filter(|c| matches!(c, '\'' | '"'))?;
    let path = literal.strip_prefix(quote)?.strip_suffix(quote)?;
    (path.starts_with('/')
        && path
            .chars()
            .all(|c| c.is_alphanumeric() || "/_-.+@*?".contains(c)))
    .then_some(path)
}
