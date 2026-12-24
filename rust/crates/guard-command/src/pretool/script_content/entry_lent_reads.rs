//! A Python program's full paths into what its run is lent
//! ([`crate::contained_box_view::lends`]), read as paths in the workspace.
//!
//! Only a whole string literal counts, plain and with no prefix: the path is
//! then the one the literal spells. A formatted string, an escape or a path
//! the run is not lent stays as written and is judged as any outside path is.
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
        // Added to something before it, the text is not a path from the root.
        if program[..start].trim_end().ends_with(['+', '%'])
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
