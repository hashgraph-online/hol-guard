//! The value producers of a loop, projected once the loop is written out.
//!
//! A loop over plain words whose body labels a read of each word, such as
//! `for f in a b; do echo "$f: $(head -1 $f)"; done`, opens as the list it
//! unrolls to: the substitutions there read the written words, which the
//! stand-ins judge one by one. A `~/` word unrolls only while the shell's
//! HOME is the declared home. A conditional or polling loop opens as the
//! steps written inside it.

use super::{inert, lex};
use crate::pretool::{quoted_brackets, PathContext};

/// `command` unrolled, with its value producers projected; `None` when no loop
/// opens or `allowed` refuses a producer inside it.
pub(super) fn project(
    command: &str,
    context: PathContext<'_>,
    allowed: impl Fn(&str) -> bool,
) -> Option<String> {
    let home = context.home_dir.filter(|_| context.shell_home_matches);
    let masked = crate::shell_comment_lines::mask_comments(command);
    let steps = |raw: &str, masked: &str| {
        crate::pretool::for_loop_unroll::unroll_at(raw, home)
            .or_else(|| crate::pretool::control_flow_chain::flattened_poll(masked))
    };
    let unrolled: String = crate::pretool::listed_commits::rewritten(&masked, home)
        .or_else(|| steps(command, &masked))
        .or_else(|| quoted_brackets::reread(&masked, |text| steps(text, text)))
        .or_else(|| crate::pretool::for_loop_glob_words::unrolled(command, context, home))?;
    // A name the body sets to a plain word is dropped later, once every read
    // of it is written out. A list that still holds a substitution is one
    // whose producer was refused, so it stays closed.
    inert::project(&unrolled, allowed).or_else(|| {
        (lex::sets_a_name(&unrolled) && !unrolled.contains("$(") && !unrolled.contains('`'))
            .then_some(unrolled)
    })
}
