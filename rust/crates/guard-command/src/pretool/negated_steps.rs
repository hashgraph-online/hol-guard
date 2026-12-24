//! A command list with negated steps, read as the steps it runs.
//!
//! `test -s notes.md && ! grep -q draft notes.md` runs the same two programs
//! as the list without the `!`. The `!` turns one step's outcome around; it
//! adds no program, no word and no redirect.
//!
//! The outcome still decides what runs next when a `&&` or a `||` follows, so
//! the step after such a negation is joined with `;` and is judged as one that
//! runs. That alone would let a later step lean on work that never happened:
//! `! grep -q x a && printf ls > s.sh; sh s.sh` runs whatever `s.sh` held
//! before whenever `grep` finds its word. Two rules keep that out:
//!
//! - A negated step that something follows has to be a question, a program that
//!   only reads and answers. What comes next then finds the same files whether
//!   the step failed or not.
//! - A step that may be skipped while a later one still runs has to be a
//!   question or a message too.
//!
//! Every other step keeps its text, its order and the separator behind it.
//! Text outside the plain list grammar gives `None` and keeps its review.

use crate::parser_executables::is_shell_control_keyword;
use crate::pretool::control_flow_chain::changes_shell_state;
use crate::pretool::for_loop_unroll::body::{body_items_keeping_substitutions, pipeline_stages};
use crate::pretool::guard_diagnostics::names_launcher;
use crate::pretool::headless_browser_reads::quiet_redirects_only;

const MAX_COMMAND_BYTES: usize = 8192;

/// Programs that read, answer with their output or their exit status, and
/// leave nothing behind, and the two that print a message.
const LEAVES_NOTHING: [&str; 18] = [
    "[", "cat", "cmp", "cut", "diff", "echo", "egrep", "false", "fgrep", "grep", "head", "jq",
    "ls", "rg", "tail", "test", "true", "wc",
];

/// The Git reads that answer a question about the repository.
const GIT_QUESTIONS: [&str; 5] = ["diff", "grep", "ls-files", "rev-parse", "status"];

/// The list `command` runs with each `!` taken off, or `None` when it negates
/// no step, or when dropping the `!` could change what a later step finds. A
/// blank the shell keeps in a word, such as a no-break space, is not read.
pub(super) fn unnegated(command: &str) -> Option<String> {
    let command = command.trim_matches([' ', '\n', '\t']);
    if command.len() > MAX_COMMAND_BYTES
        || !command.contains('!')
        || command
            .chars()
            .any(|c| (c.is_control() || c.is_whitespace()) && !matches!(c, ' ' | '\n' | '\t'))
        || names_launcher(command)
    {
        return None;
    }
    let text = format!("{command}; esac");
    let (items, _, rest) = body_items_keeping_substitutions(&text, &["esac"])?;
    if items.len() < 2 || !rest.is_empty() || !items.iter().any(|(item, _)| negated(item).is_some())
    {
        return None;
    }
    let mut list = String::with_capacity(command.len());
    let mut remaining = items.as_slice();
    while !remaining.is_empty() {
        let end = remaining.iter().position(|(_, after)| *after == "; ")?;
        let (chain, later) = remaining.split_at(end + 1);
        push_chain(&mut list, chain, later.is_empty())?;
        remaining = later;
    }
    list.truncate(list.len().checked_sub("; ".len())?);
    Some(list)
}

/// Write out one run of steps joined by `&&` and `||`. `is_last` says that
/// nothing comes after it.
fn push_chain(list: &mut String, chain: &[(String, &'static str)], is_last: bool) -> Option<()> {
    let end = chain.len() - 1;
    let turned = chain[..end]
        .iter()
        .position(|(item, _)| negated(item).is_some());
    // With only `&&` behind the negation and nothing behind the chain, a step
    // that is skipped ends the list, so no later step can miss its work.
    let settled = is_last
        && turned.is_some_and(|at| chain[at..end].iter().all(|(_, after)| *after == " && "));
    for (index, (item, after)) in chain.iter().enumerate() {
        let negated = negated(item);
        let step = negated.unwrap_or(item);
        // A loop runs its steps again and `[[ a && b ]]` is one step, so
        // neither is a plain list.
        let head = step.split_whitespace().next()?;
        if head.starts_with('!') || is_shell_control_keyword(head) {
            return None;
        }
        let may_be_missed = !settled && turned.is_some_and(|at| index > at);
        if (negated.is_some() || may_be_missed)
            && !(is_last && index == end)
            && !leaves_nothing(step)
        {
            return None;
        }
        list.push_str(step);
        list.push_str(if negated.is_some() { "; " } else { after });
    }
    Some(())
}

/// The step behind a `!`, which is a reserved word only when it stands alone.
fn negated(item: &str) -> Option<&str> {
    let rest = item.trim_start().strip_prefix('!')?;
    rest.starts_with([' ', '\t']).then(|| rest.trim())
}

/// Whether later steps find the same files and the same shell whether this
/// step ran or not.
fn leaves_nothing(step: &str) -> bool {
    // `$(…)` runs a program of its own, and `${x:=…}` and `$[x=…]` set a name.
    !["$(", "${", "$["].iter().any(|open| step.contains(open))
        && !changes_shell_state(step)
        && writes_no_file(step)
        && pipeline_stages(step).is_some_and(|stages| {
            stages.into_iter().all(|stage| {
                let mut words = stage.split_whitespace();
                let Some(program) = words.next() else {
                    return false;
                };
                let asks = if program == "git" {
                    words
                        .next()
                        .is_some_and(|verb| GIT_QUESTIONS.contains(&verb))
                } else {
                    LEAVES_NOTHING.contains(&program)
                };
                asks && !does_more(program, words)
            })
        })
}

/// Whether an option among `words` has a reader write a file, run another
/// program or set a name. The shell takes quotes and backslashes out, so
/// `--outp\ut` is `--output`, and Git knows an option by the start of its name.
/// What a `$name` stands for may be such an option.
fn does_more<'a>(program: &str, mut words: impl Iterator<Item = &'a str>) -> bool {
    words.any(|word| {
        let word = word.replace(['\'', '"', '\\'], "");
        let short = word.starts_with('-') && !word.starts_with("--");
        match program {
            "git" => {
                let long = ["--ou", "--op", "$"].iter().any(|part| word.contains(part));
                long || (short && word.contains('O'))
            }
            "rg" => ["--pre", "--hostname-bin", "$"]
                .iter()
                .any(|part| word.contains(part)),
            // `test -v 'a[x=1]'` reads the subscript as arithmetic and sets `x`.
            "[" | "test" => word == "-v" || word == "-R" || word.contains('['),
            _ => false,
        }
    })
}

/// Whether every redirect the shell reads in this step discards or merges its
/// output. A `>` inside quotes, as in `grep -q '<h1>' index.html`, is text.
fn writes_no_file(step: &str) -> bool {
    let mut bare = String::with_capacity(step.len());
    let mut chars = step.chars();
    while let Some(character) = chars.next() {
        match character {
            '\\' => {
                chars.next();
                bare.push('_');
            }
            // `$'…'` has escapes of its own, so its end is not looked for, and
            // `$"…"` is a word without its `$`.
            '\'' | '"' if bare.ends_with('$') => return false,
            '\'' => {
                if !chars.any(|quoted| quoted == '\'') {
                    return false;
                }
                bare.push('_');
            }
            '"' => {
                loop {
                    match chars.next() {
                        None => return false,
                        Some('"') => break,
                        Some('\\') => {
                            chars.next();
                        }
                        Some(_) => {}
                    }
                }
                bare.push('_');
            }
            other => bare.push(other),
        }
    }
    quiet_redirects_only(&bare)
}

#[cfg(test)]
#[path = "negated_steps_tests.rs"]
mod tests;
