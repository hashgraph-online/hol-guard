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
//! - Changing a conditional separator requires every nonterminal step of
//!   that chain (and its end if another chain follows) to leave no state.
//!   A skipped prefix must not supply state to a newly reached successor.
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
const LEAVES_NOTHING: [&str; 17] = [
    "cat", "cmp", "cut", "diff", "echo", "egrep", "false", "fgrep", "grep", "head", "jq", "ls",
    "pgrep", "ps", "tail", "true", "wc",
];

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
    let turned = chain[..end].iter().any(|(item, _)| negated(item).is_some());
    for (index, (item, after)) in chain.iter().enumerate() {
        let negated = negated(item);
        let step = negated.unwrap_or(item);
        // A loop runs its steps again and `[[ a && b ]]` is one step, so
        // neither is a plain list.
        let head = step.split_whitespace().next()?;
        if head.starts_with('!') || is_shell_control_keyword(head) {
            return None;
        }
        if (negated.is_some() || turned) && !(is_last && index == end) && !leaves_nothing(step) {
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
    !changes_shell_state(step)
        && writes_no_file(step)
        && pipeline_stages(step).is_some_and(|stages| {
            stages.into_iter().all(|stage| {
                let mut words = stage.split_whitespace();
                let Some(program) = words.next() else {
                    return false;
                };
                if program == "test" {
                    // A finite unary test grammar, not arbitrary options.
                    // Bash's variable-existence operators can evaluate an
                    // array subscript as arithmetic in the caller's shell.
                    let Some(operator) = words.next() else {
                        return false;
                    };
                    if !matches!(operator, "-s" | "-f" | "-e" | "-d" | "-n" | "-z") {
                        return false;
                    }
                    // writes_no_file already refused expansions and all but
                    // the three compact quiet redirects. Count the program's
                    // actual words using the same quote/escape-aware parser
                    // as the command model. A literal redirect-like word
                    // remains an operand, even beside a real redirection.
                    crate::parser_segments::received_words(stage, false).is_ok_and(|received| {
                        let mut argv = received.iter().filter_map(|(_, word)| word.as_deref());
                        argv.next() == Some("test")
                            && argv.next() == Some(operator)
                            && argv.next().is_some()
                            && argv.next().is_none()
                    })
                } else if program == "kill" {
                    // Signal 0 only asks whether the process is there.
                    let quiet =
                        |word: &&str| !matches!(*word, "2>/dev/null" | ">/dev/null" | "2>&1");
                    let mut words = words.filter(quiet).peekable();
                    words.next() == Some("-0")
                        && words.peek().is_some()
                        && words.all(|pid| pid.bytes().all(|b| b.is_ascii_digit()))
                } else {
                    // Git questions can refresh the index or invoke configured
                    // programs. Ripgrep can prepend a configured preprocessor.
                    // Their ordinary command proofs still run, but neither is
                    // evidence that a skipped step leaves no state.
                    LEAVES_NOTHING.contains(&program)
                }
            })
        })
}

/// Whether the step has no argument expansions and every redirect only
/// discards or merges output. A `>` inside quotes is literal text.
fn writes_no_file(step: &str) -> bool {
    let mut bare = String::with_capacity(step.len());
    let mut chars = step.chars();
    while let Some(character) = chars.next() {
        match character {
            '\\' => {
                if matches!(chars.next(), None | Some('\n')) {
                    return false;
                }
                bare.push('_');
            }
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
                            if matches!(chars.next(), None | Some('\n')) {
                                return false;
                            }
                        }
                        Some('$' | '`') => return false,
                        Some(_) => {}
                    }
                }
                bare.push('_');
            }
            // An expansion can supply an option or another word independently
            // of what the source's whitespace-separated pieces say.
            '$' | '`' | '*' | '?' | '[' | '{' | '}' | '~' => return false,
            other => bare.push(other),
        }
    }
    quiet_redirects_only(&bare)
}

#[cfg(test)]
#[path = "negated_steps_tests.rs"]
mod tests;
