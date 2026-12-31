//! Words that end a step the shell is already running.
//!
//! `exit`, `break` and `continue` decide which later step runs. They name no
//! program, open no file and run no code of their own, so each one is read
//! here on its own operand rather than through the executable proofs.

/// `true`, `false` and `:` only set the status the next `&&`, `||` or `if`
/// reads.
pub(super) fn status_word(name: &str) -> bool {
    matches!(name, "true" | "false" | ":")
}

/// Every word here opens no path, so the directory it runs in changes nothing.
pub(super) fn flow_word(name: &str) -> bool {
    status_word(name) || matches!(name, "exit" | "break" | "continue")
}

/// A bare `:` does nothing. With an operand it is how a script assigns a
/// default (`: "${DIR:=/tmp}"`), and a POSIX shell keeps an assignment written
/// in front of it, so neither form is the null command.
pub(super) fn safe_null_command(segment: &crate::CommandSegmentV1) -> bool {
    segment.arguments.is_empty()
        && segment.environment_names.is_empty()
        && segment.text.trim() == ":"
}

/// Whether a `${NAME=word}` or `${NAME:=word}` in `text` may assign a variable.
/// `true "${PATH:=/tmp/tools}"; ls` prints nothing, yet the next step may then
/// find its program in the folder the operand named. Single quotes and a
/// backslash keep the characters literal. A subscript such as `${PATH[0+0]:=x}`
/// and the flags zsh takes before a name are not worked out, so any `=` after
/// one counts.
pub(super) fn expansion_assigns(text: &str) -> bool {
    let (mut single, mut double, mut escaped) = (false, false, false);
    for (at, character) in text.char_indices() {
        if std::mem::take(&mut escaped) {
            continue;
        }
        match character {
            '\\' if !single => escaped = true,
            '\'' if !double => single = !single,
            '"' if !single => double = !double,
            '$' if !single && text[at..].starts_with("${") => {
                let body = text[at + 2..].trim_start_matches(|c: char| {
                    c.is_ascii_alphanumeric() || matches!(c, '_' | '!' | '@' | '*')
                });
                // `${#NAME}` is a length: it ends at its brace and assigns nothing.
                let length = body.strip_prefix('#').is_some_and(|name| {
                    name.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_')
                        .starts_with('}')
                });
                if length && text[at + 2..].starts_with('#') {
                    continue;
                }
                let unread = body.starts_with(['[', '(', '~', '^', '#', '+']);
                if body.trim_start_matches(':').starts_with('=') || (unread && body.contains('=')) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

/// `exit` with no operand or a literal status ends the shell running the
/// command and touches nothing else. In `rg -n TODO notes.md && exit 1 || true`
/// it only decides which later step runs, and each of those steps carries its
/// own proof.
pub(super) fn safe_exit_arguments(arguments: &[String]) -> bool {
    match arguments {
        [] => true,
        [status] => {
            (1..=3).contains(&status.len()) && status.bytes().all(|byte| byte.is_ascii_digit())
        }
        _ => false,
    }
}

/// `break` and `continue` end or restart the iteration the shell is already
/// running and reach nothing outside it.
///
/// A retry writes them: `for i in 1 2 3; do curl -sf "$URL" && break; sleep 1;
/// done` asks a question until it answers and then stops asking. The question
/// carries its own proof, and the word that stops the loop names no program,
/// opens no file and runs no code of its own -- outside a loop the shell
/// either refuses it or does nothing at all.
///
/// The optional operand is the number of enclosing loops to leave. It is a
/// literal count, so an expansion or any other word is some other reading.
/// `0` is not a count: `break 0` is an error in every shell this models.
pub(super) fn safe_loop_control_arguments(arguments: &[String]) -> bool {
    match arguments {
        [] => true,
        [level] => {
            (1..=2).contains(&level.len())
                && level.bytes().all(|byte| byte.is_ascii_digit())
                && !level.starts_with('0')
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    fn arguments(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn a_bare_or_literal_status_exit_is_inert() {
        for values in [&[][..], &["0"], &["1"], &["255"]] {
            assert!(super::safe_exit_arguments(&arguments(values)), "{values:?}");
        }
    }

    #[test]
    fn an_exit_operand_that_is_not_a_literal_status_stays_reviewed() {
        for values in [
            &["$STATUS"][..],
            &["$(rm -rf build)"],
            &["-1"],
            &["1000"],
            &[""],
            &["1", "2"],
        ] {
            assert!(
                !super::safe_exit_arguments(&arguments(values)),
                "{values:?}"
            );
        }
    }

    #[test]
    fn a_bare_or_counted_loop_control_is_inert() {
        for values in [&[][..], &["1"], &["2"], &["99"]] {
            assert!(
                super::safe_loop_control_arguments(&arguments(values)),
                "{values:?}"
            );
        }
    }

    #[test]
    fn a_loop_control_operand_that_is_not_a_literal_count_stays_reviewed() {
        for values in [
            &["$LEVEL"][..],
            &["$(rm -rf build)"],
            &["0"],
            &["01"],
            &["-1"],
            &["100"],
            &[""],
            &["1", "2"],
        ] {
            assert!(
                !super::safe_loop_control_arguments(&arguments(values)),
                "{values:?}"
            );
        }
    }
}
