//! One-shot terminal confirmation for the CLI's no-gate hook removal path.

use std::io::{self, BufRead, IsTerminal, Write};

use crate::guard_store_json::py_strip;

pub(crate) const COMMAND: &str = "hook-removal-presence";
pub(crate) const FEATURE: &str = "native-hook-removal-presence-v1";

const CONFIRMATION_PHRASE: &str = "remove guard hooks";
const NO_GATE_NOTICE: &str = "No local approval gate is configured, so Guard cannot ask for a password or authenticator code. Enable one in `hol-guard dashboard` under Settings > Approval gate to protect this action.";

// The Python CLI maps these exit statuses to its standard approval errors.
const CONFIRMED: i32 = 0;
const INTERACTIVE_REQUIRED: i32 = 3;
const DECLINED: i32 = 4;
const MISMATCH: i32 = 5;

pub(crate) fn run(affected: &str) -> i32 {
    let stdin = io::stdin();
    confirm(
        affected,
        stdin.is_terminal(),
        stdin.lock(),
        io::stdout().lock(),
        io::stderr().lock(),
    )
}

fn confirm(
    affected: &str,
    interactive: bool,
    mut input: impl BufRead,
    mut output: impl Write,
    mut diagnostics: impl Write,
) -> i32 {
    if !interactive {
        return INTERACTIVE_REQUIRED;
    }
    let prompted = writeln!(diagnostics, "{NO_GATE_NOTICE}")
        .and_then(|()| writeln!(diagnostics, "This will remove Guard hooks from: {affected}"))
        .and_then(|()| diagnostics.flush())
        .and_then(|()| write!(output, "Type \"{CONFIRMATION_PHRASE}\" to continue: "))
        .and_then(|()| output.flush());
    if prompted.is_err() {
        return DECLINED;
    }
    let mut line = String::new();
    match input.read_line(&mut line) {
        Ok(0) | Err(_) => DECLINED,
        Ok(_) if py_strip(&line).to_lowercase() == CONFIRMATION_PHRASE => CONFIRMED,
        Ok(_) => MISMATCH,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_non_terminal_cannot_confirm_and_receives_no_prompt() {
        let mut output = Vec::new();
        let mut diagnostics = Vec::new();
        assert_eq!(
            confirm(
                "codex",
                false,
                b"remove guard hooks\n".as_slice(),
                &mut output,
                &mut diagnostics
            ),
            INTERACTIVE_REQUIRED
        );
        assert!(output.is_empty());
        assert!(diagnostics.is_empty());
    }

    #[test]
    fn a_terminal_confirms_only_the_normalized_phrase_and_treats_eof_as_declined() {
        for (input, expected) in [
            ("\u{1c} REMOVE GUARD HOOKS \r\n", CONFIRMED),
            ("remove guard hooks\ntrailing input", CONFIRMED),
            ("remove guard hooks now\n", MISMATCH),
            ("\n", MISMATCH),
            ("", DECLINED),
        ] {
            let mut output = Vec::new();
            let mut diagnostics = Vec::new();
            assert_eq!(
                confirm(
                    "codex",
                    true,
                    input.as_bytes(),
                    &mut output,
                    &mut diagnostics
                ),
                expected
            );
            assert_eq!(
                output.as_slice(),
                b"Type \"remove guard hooks\" to continue: "
            );
            assert_eq!(
                diagnostics.as_slice(),
                format!("{NO_GATE_NOTICE}\nThis will remove Guard hooks from: codex\n").as_bytes()
            );
        }
    }
}
