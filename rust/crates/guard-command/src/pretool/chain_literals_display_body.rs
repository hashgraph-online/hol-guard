//! Whether a display slot's inner command expands anything of its own.
//!
//! The inner command is judged as a command of its own, so the slot refuses
//! one whose text the shell would change first: a parameter, an arithmetic
//! expansion or a substitution. A `$` inside single quotes is none of these.
//! The shell passes it to the program unchanged, so `gh pr checks 12 | awk
//! '{print $2}'` runs with the same words whether it stands alone or inside
//! the slot.
//!
//! The scan follows the shell's quoting: a backslash outside single quotes
//! escapes the next character, a single quote outside double quotes opens or
//! closes a literal run, and a double quote outside single quotes opens or
//! closes a run where `$` still expands, except the one the closing quote
//! follows (`grep -c "end$"`). Any other `$` outside a single-quoted run
//! counts, escaped or not, so `$'...'`, `$"..."`, `"$x"` and `\$x` all keep
//! the refusal. So does a single quote that never closes, where the scan
//! cannot know what the shell would read.

/// Whether `body` holds a `$` the shell could read as an expansion, or
/// quoting this scan cannot close.
pub(super) fn expands(body: &str) -> bool {
    let (mut single, mut double, mut escaped) = (false, false, false);
    let characters: Vec<char> = body.chars().collect();
    for (index, &character) in characters.iter().enumerate() {
        if escaped {
            escaped = false;
            if character == '$' {
                return true;
            }
            continue;
        }
        match character {
            '\\' if !single => escaped = true,
            '\'' if !double => single = !single,
            '"' if !single => double = !double,
            // `"x$"` ends with a plain `$`: the quote after it closes the run.
            '$' if double && characters.get(index + 1) == Some(&'"') => {}
            '$' if !single => return true,
            _ => {}
        }
    }
    single || double || escaped
}

#[cfg(test)]
mod tests {
    use super::expands;

    #[test]
    fn single_quoted_dollars_are_plain_characters() {
        for body in [
            "gh pr checks 12 --repo example-org/widgets | awk '{print $2}'",
            "grep -c '^M$' notes.txt",
            "printf '%s' '$HOME'",
            "awk '$2==\"pending\"' checks.txt",
            "git log -1 --format=%h",
            "grep -c \"end$\" notes.txt",
        ] {
            assert!(!expands(body), "{body}");
        }
    }

    #[test]
    fn expansions_and_unclosed_quotes_keep_the_refusal() {
        for body in [
            "cat $HOME/notes.txt",
            "echo \"$USER\"",
            "printf $'\\x41'",
            "echo $\"text\"",
            "echo \\$HOME",
            "echo \"it's $x\"",
            "echo \"$\"$HOME",
            "echo $((1+2))",
            "cat $(ls)",
            "awk '{print $2}",
            "echo \"open",
            "echo trailing\\",
        ] {
            assert!(expands(body), "{body}");
        }
    }
}
