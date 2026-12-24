//! Whether a command's `$` is one the shell, or the program it starts,
//! expands. Pattern tools read `$` as program text, and a `$` that ends its
//! word is a regular expression anchor (`go test -run '^$'`), not an expansion.

/// Text tools whose programs use `$` as an anchor or a field reference.
const PATTERN_TOOLS: &[&str] = &[
    "awk", "gawk", "mawk", "nawk", "sed", "grep", "egrep", "fgrep", "rg", "jq",
];

/// Programs that never expand `$` in their own arguments: Git records a
/// commit, tag or merge message as the bytes it receives.
const LITERAL_ARGUMENT_TOOLS: &[&str] = &["git"];

/// A `$` the shell expands. Inside single quotes it is literal, and a pattern
/// tool reads it as program text (`awk '/x$/{f=1}'`). Any other tool may hand
/// its arguments to a shell or expand them itself, so a `$` counts there
/// unless no shell could read a name, a parameter or a substitution after it
/// ([`trailing_dollar`]).
pub(in crate::pretool) fn expands_variable(text: &str, name: &str) -> bool {
    let characters: Vec<char> = text.chars().collect();
    let pattern_tool = PATTERN_TOOLS.contains(&name);
    let literal_tool = LITERAL_ARGUMENT_TOOLS.contains(&name);
    let mut single = false;
    let mut double = false;
    let mut escaped = false;
    for (index, current) in characters.iter().enumerate() {
        if escaped {
            escaped = false;
            let literal = pattern_tool
                || trailing_dollar(&characters, index, None)
                || (literal_tool && never_expands(&characters, index));
            if *current == '$' && !literal {
                return true;
            }
            continue;
        }
        match current {
            '\\' if !single => escaped = true,
            '\'' if !double => single = !single,
            '"' if !single => double = !double,
            '$' if single && pattern_tool => {}
            '$' if literal_tool && never_expands(&characters, index) => {}
            // Inside double quotes `$'` opens no ANSI-C string: the shell
            // passes both characters through, so a commit message quoting a
            // regex (`"match '^\S+$' only"`) reaches Git as written.
            '$' if literal_tool && double && characters.get(index + 1) == Some(&'\'') => {}
            '$' => {
                let closing = if single {
                    Some('\'')
                } else if double {
                    Some('"')
                } else {
                    None
                };
                if !trailing_dollar(&characters, index, closing) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

/// Whether the `$` at `index` ends the word it stands in, as the regular
/// expression anchor in `go test -run 'TestParse$'` or `-run=^$` does.
///
/// The `$` may be followed by the quote that closes the string it stands in
/// (`closing`), and then must be followed by the end of the text, white space,
/// or an operator that ends the word. The shell reads no expansion there: a
/// name, a digit, `{`, `(`, `[`, a special parameter, or a quote that would
/// start `$'...'` or `$"..."` is what makes `$` expand, and none can follow.
/// The word the program receives also ends in that `$`, so a program that
/// passes it to a shell of its own, or expands it itself, reads the same
/// literal `$`. `|` and `)` are admitted for the alternation anchors
/// `'^(TestA|TestB)$'` and `'TestA$|TestB$'`; neither begins an expansion,
/// and inside the quotes they remain part of the same word.
fn trailing_dollar(characters: &[char], index: usize, closing: Option<char>) -> bool {
    let mut next = index + 1;
    if let Some(quote) = closing {
        match characters.get(next) {
            Some(c) if *c == quote => next += 1,
            Some('|' | ')') => return true,
            _ => return false,
        }
    }
    match characters.get(next) {
        None => true,
        Some(c) => c.is_whitespace() || matches!(*c, ';' | '&' | '|' | ')' | '<' | '>'),
    }
}

/// Whether no shell reads an expansion at the `$` at `index`: it is followed
/// by white space or by punctuation that starts no parameter, substitution or
/// quoting form (`"^\\S+$ to"`, `"costs 5$."`). The program receives that `$`
/// as written, and a shell the program hands the word to reads it the same
/// way. Only a program that expands nothing itself may rely on this.
fn never_expands(characters: &[char], index: usize) -> bool {
    characters
        .get(index + 1)
        .is_some_and(|next| next.is_whitespace() || matches!(next, '.' | ',' | ':' | '/'))
}

/// `{PIPESTATUS[0]}`, the text after the `$` of a first-stage status
/// expansion.
const FIRST_STAGE_STATUS: &str = "{PIPESTATUS[0]}";

/// The length of the status expansion `rest` (the text after a `$`) opens with,
/// when it is `${PIPESTATUS[0]}` and the shell the sink runs the text through
/// reads it. bash sets that array to the exit status of each stage of the last
/// pipeline, so the first entry is a decimal number that names no path, the
/// way `$?` does. The sink runs bash in POSIX mode on macOS and on Linux, and
/// that has the array. Where the shell is another one, dash for example, it
/// reports "Bad substitution" and ends the run, so there the expansion keeps
/// its review rather than run a report the shell cannot print.
pub(in crate::pretool) fn pipestatus_first_stage(rest: &[char]) -> Option<usize> {
    let spelled = rest.len() >= FIRST_STAGE_STATUS.len()
        && rest
            .iter()
            .zip(FIRST_STAGE_STATUS.chars())
            .all(|(have, want)| *have == want);
    (spelled && sh_reads_pipestatus()).then_some(FIRST_STAGE_STATUS.len())
}

/// Whether the shell the sink launches reads bash's `PIPESTATUS` array.
///
/// The answer comes from running that shell once on fixed text with an empty
/// environment, not from the operating system or the shell's name: macOS can
/// dispatch `/bin/sh` to dash. Only the exact numeric answer counts: no such
/// shell, a failure to start, a nonzero exit or any other output keeps the
/// review. The result is kept for the life of the process.
fn sh_reads_pipestatus() -> bool {
    static READS: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *READS.get_or_init(|| {
        let Some(argv) = box_shell("false | true; printf %s \"${PIPESTATUS[0]}\"") else {
            return false;
        };
        std::process::Command::new(&argv[0])
            .args(&argv[1..])
            .env_clear()
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .map(|run| run.status.success() && run.stdout == b"1")
            .unwrap_or(false)
    })
}

#[cfg(unix)]
fn box_shell(text: &str) -> Option<Vec<String>> {
    crate::restricted_pytest::workspace_shell_argv(text)
}

/// No sink runs a shell here.
#[cfg(not(unix))]
fn box_shell(_text: &str) -> Option<Vec<String>> {
    None
}

#[cfg(test)]
#[path = "workspace_contained_trailing_dollar_tests.rs"]
mod trailing_dollar_tests;
