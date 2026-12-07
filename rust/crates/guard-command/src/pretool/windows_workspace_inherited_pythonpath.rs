//! `PYTHONPATH=<folder>:$PYTHONPATH` read for the Windows planner.

/// `PYTHONPATH=<folder>:$PYTHONPATH python3 -c <source>` read without the
/// inherited entry, as `PYTHONPATH=<folder> python3 -c <source>`.
///
/// The sandbox starts with no `PYTHONPATH`, so the entry is empty, and Python
/// reads an empty entry as the working directory, which a `-c` program
/// already imports from first. The hook keeps the review when the session
/// exports a `PYTHONPATH`, so the entry never names anything else here. The
/// folder itself still has to pass the checks the plain setting does. A
/// folder with whitespace is not read: the lexer would drop the whitespace
/// and the rewrite would no longer be the command the shell runs.
pub(super) fn without_inherited_pythonpath(command: &str) -> Option<String> {
    let (value, program) = command
        .trim()
        .strip_prefix("PYTHONPATH=")?
        .split_once(' ')?;
    let folder = value
        .strip_suffix(":$PYTHONPATH")
        .or_else(|| value.strip_suffix(":${PYTHONPATH}"))?;
    let plain = !folder.is_empty()
        && !folder.chars().any(|c| {
            c.is_whitespace()
                || matches!(
                    c,
                    '$' | '`' | '\'' | '"' | '\\' | ':' | '{' | '}' | '*' | '?' | '['
                )
        });
    // Only spaces and tabs: a line break before the program ends the
    // assignment, and Python would then not receive the setting.
    let program = program.trim_start_matches([' ', '\t']);
    let inline = ["python3 -c ", "python -c "]
        .iter()
        .any(|start| program.starts_with(start));
    (plain && inline).then(|| format!("PYTHONPATH={folder} {program}"))
}

#[cfg(test)]
mod tests {
    use super::without_inherited_pythonpath as read;

    #[test]
    fn reads_an_inline_program_behind_the_inherited_entry() {
        assert_eq!(
            read("PYTHONPATH=src:$PYTHONPATH python3 -c 'print(1)'").as_deref(),
            Some("PYTHONPATH=src python3 -c 'print(1)'")
        );
    }

    #[test]
    fn a_line_break_before_the_program_ends_the_assignment() {
        assert_eq!(
            read("PYTHONPATH=src:$PYTHONPATH \npython3 -c 'print(1)'"),
            None
        );
    }
}
