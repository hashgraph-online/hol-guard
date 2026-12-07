//! A pretty-format string given to a Git log-family read, such as
//! `--pretty=format:'* %s (%h)'` or `--format='author=%an%nsig=%G?'`.
//!
//! Git expands the placeholders from commit and ref metadata and prints the
//! rest as text. It never reads a file named by the string, so a `*` bullet
//! or a `?` from `%G?` is not a glob that could select a credential file.
//! Only the attached `--format=` and `--pretty=` spellings count: `git log`
//! reads a separate word after `--format` or `--pretty` as a revision or a
//! path, and that word keeps the path screens.

/// Whether `argument` is the attached pretty-format value of a Git
/// `subcommand` that formats commits or refs.
pub(super) fn pretty_format_value(subcommand: Option<&String>, argument: &str) -> bool {
    subcommand.is_some_and(|command| {
        matches!(
            command.as_str(),
            "log" | "show" | "whatchanged" | "reflog" | "diff-tree" | "stash" | "for-each-ref"
        )
    }) && (argument.starts_with("--format=") || argument.starts_with("--pretty="))
}

/// Whether the word at `index` in a Git command's `arguments` is such a
/// value: it follows a formatting subcommand and comes before any `--`.
pub(super) fn format_value_at(arguments: &[String], index: usize) -> bool {
    let Some(subcommand) = super::git_search_text::subcommand_position(arguments) else {
        return false;
    };
    index > subcommand
        && !arguments[subcommand + 1..index]
            .iter()
            .any(|argument| argument == "--")
        && pretty_format_value(arguments.get(subcommand), &arguments[index])
}

#[cfg(test)]
mod tests {
    use super::pretty_format_value;

    #[test]
    fn only_attached_format_values_of_formatting_reads_count() {
        let log = "log".to_owned();
        let grep = "grep".to_owned();
        assert!(pretty_format_value(Some(&log), "--pretty=format:* %s (%h)"));
        assert!(pretty_format_value(
            Some(&log),
            "--format=author=%an%nsig=%G?"
        ));
        assert!(!pretty_format_value(Some(&log), "--format"));
        assert!(!pretty_format_value(Some(&log), "* %s"));
        assert!(!pretty_format_value(Some(&grep), "--format=*"));
        assert!(!pretty_format_value(None, "--format=*"));
    }

    #[test]
    fn a_format_value_after_the_separator_is_a_pathspec() {
        let words = |text: &str| text.split(' ').map(str::to_owned).collect::<Vec<_>>();
        let read = words("-C repo log -1 --format=*x HEAD");
        assert!(super::format_value_at(&read, 4));
        assert!(!super::format_value_at(&read, 1));
        let pathspec = words("log -1 -- --format=*x");
        assert!(!super::format_value_at(&pathspec, 3));
    }
}
