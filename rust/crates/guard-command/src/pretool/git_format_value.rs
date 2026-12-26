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
            "log"
                | "show"
                | "whatchanged"
                | "reflog"
                | "diff-tree"
                | "stash"
                | "for-each-ref"
                | "rev-list"
                | "shortlog"
                | "branch"
                | "tag"
        )
    }) && (argument.starts_with("--format=") || argument.starts_with("--pretty="))
}

/// The names `--pretty=` and `--format=` take for a built-in commit format.
const BUILTIN_COMMIT_FORMATS: [&str; 9] = [
    "oneline",
    "short",
    "medium",
    "full",
    "fuller",
    "reference",
    "email",
    "mboxrd",
    "raw",
];

/// Whether a commit-format value given to `rev-list` or `shortlog` is one
/// Git reads from the command line alone: a built-in format, a
/// `format:`/`tformat:` string, or a string with a `%` placeholder, which Git
/// reads as `tformat:`. Any other word names a `pretty.<name>` alias from the
/// configuration, whose text this proof never sees, so it keeps its review.
/// A `%G` placeholder starts the configured signature program, so a format
/// that carries one keeps its review, with or without the `+`, `-` or space
/// modifiers Git reads before the letter.
pub(super) fn commit_format(value: &str) -> bool {
    !value.is_empty()
        && !glob_word(value)
        && (BUILTIN_COMMIT_FORMATS.contains(&value)
            || value.starts_with("format:")
            || value.starts_with("tformat:")
            || value.contains('%'))
        // `%G` placeholders verify signatures through the configured program.
        && !super::git_stash_reads::verifies_a_signature(value)
}

/// Whether a ref-filter `--format` value given to `branch`, `tag` or
/// `for-each-ref` expands only ref and object fields. An atom that starts a
/// program, such as `%(signature)` or `%(describe)`, keeps its review.
pub(super) fn ref_format(value: &str) -> bool {
    !value.is_empty() && !glob_word(value) && !super::git_ref_listings::starts_program(value)
}

/// Whether a format value holds a pattern character. The words reach this
/// proof with their quotes removed, so an unquoted `--format=%*` cannot be
/// told from a quoted one, and the shell expands the unquoted word over the
/// directory first: a planted file named `--format=%GK` would reach Git as a
/// signature check. A value holding `*`, `?` or `[` keeps its review.
fn glob_word(value: &str) -> bool {
    value.contains(['*', '?', '['])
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

    #[test]
    fn commit_formats_that_verify_signatures_or_name_an_alias_are_refused() {
        use super::commit_format;
        assert!(commit_format("oneline"));
        assert!(commit_format("%h %s"));
        assert!(commit_format("format:%an"));
        assert!(!commit_format(""));
        assert!(!commit_format("mine"));
        assert!(!commit_format("%h %G?"));
        assert!(!commit_format("format:%GK"));
        assert!(!commit_format("%+GK"));
        assert!(!commit_format("%*"));
        assert!(!commit_format("format:%h?"));
        assert!(!commit_format("%[GK]"));
        assert!(!commit_format("%-G?"));
        assert!(!commit_format("% GS"));
    }
}
