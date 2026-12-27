//! The `gh` flags whose value is text gh posts and never reads as a path,
//! pattern, option or command: the title and body of a pull request or
//! issue, a comment, a merge commit's subject and body, and release notes.
//!
//! The file forms (`--body-file`, `-F`, `--notes-file`) name a path gh
//! reads, so they are never listed. Neither is any flag of a command with
//! positional file operands that a misread flag could turn the value into:
//! the word before the text flag must be a value, an operand, a
//! `--name=value` flag or a switch that command is known to take, so the
//! text flag is a flag and not the value of the word before it.

/// `(group, command, text flags, switches)` for each command.
type Slots = (
    &'static str,
    &'static str,
    &'static [&'static str],
    &'static [&'static str],
);

const TITLE_BODY: &[&str] = &["--title", "-t", "--body", "-b"];
const BODY: &[&str] = &["--body", "-b"];
const COMMENT: &[&str] = &["--comment", "-c"];
const NOTES: &[&str] = &["--title", "-t", "--notes", "-n"];
const COMMENT_SWITCHES: &[&str] = &["--edit-last", "--create-if-none", "--web", "-w"];

const SLOTS: &[Slots] = &[
    (
        "pr",
        "create",
        TITLE_BODY,
        &[
            "--draft",
            "-d",
            "--fill",
            "-f",
            "--fill-first",
            "--fill-verbose",
            "--web",
            "-w",
            "--no-maintainer-edit",
            "--dry-run",
        ],
    ),
    ("pr", "edit", TITLE_BODY, &[]),
    ("pr", "comment", BODY, COMMENT_SWITCHES),
    (
        "pr",
        "review",
        BODY,
        &[
            "--approve",
            "-a",
            "--comment",
            "-c",
            "--request-changes",
            "-r",
        ],
    ),
    (
        "pr",
        "merge",
        &["--body", "-b", "--subject", "-t"],
        &[
            "--squash",
            "-s",
            "--merge",
            "-m",
            "--rebase",
            "-r",
            "--auto",
            "--disable-auto",
            "--admin",
            "--delete-branch",
            "-d",
        ],
    ),
    ("pr", "close", COMMENT, &["--delete-branch", "-d"]),
    ("issue", "create", TITLE_BODY, &["--web", "-w"]),
    ("issue", "edit", TITLE_BODY, &[]),
    ("issue", "comment", BODY, COMMENT_SWITCHES),
    ("issue", "close", COMMENT, &[]),
    (
        "release",
        "create",
        NOTES,
        &[
            "--draft",
            "-d",
            "--prerelease",
            "-p",
            "--generate-notes",
            "--verify-tag",
        ],
    ),
    ("release", "edit", NOTES, &["--draft", "--prerelease"]),
];

/// Whether `words`, the command up to the double-quoted substitution, end in
/// one of gh's text flags, so gh reads the substitution only as that text.
pub(super) fn text_flag(words: &[&str]) -> bool {
    let [gh, group, command, rest @ ..] = words else {
        return false;
    };
    let Some((_, _, texts, switches)) = SLOTS
        .iter()
        .find(|(name, verb, ..)| name == group && verb == command)
    else {
        return false;
    };
    let [before @ .., last] = rest else {
        return false;
    };
    *gh == "gh"
        && texts.contains(last)
        // `--` ends gh's flags however it is quoted, as in `'--'` or `\--`.
        && !before.iter().any(|word| {
            word.chars()
                .filter(|character| !matches!(character, '"' | '\'' | '\\'))
                .eq("--".chars())
        })
        && before
            .last()
            .is_none_or(|previous| not_a_valued_flag(previous, switches))
}

/// Whether `word` cannot take the next word as its value: it is no flag at
/// all, a `--name=value` flag that carries its own value, or a switch. A word
/// that only becomes a flag once the shell drops its quotes or escapes is
/// refused, since what it takes is unknown.
fn not_a_valued_flag(word: &str, switches: &[&str]) -> bool {
    let bare: String = word
        .chars()
        .filter(|character| !matches!(character, '"' | '\'' | '\\'))
        .collect();
    if !bare.starts_with('-') {
        return true;
    }
    bare == word && ((word.starts_with("--") && word.contains('=')) || switches.contains(&word))
}
