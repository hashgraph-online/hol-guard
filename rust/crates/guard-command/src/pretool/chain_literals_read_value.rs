//! `gh run list --branch "$(git branch --show-current)"` narrows a read by a
//! value another command looks up. The value names what is read and never
//! picks the operation, so a stand-in is written in its place and the outer
//! command is judged on its words. The inner command is judged as a command
//! of its own by the caller before the projection is used.
//!
//! A place is read only where no value the lookup can print does more than
//! that:
//!
//! - the branch or commit filter of `gh run list` and `gh pr list`, and the
//!   operand of a `gh pr` read, filled by the current branch or a commit hash
//!   ([`names_revision`]). Both hold no blank and no pattern character, so the
//!   value stays one word even unquoted. A branch may start with `-`, so the
//!   operand of a `gh pr` read takes only a commit hash. Any other lookup stays opaque there:
//!   the filter is sent to GitHub, and the output of `cat` is not a name;
//! - the value of a `git log` filter such as `--author` or `--since`, as a
//!   double-quoted word. Git compares it with what the history holds, on this
//!   machine, whatever the text is. Unquoted, the second word of a name would
//!   be read as a revision;
//! - the line or commit count of `head`, `tail` and `git log`, filled by a
//!   lookup that prints only digits and blanks (`counted`), and one count
//!   unless the value is quoted;
//! - the current branch behind `origin/`, `upstream/` or the dots of a range
//!   in a Git read. A ref may start with `-`, so the branch alone could spell
//!   an option and stays opaque; behind those characters it cannot.
//!
//! A lookup can print nothing. An option then takes the word after it or
//! misses its value, a `gh pr` read falls back to the current branch, and a
//! range ends at `HEAD`: each is still a read of the same kind.

use super::display::compared::counted::{plain_rev_list, prints_count};
use super::{git_value, ShellCommandSubstitution};

/// Stand-in for a branch name or a commit hash.
const NAME_VALUE: &str = "current-branch";
/// Stand-in for a count.
const COUNT_VALUE: &str = "12";
/// Stand-in for the text a `git log` filter compares.
const TEXT_VALUE: &str = "hol-guard-filter";

/// `gh run list` and `gh pr list` options that take no value.
const GH_FLAGS: &str = "--draft --web -d -w";
/// `git log` options that take a value and only pick commits by it.
const TEXT_FILTERS: &str =
    "--after --author --before --committer --grep --since --since-as-filter --until -G -S";
const COUNT_FILTERS: &str = "--max-count --skip -n";
/// `git log` options that take no value of their own.
const FLAGS: &str = "--abbrev-commit --all --branches --count --decorate --first-parent --follow \
    --graph --merges --name-only --name-status --no-color --no-decorate --no-merges --no-patch \
    --numstat --oneline --patch --remotes --reverse --shortstat --stat --tags -E -F -i -p -s";
/// Git commands that only read when their words are plain.
const GIT_READS: &str = "cherry diff log merge-base rev-list shortlog show";

/// Where a substitution stands in its command.
struct Place {
    /// The complete words ahead of it, quotes removed.
    words: Vec<String>,
    /// The text of its own word ahead of it.
    glued: String,
    /// The text of its own word after it.
    rest: String,
    quoted: bool,
}

/// The stand-in for `substitution`, when it fills a place a read takes it in.
pub(super) fn stand_in(
    chars: &[char],
    spans: &[ShellCommandSubstitution],
    substitution: &ShellCommandSubstitution,
) -> Option<&'static str> {
    let place = place(chars, spans, substitution)?;
    let words: Vec<&str> = place.words.iter().map(String::as_str).collect();
    let body = substitution.body.as_str();
    match words.as_slice() {
        ["gh", rest @ ..] => {
            let looked_up = match gh_names(rest, &place.glued) {
                Some(Slot::Option) => names_revision(body),
                // A branch may be named `--web`, and here it would be read as
                // that option. A commit hash never starts with `-`.
                Some(Slot::Operand) => git_value::stand_in(body).is_some(),
                None => false,
            };
            (place.rest.is_empty() && looked_up).then_some(NAME_VALUE)
        }
        ["git", rest @ ..] => git(subcommand(rest)?, &place, body),
        // After `--` every word is a file.
        ["head" | "tail", options @ ..] if !options.contains(&"--") => {
            let counts = match options {
                [.., "-n"] => matches!(place.glued.as_str(), "" | "+" | "-"),
                _ => matches!(place.glued.as_str(), "-n" | "-"),
            };
            (counts && place.rest.is_empty() && one_count(body, place.quoted))
                .then_some(COUNT_VALUE)
        }
        _ => None,
    }
}

/// Where a `gh` read takes a branch or a commit.
enum Slot {
    /// The value of an option, taken whatever it starts with.
    Option,
    /// An operand, which a value starting with `-` would turn into an option.
    Operand,
}

/// Whether a `gh` read takes a branch or a commit where the value stands.
fn gh_names(words: &[&str], glued: &str) -> Option<Slot> {
    let options = match words {
        ["run", "list", ..] => "--branch --commit -b -c",
        ["pr", "list", ..] => "--base --head -B -H",
        ["pr", "view" | "checks" | "diff"] => return glued.is_empty().then_some(Slot::Operand),
        _ => return None,
    };
    let taken = match glued.strip_suffix('=') {
        Some(option) => option.starts_with("--") && listed(options, option) && !valued(words),
        None => {
            glued.is_empty()
                && words
                    .split_last()
                    .is_some_and(|(last, before)| listed(options, last) && !valued(before))
        }
    };
    taken.then_some(Slot::Option)
}

/// Whether the word after the `gh` read `words` is the value of an option.
/// `gh pr list --search --head X` searches for `--head`, so an option this
/// does not know as a flag takes the next word.
fn valued(words: &[&str]) -> bool {
    let mut waiting = false;
    for word in words.iter().skip(2) {
        waiting =
            !waiting && word.starts_with('-') && !word.contains('=') && !listed(GH_FLAGS, word);
    }
    waiting
}

/// Whether `body` prints one count. An `awk` program that prints a count for
/// each line can print several, and unquoted each becomes a word of its own:
/// `head -n $(awk …) README.md` would read a file named by the second, and
/// a `git rev-list --count` with another option may print two.
fn one_count(body: &str, quoted: bool) -> bool {
    let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    prints_count(body) && (quoted || (!compact.contains("int($") && plain_rev_list(body)))
}

fn git(words: &[&str], place: &Place, body: &str) -> Option<&'static str> {
    let (command, arguments) = words.split_first()?;
    if !listed(GIT_READS, command) {
        return None;
    }
    // After `--` every word is a path.
    if arguments.contains(&"--") {
        return None;
    }
    let glued = place.glued.as_str();
    if matches!(*command, "log" | "rev-list") && place.rest.is_empty() {
        let waiting = waiting_option(arguments);
        let option = match glued.strip_suffix('=') {
            Some(option) if waiting == Some("") => option,
            None if glued.is_empty() => waiting.unwrap_or_default(),
            _ => "",
        };
        if listed(TEXT_FILTERS, option) {
            return place.quoted.then_some(TEXT_VALUE);
        }
        if listed(COUNT_FILTERS, option) || (matches!(glued, "-" | "-n") && waiting == Some("")) {
            return one_count(body, place.quoted).then_some(COUNT_VALUE);
        }
    }
    // A bare `origin/BRANCH` names a path when no such remote ref exists;
    // the dots of a range keep it a revision. An option such as `--output`
    // would take the range as its value, so none may be waiting for one.
    let range = glued.contains("..") || place.rest.starts_with("..");
    (current_branch(body)
        && behind_a_ref(glued)
        && ends_a_ref(&place.rest)
        && range
        && waiting_option(arguments) == Some(""))
    .then_some(NAME_VALUE)
}

/// The option that takes the word after `arguments` as its value, `""` when
/// none does, or `None` when an option this does not know stands among them.
/// `git log --author --grep WORD` looks for the author `--grep` and reads
/// `WORD` as an option or a revision, so each value is stepped over in turn.
fn waiting_option<'a>(arguments: &[&'a str]) -> Option<&'a str> {
    let mut waiting = "";
    for &argument in arguments {
        waiting = if !waiting.is_empty() {
            ""
        } else if listed(TEXT_FILTERS, argument) || listed(COUNT_FILTERS, argument) {
            argument
        } else if !argument.starts_with('-')
            || listed(FLAGS, argument)
            || (argument.starts_with("--") && argument.contains('='))
            || argument[1..].bytes().all(|byte| byte.is_ascii_digit())
        {
            ""
        } else {
            return None;
        };
    }
    Some(waiting)
}

/// The words of a Git command from its subcommand on.
fn subcommand<'a>(mut words: &'a [&'a str]) -> Option<&'a [&'a str]> {
    loop {
        match words {
            ["--no-pager", rest @ ..] | ["-C", _, rest @ ..] => words = rest,
            [first, ..] if !first.starts_with('-') => return Some(words),
            _ => return None,
        }
    }
}

/// `origin/`, `upstream/`, or a range up to its dots, with either remote
/// after them.
fn behind_a_ref(glued: &str) -> bool {
    let start = ["origin/", "upstream/"]
        .into_iter()
        .find_map(|remote| glued.strip_suffix(remote));
    match start {
        Some("") => true,
        _ => start
            .unwrap_or(glued)
            .strip_suffix("..")
            .map(|from| from.strip_suffix('.').unwrap_or(from))
            .is_some_and(|from| !from.is_empty() && ref_name(from)),
    }
}

/// Nothing, or the dots of a range and the ref it ends at.
fn ends_a_ref(rest: &str) -> bool {
    rest.is_empty()
        || rest
            .strip_prefix("..")
            .map(|to| to.strip_prefix('.').unwrap_or(to))
            .is_some_and(|to| to.is_empty() || ref_name(to))
}

/// A ref spelled with plain characters; no option, pattern, path or range.
fn ref_name(text: &str) -> bool {
    !text.starts_with(['-', '.', '/'])
        && !text.contains("..")
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | '~'))
}

/// Whether `body` prints the current branch, a commit hash or nothing.
fn names_revision(body: &str) -> bool {
    current_branch(body) || git_value::stand_in(body).is_some()
}

/// Whether `body` prints the name of the current branch, `HEAD` when there is
/// none, or nothing.
fn current_branch(body: &str) -> bool {
    let body = body.strip_suffix("2>/dev/null").unwrap_or(body);
    let words: Vec<&str> = body.split_ascii_whitespace().collect();
    matches!(
        words.as_slice(),
        ["git", "branch", "--show-current"]
            | ["git", "rev-parse", "--abbrev-ref", "HEAD"]
            | ["git", "symbolic-ref", "--short", "HEAD"]
            | ["git", "symbolic-ref", "-q" | "--quiet", "--short", "HEAD"]
    )
}

fn listed(list: &str, word: &str) -> bool {
    list.split_ascii_whitespace().any(|entry| entry == word)
}

/// Reads the words around `substitution`; `None` when one of them holds an
/// expansion, an escape or a redirect, or the quotes do not close with it.
fn place(
    chars: &[char],
    spans: &[ShellCommandSubstitution],
    substitution: &ShellCommandSubstitution,
) -> Option<Place> {
    let head = git_value::command_before(chars, spans, substitution.start)?;
    let (mut words, mut word) = (Vec::new(), String::new());
    let (mut started, mut quote) = (false, None);
    for character in head.chars() {
        match quote {
            Some(open) if character == open => quote = None,
            Some('\'') => word.push(character),
            _ if matches!(character, '$' | '`' | '\\' | '!') => return None,
            Some(_) => word.push(character),
            None => match character {
                '\'' | '"' => (started, quote) = (true, Some(character)),
                ' ' | '\t' => {
                    if std::mem::take(&mut started) {
                        words.push(std::mem::take(&mut word));
                    }
                }
                '<' | '>' | '#' | '*' | '?' | '[' | ']' | '{' | '}' => return None,
                _ => {
                    started = true;
                    word.push(character);
                }
            },
        }
    }
    let quoted = match quote {
        None => false,
        Some('"') => true,
        Some(_) => return None,
    };
    if words
        .first()
        .is_some_and(|first| matches!(first.as_str(), "do" | "then" | "else"))
    {
        words.remove(0);
    }
    let mut rest = String::new();
    let mut open = quoted;
    for &character in chars.get(substitution.end..)? {
        match character {
            '"' if open => open = false,
            ' ' | '\t' | '\n' | ';' | '|' | '&' | ')' if !open => break,
            c if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | '~') => {
                rest.push(c);
            }
            _ => return None,
        }
    }
    (!open).then_some(Place {
        words,
        glued: word,
        rest,
        quoted,
    })
}

#[cfg(test)]
#[path = "chain_literals_read_value_tests.rs"]
mod tests;
