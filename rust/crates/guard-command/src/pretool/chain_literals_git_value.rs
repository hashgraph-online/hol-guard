//! `git show --stat $(git log -1 --format=%h -- README.md)` or
//! `git diff $(git merge-base HEAD origin/main) --stat` hand one Git command
//! the commit another one looks up. The lookup prints a commit hash or
//! nothing, so it is a value producer like `date`: its value is written as a
//! fixed hexadecimal stand-in and the outer command is judged on its words.
//!
//! Only lookups whose output is a hash are recognised:
//!
//! - `git rev-parse` with `--verify` or `--short`, which print one hash or
//!   fail, or a bare `git rev-parse` of one revision. A bare `rev-parse`
//!   prints back an operand it cannot resolve, so inside a repository it
//!   prints a hash or that word (see [`echoed`]); outside one it prints
//!   nothing. Without `--verify` the operand
//!   must be `HEAD` or `@`, or spelled as a ref name (`origin/main`,
//!   `FETCH_HEAD`, `v1.2~1`), with any `~` / `^` steps: a ref name has no
//!   component that starts with `.`, so `git rev-parse .env` stays opaque.
//!   A quoted `'REV^{commit}'` or `'REV^{}'` peels the same revision.
//! - `git log` or `git rev-list` that lists hashes and stops at one, with
//!   `-1` or a `head -1` after it (see [`listing`]). The inner command is
//!   judged on its own first, and that refuses a configuration that adds
//!   text, such as `log.showSignature`.
//! - `git merge-base A B`, which prints the one best common ancestor.
//!
//! A lookup can print nothing (a path with no history, an unknown branch),
//! and the shell then drops the word. A missing word changes what most
//! programs read: `grep -r TODO $(...)` would search the working directory.
//! For a Git command a missing revision means `HEAD` or the working tree, the
//! same kind of read or write, so the stand-in is used only inside a command
//! that runs `git`, and only where the lookup is a word of its own or one end
//! of a range: text glued to it could turn into an option or a file name.
//! `git show $(...):src/app.ts` is the one glued form read: a literal path
//! after a colon names a file of that commit, or of the index when the lookup
//! prints nothing (see [`names_a_file`]).
//! A bare `rev-parse` that cannot resolve its operand prints the operand
//! instead, so the command is also judged with that word in the lookup's
//! place, as well as with nothing there.

use crate::shell_structure::ShellCommandSubstitution;

/// Stand-in for the commit hash a lookup prints.
pub(super) const COMMIT_VALUE: &str = "0123456789abcdef0123456789abcdef01234567";

const MAX_BODY_CHARS: usize = 200;

/// The stand-in for `body` when it is a Git lookup that prints only a hash.
pub(super) fn stand_in(body: &str) -> Option<&'static str> {
    if body.len() > MAX_BODY_CHARS {
        return None;
    }
    let words: Vec<&str> = body.split(' ').filter(|word| !word.is_empty()).collect();
    if let ["git", "rev-parse", operand] = words.as_slice() {
        if let Some(revision) = peeled(operand) {
            return (revision.chars().all(body_character)
                && (head_relative(revision) || named(revision)))
            .then_some(COMMIT_VALUE);
        }
    }
    if listing::commit_listing(body) == Some(listing::CommitListing::One) {
        return Some(COMMIT_VALUE);
    }
    if !body.chars().all(body_character) {
        return None;
    }
    let printed = match words.as_slice() {
        ["git", "rev-parse", arguments @ ..] => rev_parse(arguments),
        ["git", "merge-base", first, second] => revision(first) && revision(second),
        _ => false,
    };
    printed.then_some(COMMIT_VALUE)
}

/// Whether the lookup prints a hash, a word spelled from `HEAD`, or nothing.
/// `git rev-parse NAME` prints `NAME` itself when no ref has it, and that word
/// could be the name of a program.
pub(super) fn only_a_commit(body: &str) -> bool {
    stand_in(body).is_some()
        && match body
            .split(' ')
            .filter(|word| !word.is_empty())
            .collect::<Vec<_>>()[..]
        {
            ["git", "rev-parse", operand] => head_relative(peeled(operand).unwrap_or(operand)),
            _ => true,
        }
}

/// The word a bare `git rev-parse` lookup prints when it cannot resolve its
/// operand: the operand itself, after the shell has removed the quotes
/// around a peeled `'REV^{}'`. `None` for a lookup that prints a hash or
/// nothing.
pub(super) fn echoed(body: &str) -> Option<&str> {
    stand_in(body)?;
    match body
        .split(' ')
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()[..]
    {
        ["git", "rev-parse", operand] => Some(
            ['\'', '"']
                .into_iter()
                .find_map(|quote| operand.strip_prefix(quote)?.strip_suffix(quote))
                .unwrap_or(operand),
        ),
        _ => None,
    }
}

/// The printed word of [`echoed`] spelled for the place of `substitution`
/// in `chars`, so the judged command reads that exact word. A lookup that is
/// a whole double-quoted word takes it as written; an unquoted one takes it
/// single-quoted when it holds a character the shell would read, such as the
/// braces of a peel.
pub(super) fn echoed_in(chars: &[char], substitution: &ShellCommandSubstitution) -> Option<String> {
    let word = echoed(&substitution.body)?;
    let quoted = substitution
        .start
        .checked_sub(1)
        .is_some_and(|quote| chars[quote] == '"' && !inside_double_quotes(&chars[..quote]));
    Some(if quoted || word.chars().all(body_character) {
        word.to_owned()
    } else {
        format!("'{word}'")
    })
}

/// A command's text around its Git lookups, with every word each lookup can
/// print, so each combination of outcomes is judged and not only the uniform
/// ones: one lookup can resolve while the next misses.
#[derive(Default)]
pub(super) struct Readings {
    parts: Vec<Part>,
}

enum Part {
    Text(String),
    /// The printed words, the hash first.
    Lookup(Vec<String>),
}

/// The most whole-command texts one projection judges: every outcome of two
/// bare lookups, or of three that print a hash or nothing.
const MAX_READINGS: usize = 9;

impl Readings {
    pub(super) fn text(&mut self, text: impl IntoIterator<Item = char>) {
        if let Some(Part::Text(last)) = self.parts.last_mut() {
            last.extend(text);
        } else {
            self.parts.push(Part::Text(text.into_iter().collect()));
        }
    }

    pub(super) fn literal(&mut self, text: &str) {
        self.text(text.chars());
    }

    pub(super) fn lookup(&mut self, printed: Vec<String>) {
        self.parts.push(Part::Lookup(printed));
    }

    /// Every whole-command text except the one where each lookup prints its
    /// hash, which the caller judges as the projection itself. `None` when
    /// the combinations pass [`MAX_READINGS`].
    pub(super) fn others(&self) -> Option<Vec<String>> {
        let total = self
            .parts
            .iter()
            .try_fold(1usize, |total, part| match part {
                Part::Lookup(printed) => total.checked_mul(printed.len()),
                Part::Text(_) => Some(total),
            })?;
        if total > MAX_READINGS {
            return None;
        }
        let mut texts = vec![String::new()];
        for part in &self.parts {
            match part {
                Part::Text(text) => texts.iter_mut().for_each(|done| done.push_str(text)),
                Part::Lookup(printed) => {
                    texts = texts
                        .iter()
                        .flat_map(|done| printed.iter().map(move |word| format!("{done}{word}")))
                        .collect();
                }
            }
        }
        Some(texts.into_iter().skip(1).collect())
    }
}

/// Whether the substitution at `start` is an argument of a command that
/// runs `git`. `chars` is the heredoc-masked command; quotes are followed so
/// an operator inside a quoted word does not start a command, and an earlier
/// substitution in `spans` is stepped over as one word.
pub(super) fn in_git_command(
    chars: &[char],
    spans: &[ShellCommandSubstitution],
    start: usize,
) -> bool {
    command_before(chars, spans, start)
        .is_some_and(|segment| segment.trim_start().starts_with("git "))
}

/// The text of the command that holds the substitution at `start`, from the
/// operator that began it up to the substitution, or `None` inside single
/// quotes, where the text is not a substitution at all.
pub(super) fn command_before(
    chars: &[char],
    spans: &[ShellCommandSubstitution],
    start: usize,
) -> Option<String> {
    let (mut single, mut double, mut escaped) = (false, false, false);
    let mut begins = 0usize;
    for (at, &character) in chars.iter().enumerate().take(start) {
        if spans.iter().any(|span| span.start <= at && at < span.end) {
            continue;
        }
        if escaped {
            escaped = false;
            continue;
        }
        match character {
            '\\' if !single => escaped = true,
            '\'' if !double => single = !single,
            '"' if !single => double = !double,
            ';' | '&' | '|' | '\n' | '(' | ')' | '`' if !single && !double => begins = at + 1,
            _ => {}
        }
    }
    // Inside double quotes the substitution is still the command's argument;
    // inside single quotes it is not a substitution at all.
    if single {
        return None;
    }
    Some(chars[begins..start].iter().collect())
}

/// Whether the substitution is a word of its own, so that an empty lookup
/// removes a revision and nothing else. Glued text would change meaning:
/// `$(...)--output=x` becomes an option and `HEAD:.$(...)env` names `.env`.
/// A whole double-quoted word (`"$(...)"`) becomes an empty argument, and a
/// range end (`$(...)..HEAD`, `main..$(...)`) stays a range.
pub(super) fn standalone(chars: &[char], substitution: &ShellCommandSubstitution) -> bool {
    let (start, end) = (substitution.start, substitution.end);
    let opened = start
        .checked_sub(1)
        .filter(|&quote| chars[quote] == '"' && !inside_double_quotes(&chars[..quote]));
    let (word_start, word_end, ranged) = match opened {
        // The whole quoted word: the quote must close right after it.
        Some(quote) if chars.get(end) == Some(&'"') => (quote, end + 1, false),
        // Part of a longer quoted word: the value is spliced into that word.
        _ if inside_double_quotes(&chars[..start]) => return false,
        _ => (start, end, true),
    };
    let boundary = |character: Option<&char>, operators: &[char]| {
        character.is_none_or(|character| {
            character.is_ascii_whitespace() || operators.contains(character)
        })
    };
    let range = |from: usize| ranged && chars.get(from..from + 2) == Some(&['.', '.'][..]);
    let before = word_start.checked_sub(1).and_then(|at| chars.get(at));
    let after_range = word_start >= 2 && range(word_start - 2);
    (boundary(before, &[';', '|', '&', '(']) || after_range)
        && (boundary(chars.get(word_end), &[';', '|', '&', ')']) || range(word_end))
}

/// Whether the substitution is the commit of a `COMMIT:PATH` word whose path
/// is literal, as an argument of a Git command that prints that file. The
/// word starts at the lookup, so nothing the lookup prints can make it an
/// option, and every reading of it keeps the path as written.
///
/// A kept value is judged here as its lookup. Only `${NAME}:PATH` arrives that
/// way: zsh reads the text after `$NAME:` as a modifier, so the reader of kept
/// values never follows that spelling. Neither shell reads one after `}` or `)`.
pub(super) fn names_a_file(
    chars: &[char],
    spans: &[ShellCommandSubstitution],
    substitution: &ShellCommandSubstitution,
) -> bool {
    let (start, end) = (substitution.start, substitution.end);
    let quoted = inside_double_quotes(&chars[..start]);
    let word_start = if quoted {
        start.checked_sub(1).filter(|&quote| chars[quote] == '"')
    } else {
        Some(start)
    };
    let opens = word_start.is_some_and(|at| at > 0 && matches!(chars[at - 1], ' ' | '\t'));
    if !opens || chars.get(end) != Some(&':') {
        return false;
    }
    let path = chars[end + 1..]
        .iter()
        .take_while(|character| {
            character.is_ascii_alphanumeric()
                || matches!(character, '.' | '_' | '-' | '/' | '@' | '+')
        })
        .count();
    let mut after = end + 1 + path;
    if quoted {
        if chars.get(after) != Some(&'"') {
            return false;
        }
        after += 1;
    }
    path > 0
        && chars.get(after).is_none_or(|&next| {
            next.is_ascii_whitespace() || matches!(next, ';' | '|' | '&' | ')' | '>')
        })
        && words_before(chars, spans, word_start.unwrap_or(start)).is_some_and(|words| {
            words.split_first().is_some_and(|(program, arguments)| {
                program == "git"
                    && crate::command_compatibility::git_prints_a_named_object(arguments)
            })
        })
}

/// The words of the command ahead of the word at `word_start`, as the shell
/// reads them. An earlier lookup counts as one plain word, whatever it holds.
fn words_before(
    chars: &[char],
    spans: &[ShellCommandSubstitution],
    word_start: usize,
) -> Option<Vec<String>> {
    let segment = command_before(chars, spans, word_start)?;
    let begins = word_start - segment.chars().count();
    let text: String = (begins..word_start)
        .filter_map(|at| {
            match spans
                .iter()
                .find(|span| (span.start..span.end).contains(&at))
            {
                Some(span) if span.start == at => Some('x'),
                Some(_) => None,
                None => Some(chars[at]),
            }
        })
        .collect();
    crate::parser_segments::shell_tokens_preserving_redirects(&text).ok()
}

fn body_character(character: char) -> bool {
    character.is_ascii_alphanumeric()
        || matches!(
            character,
            ' ' | '-' | '_' | '.' | '/' | ':' | '=' | '%' | '~' | '^' | '@'
        )
}

/// `--verify`, `--short[=N]` and `-q` around exactly one revision, or one
/// `HEAD`-relative revision alone.
fn rev_parse(arguments: &[&str]) -> bool {
    let mut single = false;
    let mut operands = Vec::new();
    for argument in arguments {
        match *argument {
            "--verify" | "--short" => single = true,
            "-q" | "--quiet" => {}
            short if short.strip_prefix("--short=").is_some_and(digits) => single = true,
            operand if !operand.starts_with('-') => operands.push(operand),
            _ => return false,
        }
    }
    match operands.as_slice() {
        [operand] if single => revision(operand),
        [operand] if arguments.len() == 1 => head_relative(operand) || named(operand),
        [operand] => head_relative(operand),
        _ => false,
    }
}

/// A revision spelled with ref characters: no option, no absolute path, no
/// range.
fn revision(word: &str) -> bool {
    !word.is_empty()
        && !word.starts_with('-')
        && !word.starts_with('/')
        && !word.contains("..")
        && !word.contains('=')
        && !word.contains('%')
}

/// `HEAD` or `@`, then any `~N` / `^N` steps.
fn head_relative(word: &str) -> bool {
    let Some(rest) = word.strip_prefix("HEAD").or_else(|| word.strip_prefix('@')) else {
        return false;
    };
    steps(rest)
}

/// A branch, tag or remote-tracking ref (`origin/main`, `FETCH_HEAD`,
/// `v1.2`), then any `~N` / `^N` steps. Git refuses a ref name with a
/// component that is empty, starts with `.` or ends in `.lock`, so the word
/// names no dotfile, home path or absolute path.
fn named(word: &str) -> bool {
    let (name, rest) = word.split_at(word.find(['~', '^']).unwrap_or(word.len()));
    steps(rest)
        && revision(name)
        && !name.contains([':', '@'])
        && name
            .split('/')
            .all(|part| !part.is_empty() && !part.starts_with('.') && !part.ends_with(".lock"))
}

/// The revision a quoted `'REV^{commit}'` or `'REV^{}'` peels to a commit.
/// The quotes keep the braces from the shell; the word printed back when the
/// lookup misses is the same text without them.
fn peeled(word: &str) -> Option<&str> {
    let quoted = ['\'', '"']
        .into_iter()
        .find_map(|quote| word.strip_prefix(quote)?.strip_suffix(quote))?;
    quoted
        .strip_suffix("^{commit}")
        .or_else(|| quoted.strip_suffix("^{}"))
}

/// Nothing but `~N` / `^N` steps.
fn steps(mut rest: &str) -> bool {
    while let Some(after) = rest.strip_prefix(['~', '^']) {
        rest = after.trim_start_matches(|c: char| c.is_ascii_digit());
    }
    rest.is_empty()
}

fn digits(text: &str) -> bool {
    !text.is_empty() && text.chars().all(|c| c.is_ascii_digit())
}

/// Whether the end of `prefix` sits inside double quotes.
fn inside_double_quotes(prefix: &[char]) -> bool {
    let (mut single, mut double, mut escaped) = (false, false, false);
    for &character in prefix {
        if escaped {
            escaped = false;
            continue;
        }
        match character {
            '\\' if !single => escaped = true,
            '\'' if !double => single = !single,
            '"' if !single => double = !double,
            _ => {}
        }
    }
    double
}

#[path = "chain_literals_git_listing.rs"]
pub(super) mod listing;

#[cfg(test)]
#[path = "chain_literals_git_value_tests.rs"]
mod tests;
