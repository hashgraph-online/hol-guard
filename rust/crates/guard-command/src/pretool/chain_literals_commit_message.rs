//! A commit message read from a quoted heredoc, whatever characters it uses.
//!
//! `git commit -m "$(cat <<'EOF' ... EOF)"` is how agents write a multi-line
//! commit message. The projection writes the message in place of the
//! substitution, so it refuses a message holding a character that would end
//! the double-quoted word, reopen the shell or read as a glob to the screens
//! downstream, and anything outside ASCII. Ordinary messages hold all of
//! those: a function name in backticks, `a[key]`, `"\n"`, an em dash. Such a
//! commit went to review although the shell never reads its message as
//! anything but data.
//!
//! Git only ever reads the value of `-m` or `--message` as the message, never
//! as a path, a pattern or an option. In that one place the projection keeps
//! the message and writes each character it may not carry as `_`, so no
//! character in the projected command can be read as syntax and the command
//! judged runs the same program with the same options. Every other use of a
//! heredoc value keeps the refusal.
//!
//! `gh` reads the text flags of the commands that post to a pull request,
//! issue or release the same way: `gh pr create --body "$(cat <<'EOF' ...)"`
//! is how agents open a pull request, and the body is Markdown full of
//! backticks, brackets and asterisks. `gh_text` names those flags.

use crate::shell_structure::ShellCommandSubstitution;

/// What a character the projection may not carry becomes in a message.
pub(super) const STAND_IN: char = '_';

/// Identify a GitHub text flag or a Git commit message. For Git,
/// the command begins `git commit`, every word after that but
/// the last is a flag known to take no value, and the last one, set apart by
/// a blank, is `-m` or `--message`. A flag that takes a value, a repeated
/// `-m` or `--` would make Git read the substitution as that value or as a
/// path, so each refuses.
///
/// `chars` is the heredoc-masked command. Quotes are followed so an operator
/// inside a quoted word does not start a command. An earlier substitution in
/// the same command refuses, since its value is not a word read here.
pub(super) fn message_slot(
    chars: &[char],
    spans: &[ShellCommandSubstitution],
    substitution: &ShellCommandSubstitution,
) -> Option<Message> {
    let opens = substitution.start.checked_sub(1)?;
    if chars.get(opens) != Some(&'"') {
        return None;
    }
    // `--message="$(...)"` is the same slot written as one word: the shell
    // joins the flag and the quoted value, and Git splits them at `=`.
    let joined = joined_message_start(chars, opens);
    let word_ends = joined.unwrap_or(opens);
    if !word_ends
        .checked_sub(1)
        .and_then(|before| chars.get(before))
        .is_some_and(|before| *before == ' ' || *before == '\t')
    {
        return None;
    }
    let (mut single, mut double, mut escaped) = (false, false, false);
    let mut begins = 0usize;
    for (at, &character) in chars.iter().enumerate().take(opens) {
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
    if single
        || double
        || escaped
        || spans
            .iter()
            .any(|span| span.start < opens && span.end > begins)
    {
        return None;
    }
    let segment: String = chars[begins..word_ends].iter().collect();
    // An escaped blank joins the words on either side into one, so the
    // words split here would not be the words the shell passes.
    if segment.contains("\\ ") || segment.contains("\\\t") {
        return None;
    }
    // A line continuation is removed, so the words on either side of it join
    // unless a blank already stands between them.
    let segment = segment.replace("\\\n", "");
    let raw_words: Vec<&str> = segment.split_whitespace().collect();
    if gh_text::text_flag(&raw_words) {
        return Some(Message::GitHub);
    }
    let mut owned = split_shell_words(&segment);
    if joined.is_some() {
        owned.push("--message".to_owned());
    }
    let words: Vec<&str> = owned.iter().map(String::as_str).collect();
    commit_message_flag(&words).then_some(Message::Git)
}

#[derive(Clone, Copy)]
pub(super) enum Message {
    Git,
    GitHub,
}

/// The flag of the joined `--message=<value>` spelling, up to its value.
const JOINED_MESSAGE: &str = "--message=";

/// Where the shell word holding a double-quoted substitution starts. A commit
/// message slot may also be the joined `--message="$(...)"` word, which
/// `message_slot` already read as the whole flag and value.
pub(super) fn quoted_word_start(chars: &[char], opens: usize, message: bool) -> usize {
    message
        .then(|| joined_message_start(chars, opens))
        .flatten()
        .unwrap_or(opens)
}

/// Where the joined `--message=` flag begins when it ends right before the
/// quote at `opens`.
pub(super) fn joined_message_start(chars: &[char], opens: usize) -> Option<usize> {
    opens.checked_sub(JOINED_MESSAGE.len()).filter(|start| {
        chars[*start..opens]
            .iter()
            .copied()
            .eq(JOINED_MESSAGE.chars())
    })
}

/// Split shell words while keeping single- and double-quoted strings intact
/// (e.g. `-c user.name="Sample Dev"` stays one word `user.name=Sample Dev`).
fn split_shell_words(segment: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut in_word = false;
    let (mut single, mut double, mut escaped) = (false, false, false);
    for ch in segment.chars() {
        if escaped {
            current.push(ch);
            in_word = true;
            escaped = false;
        } else if ch == '\\' && !single {
            escaped = true;
            in_word = true;
        } else if ch == '\'' && !double {
            single = !single;
            in_word = true;
        } else if ch == '"' && !single {
            double = !double;
            in_word = true;
        } else if ch.is_whitespace() && !single && !double {
            if in_word {
                words.push(std::mem::take(&mut current));
                in_word = false;
            }
        } else {
            current.push(ch);
            in_word = true;
        }
    }
    if in_word {
        words.push(current);
    }
    words
}

/// `git [-C <dir> | -c <identity>]* commit [flags] -m` or `--message`, every
/// flag before `-m` known to take no value.
fn commit_message_flag(words: &[&str]) -> bool {
    let Some((&"git", mut rest)) = words.split_first() else {
        return false;
    };
    while let [flag, value, tail @ ..] = rest {
        if (*flag == "-C" && !value.is_empty() && !value.starts_with('-'))
            || (*flag == "-c" && crate::pretool::git_local_writes::forms::names_the_author(value))
        {
            rest = tail;
        } else {
            break;
        }
    }
    let [commit, flags @ ..] = rest else {
        return false;
    };
    let [before @ .., last] = flags else {
        return false;
    };
    *commit == "commit"
        && (*last == "-m" || *last == "--message")
        && before.iter().all(|flag| valueless_flag(flag))
}

#[path = "chain_literals_gh_text.rs"]
mod gh_text;

/// `git commit` options that never take the next word as their value.
const VALUELESS_LONG: [&str; 16] = [
    "--all",
    "--allow-empty",
    "--allow-empty-message",
    "--amend",
    "--edit",
    "--gpg-sign",
    "--no-edit",
    "--no-gpg-sign",
    "--no-post-rewrite",
    "--no-signoff",
    "--no-verify",
    "--quiet",
    "--reset-author",
    "--signoff",
    "--verbose",
    "--verify",
];

/// A flag known to take no value, such as `-a`, `-as`, `-S` or `--amend`.
/// Short flags may be grouped; `-S` stands alone, since a letter after it is
/// its key.
fn valueless_flag(word: &str) -> bool {
    if VALUELESS_LONG.contains(&word) || word == "-S" {
        return true;
    }
    word.strip_prefix('-').is_some_and(|letters| {
        !letters.is_empty()
            && letters
                .bytes()
                .all(|letter| matches!(letter, b'a' | b'e' | b'n' | b'q' | b's' | b'v'))
    })
}

/// The message as the projection writes it: each character `carried`
/// refuses becomes `_`.
pub(super) fn projected(body: &str, carried: impl Fn(char) -> bool) -> String {
    body.chars()
        .map(|character| {
            if carried(character) {
                character
            } else {
                STAND_IN
            }
        })
        .collect()
}

/// What the projection writes for a message Git prints from its own log.
pub(super) const LOGGED_VALUE: &str = "hol-guard-logged-message";

/// The formats that print a commit's message: all of it, its subject or its
/// body.
const MESSAGE_FORMATS: [&str; 3] = ["%B", "%s", "%b"];

/// Whether `body` is `git log -1` printing one commit's message, the shape an
/// agent uses to keep a message while adding a trailer:
/// `git commit --amend -m "$(git log -1 --format=%B)\n\nCo-Authored-By: ..."`.
///
/// Git reads a `-m` value only as message text, and the substitution sits in a
/// double-quoted word, so what the log prints is never split, globbed or read
/// as syntax. The bare `git log` is still judged as a command of its own. Only
/// `-1` (or `-n 1`, `-n1`, `--max-count=1`), one message format and an
/// optional `HEAD` are accepted, so the body cannot name a path, a pager or an
/// output file.
pub(crate) fn logged_message(body: &str) -> bool {
    let words: Vec<&str> = body.split_whitespace().collect();
    let [git, log, rest @ ..] = &words[..] else {
        return false;
    };
    // A newline inside the substitution separates commands, so any word
    // after it would run as a command of its own.
    if *git != "git"
        || *log != "log"
        || body.contains(['\'', '"', '\\', '$', '`'])
        || body.trim().contains(['\n', '\r'])
    {
        return false;
    }
    let (mut count, mut format) = (false, false);
    let mut at = 0;
    while let Some(word) = rest.get(at) {
        match *word {
            "-1" | "-n1" | "--max-count=1" if !count => count = true,
            "-n" if !count && rest.get(at + 1) == Some(&"1") => {
                count = true;
                at += 1;
            }
            "HEAD" => {}
            _ if !format && message_format(word) => format = true,
            _ => return false,
        }
        at += 1;
    }
    count && format
}

/// `--format=F`, `--pretty=F` or `--pretty=format:F` / `tformat:F` for a
/// message format `F`.
fn message_format(word: &str) -> bool {
    let Some(value) = word
        .strip_prefix("--format=")
        .or_else(|| word.strip_prefix("--pretty="))
    else {
        return false;
    };
    let value = value
        .strip_prefix("format:")
        .or_else(|| value.strip_prefix("tformat:"))
        .unwrap_or(value);
    MESSAGE_FORMATS.contains(&value)
}
