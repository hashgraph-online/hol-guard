//! A substitution that fills part of the endpoint a `gh api` call reads:
//! `gh api "repos/example-org/example-repo/activity?ref=refs/heads/$(gh pr
//! view 12 --json headRefName --jq .headRefName)&per_page=8"`.
//!
//! An agent looks a value up with one GitHub read and passes it to the next
//! as part of the path or the query. The value lands inside the
//! double-quoted endpoint word, which `gh api` always reads as one endpoint.
//! The method is chosen only by `--method` and the field and input options,
//! never by the endpoint, and the rest of the call is judged on the projected
//! text, so a `-X DELETE` or `-f` written after the endpoint still counts.
//! What the value can change is which GitHub endpoint a read asks for, and
//! every endpoint a plain read can name is read the same way. The inner
//! command is judged as a command of its own by the caller before the
//! projection is used.
//!
//! The slot is refused when:
//!
//! - the substitution is not inside double quotes, where the shell would
//!   split the value into words of its own, an option among them, unless the
//!   lookup prints nothing but ids (`gh_id::printed`) and the rest of the word
//!   has no `?` or `&`;
//! - the endpoint word is not the first word after `gh api` and its options
//!   that take no value, so it might not be the endpoint at all;
//! - the word has no literal path segment of its own ahead of the value
//!   (`repos/`): a value at the start could begin with `-` and be read as an
//!   option, name `graphql`, whose request is a query of its own, or name a
//!   full URL on another host;
//! - the literal segment does not open with a letter or a digit: `"-q.a/…"`
//!   is an option with an attached value, not an endpoint;
//! - any other character of the word is not one a static endpoint may hold,
//!   or another substitution or expansion shares the word;
//! - grouping, a subshell or a redirection stands ahead of the slot, the
//!   chain could change what the inner command reads (`cd`, an assignment,
//!   `alias`, a function definition), or the command uses `$'...'`, `$"..."`
//!   or a `#` comment, as for a printed value (`display`).

use super::super::gh_id::printed::prints_ids;
use super::{commented, dollar_quoted, looped, steered, unquoted_words, MAX_BODY_CHARS};
use crate::shell_structure::ShellCommandSubstitution;

/// Options of `gh api` that take no value, so the word after one is still the
/// endpoint. They change how the answer is paged and printed.
const FLAGS: [&str; 5] = [
    "--allow-escape-sequences",
    "--include",
    "--paginate",
    "--slurp",
    "-i",
];

/// A character a static `gh api` endpoint may hold. `{` and `}` are left
/// out: `gh` fills `{owner}` and its siblings itself.
fn endpoint_character(character: char) -> bool {
    character.is_ascii_alphanumeric() || "_./:+,@=?&-".contains(character)
}

/// A character of the first path segment: no `:`, so no URL scheme.
fn segment_character(character: char) -> bool {
    character.is_ascii_alphanumeric() || "_.-".contains(character)
}

fn in_span(spans: &[ShellCommandSubstitution], at: usize) -> bool {
    spans.iter().any(|span| span.start <= at && at < span.end)
}

/// Whether `substitution` fills part of the endpoint of a `gh api` call,
/// behind a literal first path segment.
///
/// `chars` is the heredoc-masked command, which keeps every index.
pub(in super::super) fn endpoint_slot(
    chars: &[char],
    spans: &[ShellCommandSubstitution],
    substitution: &ShellCommandSubstitution,
) -> bool {
    let body = &substitution.body;
    if substitution.kind != "dollar"
        || body.len() > MAX_BODY_CHARS
        || body.contains('$')
        || body.contains('`')
        || body.contains("<<")
        || body.contains('\n')
    {
        return false;
    }
    if dollar_quoted(chars, spans) || commented(chars, spans) {
        return false;
    }
    let (mut single, mut double, mut escaped) = (false, false, false);
    let (mut begins, mut word_start) = (0usize, 0usize);
    for (at, &character) in chars.iter().enumerate().take(substitution.start) {
        if in_span(spans, at) {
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
            '(' | ')' | '{' | '}' | '<' | '>' if !single && !double => return false,
            ';' | '&' | '|' | '\n' if !single && !double => {
                begins = at + 1;
                word_start = at + 1;
            }
            c if c.is_ascii_whitespace() && !single && !double => word_start = at + 1,
            _ => {}
        }
    }
    let steering_end = if looped(chars, spans) {
        chars.len()
    } else {
        substitution.start
    };
    if single || (!double && !prints_ids(body)) || steered(chars, spans, steering_end) {
        return false;
    }
    // The endpoint word opens its quote first, when it has one, and holds
    // nothing but a literal prefix ahead of the value.
    let text_start = word_start + usize::from(double);
    if (double && chars.get(word_start) != Some(&'"'))
        || (text_start..substitution.start).any(|at| in_span(spans, at))
    {
        return false;
    }
    let prefix = &chars[text_start..substitution.start];
    // Outside quotes `?` is a pattern and `&` ends the command.
    let endpoint_character = |c: char| endpoint_character(c) && (double || !matches!(c, '?' | '&'));
    let Some(slash) = prefix.iter().position(|&c| c == '/') else {
        return false;
    };
    // The segment opens with a letter or a digit: `"-q.a/$(...)"` passes
    // every segment character, yet `gh` reads it as `-q` with an attached jq
    // filter whose tail is the value, and the next word becomes the endpoint.
    if slash == 0
        || !prefix[0].is_ascii_alphanumeric()
        || !prefix[..slash].iter().copied().all(segment_character)
        || !prefix.iter().copied().all(endpoint_character)
    {
        return false;
    }
    // After the value, more literal endpoint text up to the closing quote,
    // and then the end of the word.
    let tail = &chars[substitution.end..];
    let length = tail
        .iter()
        .position(|&c| !endpoint_character(c))
        .unwrap_or(tail.len());
    let end = substitution.end + length;
    if (substitution.end..end).any(|at| in_span(spans, at))
        || (double && chars.get(end) != Some(&'"'))
    {
        return false;
    }
    if chars
        .get(end + usize::from(double))
        .is_some_and(|&next| !next.is_ascii_whitespace() && !";&|".contains(next))
    {
        return false;
    }
    let Some(words) = unquoted_words(&chars[begins..word_start], begins, spans) else {
        return false;
    };
    let mut words = words.as_slice();
    while let Some((first, rest)) = words.split_first() {
        if matches!(first.as_str(), "do" | "then" | "else" | "!") {
            words = rest;
        } else {
            break;
        }
    }
    matches!(words, [program, verb, flags @ ..]
        if program == "gh" && verb == "api" && flags.iter().all(|flag| FLAGS.contains(&flag.as_str())))
}

#[cfg(test)]
#[path = "chain_literals_gh_endpoint_tests.rs"]
mod tests;
