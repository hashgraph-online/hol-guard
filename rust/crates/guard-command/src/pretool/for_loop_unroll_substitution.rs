//! The `$( … )` command substitutions a loop body may hold.
//!
//! The loop writes its word where the reference stood, and the unrolled text
//! is judged in full, so a substitution has to read as the same command once
//! the word is in place. The reader keeps a small grammar it can write back
//! exactly as the shell runs it, and anything outside it keeps the loop
//! reviewed.

use super::super::words::parent_mark;
use super::MARKER;

/// Consume a `$( … )` command substitution (the `$` is already consumed and
/// `chars[*i]` is its `(`) and return it with each reference to the loop
/// variable turned into the placeholder.
///
/// Every substitution may hold plain words: letters, digits and the
/// punctuation in [`PLAIN`]. A loop that binds a name may also read it, as an
/// unquoted `$NAME` or `${NAME}`, and may use a little more of the shell, as
/// `echo "$f: $(wc -l < "$f")"` and `$(tail -1 $f | cut -c1-5)` do:
///
/// - a double-quoted word, whose quotes are written back with it, so the
///   word the loop writes in stays one field. Inside it only the loop
///   variable expands;
/// - a single-quoted word, written back as it stood, which expands nothing
///   and holds any `"` in pairs;
/// - a pipe into a further command, which a list that binds no name may
///   also use: each stage still starts with a plain command word;
/// - a `<` reading a file into the command;
/// - `2>/dev/null` and `2>&1`, which open nothing a proof needs to read, and
///   which a list that binds no name may also use.
///
/// Every pipeline stage starts with a plain command word that holds no
/// reference, no quote and no `=`, so the loop variable never names the
/// program and no assignment hands command position to a later word. A `(` or
/// `)` anywhere inside, even quoted, keeps the review: the readers after this
/// one find the end of a substitution at its first `)`.
///
/// A list that binds no name (an empty `name`) keeps plain words, quoted
/// words that expand nothing and the error redirections above, such as the `--jq '.status + " " + .conclusion'`
/// a poll hands `gh` or the `awk -F'\t' '$2=="pending"'` it pipes into. It is
/// written back as it stood, so the flat list runs the same command the
/// construct ran.
pub(super) fn plain_substitution(
    chars: &[(usize, char)],
    i: &mut usize,
    name: &str,
) -> Option<String> {
    *i += 1;
    if chars.get(*i).is_some_and(|(_, c)| *c == '(') {
        return None;
    }
    let named = !name.is_empty();
    let mut inner = String::new();
    let mut stage_starts = vec![0usize];
    loop {
        let c = chars.get(*i)?.1;
        *i += 1;
        match c {
            ')' => break,
            '$' if named => inner.push(variable(chars, i, name)?),
            '"' => double_quoted(chars, i, name, &mut inner)?,
            '\'' => single_quoted(chars, i, &mut inner, !named)?,
            '|' => {
                if matches!(next(chars, *i), Some('|' | '&')) {
                    return None;
                }
                inner.push('|');
                stage_starts.push(inner.len());
            }
            '<' if named => {
                if matches!(next(chars, *i), Some('<' | '(' | '>' | '&')) {
                    return None;
                }
                inner.push('<');
            }
            '>' if inner.ends_with(" 2") => {
                let target = error_target(chars, *i)?;
                inner.push('>');
                inner.push_str(target);
                *i += target.chars().count();
            }
            c if c.is_ascii_alphanumeric() || PLAIN.contains(c) => inner.push(c),
            // `HEAD~$n` and `HEAD^`: the mark Git reads as a parent.
            '~' | '^' if parent_mark(word_so_far(&inner)) => inner.push(c),
            _ => return None,
        }
    }
    let mut ends = stage_starts.iter().skip(1).map(|end| end - 1);
    for &start in &stage_starts {
        let end = ends.next().unwrap_or(inner.len());
        let command = inner[start..end].split(' ').find(|word| !word.is_empty())?;
        if !command
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || COMMAND.contains(c))
        {
            return None;
        }
    }
    Some(format!("$({inner})"))
}

/// The part of the word being read that a `~` would continue. The shell also
/// expands a `~` after a `:` or `=`, and a mark there follows neither a letter
/// nor a digit, so only the start of the word matters here.
fn word_so_far(inner: &str) -> &str {
    let start = inner
        .rfind([' ', '|', '<', '>', '"', '\''])
        .map_or(0, |at| at + 1);
    &inner[start..]
}

/// The punctuation a plain word may hold.
const PLAIN: &str = " -_./:=,+%@";

/// The punctuation a command word may hold: [`PLAIN`] without the space and
/// the `=` that would make the word an assignment.
const COMMAND: &str = "-_./:,+%@";

fn next(chars: &[(usize, char)], at: usize) -> Option<char> {
    chars.get(at).map(|(_, c)| *c)
}

/// Read `NAME` or `{NAME}` after a `$` and return the placeholder when it is
/// the loop variable. Any other name, or a `${NAME…}` operator, keeps the
/// review.
fn variable(chars: &[(usize, char)], i: &mut usize, name: &str) -> Option<char> {
    let braced = next(chars, *i) == Some('{');
    if braced {
        *i += 1;
    }
    let mut ident = String::new();
    while let Some(c) = next(chars, *i).filter(|c| c.is_ascii_alphanumeric() || *c == '_') {
        ident.push(c);
        *i += 1;
    }
    if ident != name {
        return None;
    }
    if braced {
        if next(chars, *i)? != '}' {
            return None;
        }
        *i += 1;
    }
    Some(MARKER)
}

/// A double-quoted word whose opening `"` is already consumed. Inside double
/// quotes the shell expands only `$`, a backquote and a backslash escape, so
/// every other character is written back as text, and a `$` may only read the
/// loop variable.
///
/// A loop only reaches here over plain words (a pattern or a spaced word keeps
/// its review before any substitution is written out), so a quoted word made
/// of plain characters and the loop variable is the same single word without
/// its quotes. It is written out bare, the spelling the proofs read: `"$f"`
/// becomes `$f`. Any other quoted word keeps its quotes.
fn double_quoted(
    chars: &[(usize, char)],
    i: &mut usize,
    name: &str,
    inner: &mut String,
) -> Option<()> {
    let mut word = String::new();
    loop {
        let c = chars.get(*i)?.1;
        *i += 1;
        match c {
            '"' => break,
            // With no name bound, nothing inside the quotes may expand.
            '$' if name.is_empty() => return None,
            '$' => word.push(variable(chars, i, name)?),
            '`' | '\\' | '(' | ')' => return None,
            c if c.is_control() => return None,
            c => word.push(c),
        }
    }
    // A bare word right before `<` or `>` would be read as a descriptor when
    // it is, or becomes, all digits: `"$f"<x` opens a file named `0`, while
    // `0<x` redirects standard input. Such a word keeps its quotes.
    let before_redirect = chars
        .get(*i)
        .is_some_and(|(_, next)| matches!(next, '<' | '>'));
    let bare = !word.is_empty()
        && !before_redirect
        && word
            .chars()
            .all(|c| c == MARKER || c.is_ascii_alphanumeric() || COMMAND.contains(c) || c == '=');
    if bare {
        inner.push_str(&word);
    } else {
        inner.push('"');
        inner.push_str(&word);
        inner.push('"');
    }
    Some(())
}

/// A single-quoted word whose opening `'` is already consumed. The shell
/// expands nothing inside it, so it is written back as it stood.
///
/// A `"` inside one is literal text. Only a loop that binds a name runs the
/// quote scanners that would misread it, so `literal_double` allows any of
/// them for a list that binds none.
///
/// A loop that binds a name keeps an even number of them, as in
/// `--jq '.state + " " + .title'`. The scanners read `"$f: $(…)"` as one
/// double-quoted run and do not see the substitution open a new quoting
/// context, so each `"` here flips what they take to be quoted. A pair flips
/// it back before the word ends. Between the two, they misread only the plain
/// characters this word allows, never a quote, a parenthesis, a backslash or
/// the loop variable, so the misreading can only add a refusal. A `\` before
/// a letter is the one backslash either kind keeps (see the match below).
fn single_quoted(
    chars: &[(usize, char)],
    i: &mut usize,
    inner: &mut String,
    literal_double: bool,
) -> Option<()> {
    inner.push('\'');
    let mut doubles = 0usize;
    loop {
        let c = chars.get(*i)?.1;
        *i += 1;
        match c {
            '\'' => {
                inner.push('\'');
                return (literal_double || doubles % 2 == 0).then_some(());
            }
            '"' => {
                doubles += 1;
                inner.push('"');
            }
            // A `\` here would put the other quote scanners, which do not
            // track single quotes, out of step with the shell. A `\` before a
            // letter, as in `awk -F'\t'` or `tr '\n' ' '`, escapes nothing any
            // of them reads: quoted or bare, they take the letter as a plain
            // character, so either kind of list keeps it.
            '\\' if next(chars, *i).is_some_and(|c| c.is_ascii_alphabetic()) => {
                inner.push('\\');
            }
            '(' | ')' | '\\' => return None,
            c if c.is_control() => return None,
            c => inner.push(c),
        }
    }
}

/// The target of a `2>` that opens nothing: the null device or a copy of
/// standard output. It must end the word.
fn error_target(chars: &[(usize, char)], at: usize) -> Option<&'static str> {
    let rest: String = chars[at.min(chars.len())..]
        .iter()
        .take(10)
        .map(|(_, c)| *c)
        .collect();
    ["/dev/null", "&1"].into_iter().find(|target| {
        rest.strip_prefix(target)
            .is_some_and(|after| after.starts_with([' ', ')', '|']))
    })
}
