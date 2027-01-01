//! The directory a chain enters first: `cd src && echo "n: $(wc -l < one.ts)"`.
//!
//! A printed value is read as a stand-in only when nothing ahead of it could
//! change what its command reads, and a `cd` does. An agent starts most
//! chains with one, though, and a `cd` that opens the chain is the one step
//! whose effect is known: it names one literal directory and every later step
//! runs after it. The command the value comes from is then judged behind the
//! same `cd`, as the chain it is in that directory, so what it reads there is
//! what decides. Any later `cd` still steers.

use crate::shell_structure::ShellCommandSubstitution;

/// Where the text after a leading `cd <directory>` and its separator starts;
/// `0` when the chain does not open with one, or when a later step could run
/// outside the directory it enters.
///
/// The directory is one literal word, so nothing expands in it. A lone `&`
/// puts the list ahead of it, the `cd` included, in a subshell, which leaves
/// the steps after it where the chain started; `&>` is one in a plain POSIX
/// shell.
pub(in super::super) fn entry_end(chars: &[char]) -> usize {
    entry(chars).map_or(0, |(end, _)| end)
}

/// The command `substitution` runs: for one read as a printed `value` or as
/// a count inside arithmetic, behind the `cd` the chain opens with.
///
/// After `cd a && ...` the rest of that list runs only once the `cd`
/// succeeded. Past a `;`, a line break or `||` it also runs when the `cd`
/// failed, so the two are then joined with `;`, which is judged for both.
pub(in super::super) fn judged(
    chars: &[char],
    substitution: &ShellCommandSubstitution,
    value: &str,
) -> String {
    let body = &substitution.body;
    // A count read inside arithmetic is judged behind the same `cd`, since
    // its slot check also lets the opening `cd` stand.
    let behind = value == super::DISPLAY_VALUE || value == super::arithmetic::COUNT_VALUE;
    let Some((end, word)) = entry(chars).filter(|_| behind) else {
        return body.clone();
    };
    let listed = chars[end.saturating_sub(2)..end] == ['&', '&']
        && !chars[end..substitution.start.max(end)]
            .iter()
            .any(|c| matches!(c, ';' | '\n' | '|'));
    let joint = if listed { " &&" } else { ";" };
    format!("cd {word}{joint} {body}")
}

/// The end of the opening `cd` with its separator, and the directory word as
/// written.
fn entry(chars: &[char]) -> Option<(usize, String)> {
    let blank = |c: &char| matches!(c, ' ' | '\t');
    let after_blanks = |from: usize| {
        chars[from..]
            .iter()
            .position(|c| !blank(c))
            .map(|at| from + at)
    };
    let start = after_blanks(0)?;
    if chars.get(start..start + 2)? != ['c', 'd'] || !blank(chars.get(start + 2)?) {
        return None;
    }
    let word_start = after_blanks(start + 2)?;
    let quote = Some(chars[word_start]).filter(|c| matches!(c, '"' | '\''));
    let inner_start = word_start + usize::from(quote.is_some());
    let inner_end = inner_start
        + chars[inner_start..].iter().position(|&c| {
            !(c.is_ascii_alphanumeric()
                || matches!(c, '/' | '.' | '_' | '-' | '+' | '@' | ',')
                || (c == ' ' && quote.is_some())
                || (c == '~' && quote.is_none()))
        })?;
    let inner = &chars[inner_start..inner_end];
    let word_end = match quote {
        Some(quote) if chars[inner_end] == quote => inner_end + 1,
        Some(_) => return None,
        None => inner_end,
    };
    // `cd -` and `cd +1` name a directory the shell remembers, and `~name`
    // one it looks up.
    let home = inner.first() == Some(&'~');
    if inner.is_empty()
        || matches!(inner[0], '-' | '+')
        || (home && inner.get(1).is_some_and(|&c| c != '/'))
        || inner[usize::from(home)..].contains(&'~')
    {
        return None;
    }
    let at = after_blanks(word_end)?;
    let end = match (chars[at], chars.get(at + 1)) {
        ('&', Some('&')) => at + 2,
        (';', Some(next)) if *next != ';' => at + 1,
        ('\n', _) => at + 1,
        _ => return None,
    };
    (!backgrounds(&chars[end..])).then(|| (end, chars[word_start..word_end].iter().collect()))
}

/// Whether a step in `text` may be put in the background. An `&` inside a
/// plain quoted word is text, as in `echo "lines & files"`. Where the quotes
/// cannot be followed character by character, every lone `&` counts.
/// `&&` and the `>&` of a redirect are not one, unless their first character is
/// escaped: `sleep 1 \>& ls` puts `sleep` in the background.
fn backgrounds(text: &[char]) -> bool {
    let quoted = quoted_text(text);
    let escaped = |at: usize| {
        let before = text[..at].iter().rev();
        before.take_while(|&&c| c == '\\').count() % 2 == 1
    };
    (0..text.len()).any(|at| {
        text[at] == '&'
            && (text.get(at + 1) != Some(&'&') || escaped(at))
            && (at == 0 || !matches!(text[at - 1], '&' | '>') || escaped(at - 1))
            && !quoted.as_ref().is_some_and(|quoted| quoted[at])
    })
}

/// Which characters stand inside quotes, outside any expansion. `None` when an
/// escape, a comment, a heredoc, a backtick or an expansion that holds quotes
/// or brackets of its own could leave this walk out of step with the shell.
fn quoted_text(text: &[char]) -> Option<Vec<bool>> {
    let mut quoted = vec![false; text.len()];
    let mut quote = None;
    let mut at = 0;
    while at < text.len() {
        let c = text[at];
        let next = text.get(at + 1);
        match (quote, c) {
            (Some('\''), _) if c != '\'' => quoted[at] = true,
            (_, '\\' | '`') | (None, '#') => return None,
            (None, '<') if next == Some(&'<') => return None,
            (None, '$') if matches!(next, Some('\'' | '"')) => return None,
            (_, '$') if matches!(next, Some('(' | '{')) => {
                let closes = if next == Some(&'(') { ')' } else { '}' };
                let body = &text[at + 2..];
                let end = body.iter().position(|&c| c == closes)?;
                if body[..end]
                    .iter()
                    .any(|c| matches!(c, '\'' | '"' | '\\' | '`' | '(' | '{' | '#'))
                {
                    return None;
                }
                at += end + 2;
            }
            (None, '\'' | '"') => quote = Some(c),
            (Some(open), _) if open == c => quote = None,
            (Some(_), _) => quoted[at] = true,
            (None, _) => {}
        }
        at += 1;
    }
    quote.is_none().then_some(quoted)
}

#[cfg(test)]
#[path = "chain_literals_display_entered_tests.rs"]
mod tests;
