//! Whether a value read into `printf` stands as a word of its own, never
//! inside the format.

/// Whether the expansion at `start` begins a word of its own after a
/// `printf` whose earlier words are all complete literals, so the value is
/// never part of the format. A quote still open before it
/// (`printf " $value" PATH`) puts the value inside the format word, where a
/// `%n` it holds would write a variable; so does an escaped blank
/// (`printf \ "$value"`). A value with no format word ahead of it
/// (`printf "$value"`) is the format itself.
///
/// The words are read strictly rather than with the full shell rules: each
/// must be plain characters, single-quoted text, or double-quoted text with
/// no expansion and no backslash that escapes a character. Anything else, including
/// an earlier substitution, keeps the value unread.
pub(super) fn own_word(masked: &[char], begin: usize, start: usize) -> bool {
    let before = &masked[begin..start];
    let head = before.strip_suffix(&['"']).unwrap_or(before);
    if !head.last().is_some_and(|c| matches!(c, ' ' | '\t')) {
        return false;
    }
    let mut words = Vec::new();
    let mut index = 0;
    while index < head.len() {
        if matches!(head[index], ' ' | '\t') {
            index += 1;
            continue;
        }
        let Some(end) = literal_word_end(head, index) else {
            return false;
        };
        words.push(head[index..end].iter().collect::<String>());
        index = end;
    }
    let words = words
        .iter()
        .skip_while(|word| matches!(word.as_str(), "do" | "then" | "else"))
        .collect::<Vec<_>>();
    words.len() >= 2 && words[0] == "printf"
}

/// The end of the literal word that starts at `index`, or `None` when the
/// word holds anything but plain characters and quoted literal text.
fn literal_word_end(head: &[char], mut index: usize) -> Option<usize> {
    while index < head.len() && !matches!(head[index], ' ' | '\t') {
        match head[index] {
            '\'' => {
                let close = head[index + 1..].iter().position(|&c| c == '\'')?;
                index += close + 2;
            }
            '"' => {
                let close = head[index + 1..].iter().position(|&c| c == '"')?;
                let body = &head[index + 1..index + 1 + close];
                // `\n` stays two characters inside double quotes; a
                // backslash before a quote, backslash or expansion does not.
                let escapes = body.iter().enumerate().any(|(at, &c)| {
                    c == '\\'
                        && body
                            .get(at + 1)
                            .is_none_or(|next| matches!(next, '\\' | '$' | '`'))
                });
                if escapes || body.iter().any(|c| matches!(c, '$' | '`')) {
                    return None;
                }
                index += close + 2;
            }
            c if c.is_ascii_alphanumeric()
                || matches!(c, '%' | '.' | '_' | ':' | '-' | '/' | '=' | ',') =>
            {
                index += 1;
            }
            _ => return None,
        }
    }
    Some(index)
}

/// Whether the name at `at` is a word `git` or `gh` reads for itself and the
/// shell only passes on, so it reads no value: the subcommand of a plain `git`
/// command, as `rev` is in `git rev-parse` once an earlier round wrote a
/// capture out in place, or the name of an option, as `job` is in
/// `gh run view --job "$job"`.
///
/// `git` or `gh` must be the whole command word. Arithmetic reads `--job` as
/// a step down of the variable, so an option name behind a bracket is refused.
pub(super) fn read_by_the_tool(chars: &[char], begin: usize, at: usize) -> bool {
    let before: String = chars[begin..at].iter().collect();
    let blank = |c: char| matches!(c, ' ' | '\t');
    let mut command = before.trim_start_matches(blank);
    for opener in ["do", "then", "else"] {
        if let Some(rest) = command.strip_prefix(opener) {
            if rest.starts_with(blank) {
                command = rest.trim_start_matches(blank);
                break;
            }
        }
    }
    let Some((program, words)) = command.split_once(blank) else {
        return false;
    };
    let option = before.trim_end_matches('-');
    (program == "git" && words.chars().all(blank))
        || (matches!(program, "git" | "gh")
            && option.len() < before.len()
            && option.ends_with(blank)
            && !words.contains(['(', '[', '`']))
}
