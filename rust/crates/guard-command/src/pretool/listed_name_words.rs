//! Stages, words and substitutions of the plain lists
//! [`super::names`](super) reads.
//!
//! The scan keeps quotes, escapes and `$( ... )` whole, and returns `None`
//! for every construct it does not model: a subshell, a process
//! substitution, a backtick, a here-document, arithmetic, a background job.

/// The index after the `)` closing the `$(` at `at`.
pub(super) fn substitution_end(bytes: &[u8], at: usize) -> Option<usize> {
    if bytes.get(at + 2) == Some(&b'(') {
        return None;
    }
    let mut index = at + 2;
    while index < bytes.len() {
        match bytes[index] {
            b')' => return Some(index + 1),
            b'(' => return None,
            _ => index = unit_end(bytes, index)?,
        }
    }
    None
}

/// Whether `word` is one double-quoted span, whose expansions stay one word.
pub(super) fn one_quoted_span(word: &str) -> bool {
    word.starts_with('"') && unit_end(word.as_bytes(), 0) == Some(word.len())
}

/// The index after the quoted text, escape, expansion or plain byte at `at`.
fn unit_end(bytes: &[u8], at: usize) -> Option<usize> {
    match bytes[at] {
        b'\\' => (at + 1 < bytes.len() && bytes[at + 1] != b'\n').then_some(at + 2),
        b'\'' => Some(at + 2 + bytes[at + 1..].iter().position(|&byte| byte == b'\'')?),
        b'"' => {
            let mut index = at + 1;
            while index < bytes.len() {
                index = match bytes[index] {
                    b'"' => return Some(index + 1),
                    b'\'' => index + 1,
                    _ => unit_end(bytes, index)?,
                };
            }
            None
        }
        b'$' => match bytes.get(at + 1) {
            Some(b'(') => substitution_end(bytes, at),
            Some(b'{') => {
                let close = at + 2 + bytes[at + 2..].iter().position(|&byte| byte == b'}')?;
                bytes[at + 2..close]
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
                    .then_some(close + 1)
            }
            Some(b'\'' | b'"' | b'[') => None,
            _ => Some(at + 1),
        },
        b'`' => None,
        _ => Some(at + 1),
    }
}

/// Each pipeline stage of `text` with the operator after it: `|`, `&&`,
/// `||`, `;` (a line break too), or an empty string at the end.
pub(super) fn stages(text: &str) -> Option<Vec<(String, &'static str)>> {
    let bytes = text.as_bytes();
    let mut stages = Vec::new();
    let (mut start, mut index) = (0, 0);
    while index < bytes.len() {
        let next = bytes.get(index + 1).copied();
        let previous = index.checked_sub(1).map(|at| bytes[at]);
        let current = text[start..index].trim();
        let operator = match bytes[index] {
            b'\n' if matches!(current, "" | "do") => None,
            b'\n' => Some((";", 1)),
            b'|' if next == Some(b'|') => Some(("||", 2)),
            b'|' if next == Some(b'&') || previous == Some(b'>') => return None,
            b'|' => Some(("|", 1)),
            b'&' if next == Some(b'&') => Some(("&&", 2)),
            b'&' if next != Some(b'>') && previous != Some(b'>') => return None,
            b';' if matches!(next, Some(b';' | b'&')) => return None,
            b';' => Some((";", 1)),
            b'<' if matches!(next, Some(b'<' | b'(' | b'&' | b'>')) => return None,
            b'(' | b')' | b'{' | b'}' => return None,
            b'#' if previous.is_none_or(|byte| b" \t\n;|&".contains(&byte)) => return None,
            _ => None,
        };
        if let Some((operator, width)) = operator {
            if current.is_empty() {
                return None;
            }
            stages.push((current.to_owned(), operator));
            index += width;
            start = index;
        } else {
            index = unit_end(bytes, index)?;
        }
    }
    let last = text[start..].trim();
    if !last.is_empty() {
        stages.push((last.to_owned(), ""));
    } else if stages.last().is_some_and(|(_, operator)| *operator != ";") {
        return None;
    }
    (!stages.is_empty()).then_some(stages)
}

/// The blank-separated words of one stage, quotes included.
pub(super) fn words(stage: &str) -> Option<Vec<&str>> {
    let bytes = stage.as_bytes();
    let mut words = Vec::new();
    let (mut start, mut index) = (None, 0);
    while index < bytes.len() {
        if bytes[index].is_ascii_whitespace() {
            if let Some(from) = start.take() {
                words.push(&stage[from..index]);
            }
            index += 1;
        } else {
            start.get_or_insert(index);
            index = unit_end(bytes, index)?;
        }
    }
    if let Some(from) = start {
        words.push(&stage[from..]);
    }
    Some(words)
}

/// One expansion of a word: a named variable, or the text of a `$( ... )`.
pub(super) enum Expansion<'a> {
    Variable(&'a str),
    Substitution(&'a str),
}

/// `word` with each expansion the shell performs written as what `value`
/// gives for it; `None` when `value` refuses one. Single-quoted and escaped
/// text stays as it is.
pub(super) fn filled(
    word: &str,
    mut value: impl FnMut(Expansion<'_>) -> Option<String>,
) -> Option<String> {
    let bytes = word.as_bytes();
    let mut out = String::with_capacity(word.len());
    let mut quoted = false;
    let mut index = 0;
    while index < bytes.len() {
        let end = match bytes[index] {
            b'"' => {
                quoted = !quoted;
                index + 1
            }
            b'\'' if quoted => index + 1,
            b'$' if bytes.get(index + 1) == Some(&b'(') => {
                let end = substitution_end(bytes, index)?;
                out.push_str(&value(Expansion::Substitution(
                    word[index + 2..end - 1].trim(),
                ))?);
                index = end;
                continue;
            }
            b'$' => {
                let (name, end) = variable(word, index)?;
                out.push_str(&value(Expansion::Variable(name))?);
                index = end;
                continue;
            }
            _ => unit_end(bytes, index)?,
        };
        out.push_str(&word[index..end]);
        index = end;
    }
    Some(out)
}

/// The name a `$NAME` or `${NAME}` at `at` expands, and the index after it.
fn variable(word: &str, at: usize) -> Option<(&str, usize)> {
    let rest = &word[at + 1..];
    if let Some(braced) = rest.strip_prefix('{') {
        let close = braced.find('}')?;
        return Some((&braced[..close], at + close + 3));
    }
    let length = rest
        .bytes()
        .take_while(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        .count();
    // zsh reads `$name[1]` and `$name:h` as more than the variable. A colon
    // before a blank, a closing quote or the end of the word is plain text.
    let after = &rest[length..];
    let extended = after.starts_with('[')
        || after.strip_prefix(':').is_some_and(|next| {
            !next.is_empty() && !next.starts_with(|c: char| c == '"' || c.is_ascii_whitespace())
        });
    (length > 0 && !extended).then(|| (&rest[..length], at + 1 + length))
}

/// The single expansion `word` is, with or without double quotes around it.
pub(super) fn whole(word: &str) -> Option<Expansion<'_>> {
    let inner = word
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or(word);
    if !inner.starts_with('$') {
        return None;
    }
    if inner.as_bytes().get(1) == Some(&b'(') {
        let end = substitution_end(inner.as_bytes(), 0)?;
        return (end == inner.len()).then(|| Expansion::Substitution(inner[2..end - 1].trim()));
    }
    let (name, end) = variable(inner, 0)?;
    (end == inner.len()).then_some(Expansion::Variable(name))
}

/// Programs a read over listed names may be written as `xargs PROGRAM` for.
/// Each only reads its operands; a runner such as `bash` or an editor such
/// as `sed` keeps the command as written.
pub(super) const READERS: &[&str] = &[
    "cat", "du", "file", "grep", "head", "ls", "nl", "rg", "sort", "stat", "tail", "uniq", "wc",
];

/// Command words that open a construct, move the shell or set a variable.
pub(super) const REFUSED_HEADS: &[&str] = &[
    "!",
    "[[",
    ".",
    "alias",
    "autoload",
    "builtin",
    "case",
    "cd",
    "chdir",
    "command",
    "coproc",
    "declare",
    "do",
    "done",
    "elif",
    "else",
    "enable",
    "env",
    "esac",
    "eval",
    "exec",
    "export",
    "fi",
    "for",
    "function",
    "getopts",
    "if",
    "let",
    "local",
    "mapfile",
    "nice",
    "nocorrect",
    "noglob",
    "nohup",
    "popd",
    "pushd",
    "read",
    "readarray",
    "readonly",
    "select",
    "set",
    "setopt",
    "shift",
    "shopt",
    "source",
    "then",
    "time",
    "trap",
    "typeset",
    "unset",
    "until",
    "while",
];

/// Whether the shell runs the program `word` spells: no quote, variable or
/// assignment can make it another one.
pub(super) fn plain_name(word: &str) -> bool {
    word.bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"_-./[:".contains(&byte))
}
