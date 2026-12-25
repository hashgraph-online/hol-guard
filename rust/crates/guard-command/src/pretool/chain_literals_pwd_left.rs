//! The steps a failed `cd <dir> &&` leaves for the shell to run.

/// Words that open a compound command. A separator inside one does not end
/// the list the `cd` is joined to.
const COMPOUND: &[&str] = &[
    "[[", "case", "coproc", "for", "function", "if", "repeat", "select", "until", "while", "{",
];

/// Where a list goes on after the step before it failed.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Left<'a> {
    /// Every step waits for the one that failed.
    Nothing,
    /// These steps run anyway.
    Steps(&'a str),
    /// The text is not simple enough to tell.
    Unclear,
}

/// What still runs of `rest`, the text after `cd <dir> &&`, when that `cd`
/// failed.
///
/// `&&` and `|` carry the failure on, so the shell skips to the first
/// separator of another kind. One that is quoted, or inside a short lookup
/// such as `$(pwd)`, separates nothing. Comments, heredocs, groups, compound
/// commands and longer lookups are not read here.
pub(super) fn after_a_failure(rest: &str) -> Left<'_> {
    let bytes = rest.as_bytes();
    let mut at = 0;
    let mut word_starts = true;
    // Behind `&&` or `|`, a line break goes on with the same list.
    let mut joined = true;
    while at < bytes.len() {
        let tail = &rest.as_bytes()[at..];
        let begins = std::mem::replace(&mut word_starts, false);
        let continues = std::mem::replace(&mut joined, false);
        if begins && (tail[0] == b'#' || opens_a_compound(tail)) {
            return Left::Unclear;
        }
        let read = match tail {
            [b'\\', _, ..] => Some(2),
            [b'\'', body @ ..] => single_quoted(body).map(|length| length + 1),
            [b'"', body @ ..] => double_quoted(body).map(|length| length + 1),
            [b'$', b'(' | b'{', ..] | [b'`', ..] => lookup(tail),
            [b'\\' | b'(' | b')', ..] | [b'$', b'\'' | b'"' | b'[', ..] | [b'<', b'<', ..] => None,
            [b'|', b'|', ..] => return Left::Steps(&rest[at + 2..]),
            [b'&', b'&', ..] | [b'|', b'&', ..] => {
                word_starts = true;
                joined = true;
                Some(2)
            }
            [b'\n', ..] if continues => {
                word_starts = true;
                joined = true;
                Some(1)
            }
            // `2>&1`, `<&3` and `&>file` are redirects.
            [b'>' | b'<', b'&', ..] | [b'&', b'>', ..] => Some(2),
            [b';' | b'\n' | b'&', ..] => return Left::Steps(&rest[at + 1..]),
            [first, ..] => {
                word_starts = matches!(first, b' ' | b'\t' | b'|');
                joined = *first == b'|' || (continues && word_starts);
                Some(1)
            }
            [] => None,
        };
        match read {
            Some(length) => at += length,
            None => return Left::Unclear,
        }
    }
    Left::Nothing
}

fn opens_a_compound(tail: &[u8]) -> bool {
    let end = tail
        .iter()
        .position(|byte| {
            byte.is_ascii_whitespace() || matches!(byte, b';' | b'&' | b'|' | b'<' | b'>')
        })
        .unwrap_or(tail.len());
    COMPOUND.iter().any(|word| word.as_bytes() == &tail[..end])
}

/// The length of a single-quoted body with its closing quote. Other readers
/// take a backslash before that quote as an escape, so it is not read.
fn single_quoted(body: &[u8]) -> Option<usize> {
    let end = body.iter().position(|byte| *byte == b'\'')?;
    (end == 0 || body[end - 1] != b'\\').then_some(end + 1)
}

/// The length of a double-quoted body with its closing quote.
fn double_quoted(body: &[u8]) -> Option<usize> {
    let mut at = 0;
    loop {
        at += match &body[at..] {
            [b'"', ..] => return Some(at + 1),
            [b'\\', _, ..] => 2,
            [b'$', b'(' | b'{', ..] | [b'`', ..] => lookup(&body[at..])?,
            [_, ..] => 1,
            [] => return None,
        };
    }
}

/// The length of a lookup, `$(…)`, `${…}` or backquotes, that holds nothing
/// but plain words.
fn lookup(tail: &[u8]) -> Option<usize> {
    const PARENT: &[u8] = b"$(dirname \"$PWD\")";
    if tail.starts_with(PARENT) {
        return Some(PARENT.len());
    }
    let (opened, close) = match tail {
        [b'`', ..] => (1, b'`'),
        [_, b'{', ..] => (2, b'}'),
        _ => (2, b')'),
    };
    let length = tail[opened..].iter().position(|byte| *byte == close)?;
    tail[opened..opened + length]
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || b" -_./=:@^~".contains(byte))
        .then_some(opened + length + 1)
}

#[cfg(test)]
mod tests {
    use super::{after_a_failure, Left};

    #[test]
    fn the_first_separator_that_is_not_quoted_ends_the_skipped_steps() {
        for (rest, left) in [
            ("ls && cat a | head", Left::Nothing),
            ("ls 2>&1 | head", Left::Nothing),
            ("ls &>out |& head", Left::Nothing),
            ("R=$(pwd); ls $R", Left::Steps(" ls $R")),
            ("ls\ncat a", Left::Steps("cat a")),
            ("\nR=$(pwd); cat a", Left::Steps(" cat a")),
            (" \n\n ls &&\ncat b |\n head\ncat a", Left::Steps("cat a")),
            ("ls \ncat a", Left::Steps("cat a")),
            ("ls || cat a; ls", Left::Steps(" cat a; ls")),
            ("printf 'ok || #' || cat a", Left::Steps(" cat a")),
            ("printf \"ok; #\" ; cat a", Left::Steps(" cat a")),
            ("printf \"a\\\"; b\"; cat a", Left::Steps(" cat a")),
            ("printf ok\\;; cat a", Left::Steps(" cat a")),
            ("echo 'é; b' && ls", Left::Nothing),
            ("ls \"$(dirname \"$PWD\")\"; cat a", Left::Steps(" cat a")),
            ("R=`pwd`; cat a", Left::Steps(" cat a")),
            ("ls ${R}/b \"${R}\"; cat a", Left::Steps(" cat a")),
            ("echo a#b; cat a", Left::Steps(" cat a")),
        ] {
            assert_eq!(after_a_failure(rest), left, "{rest}");
        }
    }

    #[test]
    fn text_that_can_hide_a_separator_is_not_read() {
        for rest in [
            "ls # || cat b\ncat a",
            "cat <<E\n;\nE\ncat a",
            "(ls; cat b) || cat a",
            "{ ls; cat b; } || cat a",
            "[[ -d a || -d b ]]; cat a",
            "if ls; then cat b; fi; cat a",
            "if</dev/null ls; then cat b; fi; cat a",
            "\n{ ls; cat b; }; cat a",
            "for f in a b; do ls; done; cat a",
            "A=$(echo ';'); cat a",
            "echo \"$(echo \"a; b\")\"; cat a",
            "echo ${A:-b || #} || cat a",
            "echo \"${A:-\"b; c\"}\"; cat a",
            "echo $[0||1]; cat a",
            "printf $'a\\'; b'; cat a",
            "grep 'a\\' b; cat a",
            "printf 'a; b",
            "printf \"a; b",
            "printf a\\",
        ] {
            assert_eq!(after_a_failure(rest), Left::Unclear, "{rest}");
        }
    }
}
