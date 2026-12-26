//! Angle brackets inside a double-quoted word.
//!
//! Inside double quotes the shell reads `<` and `>` as the characters
//! themselves, never as a redirect. A commit message that keeps the last
//! message and adds a trailer,
//! `git commit --amend -m "$(git log -1 --format=%B)\n\nCo-Authored-By: A <a@example.com>"`,
//! still carried its `<address>` into the data-movement check after the
//! substitution was read as the word it prints, and blocked outright with no
//! approval left to give, while the same message typed out reached review.

/// The text with each Git conflict marker of seven `<` written as `+`.
///
/// No shell grammar takes seven `<` in a row: outside quotes they are a
/// syntax error, so where the command runs at all they are literal text, in
/// `grep -c '<<<<<<<' "$f"` the text to look for. Left in place they read as a
/// heredoc nobody could close, which blocked the search beside any lookup.
/// `+` can neither start an assignment nor name a heredoc delimiter.
///
/// Only a quoted word of `grep`, `rg` or `git grep` is rewritten: anywhere
/// else the marker may be part of a script's name or of a heredoc's body, and
/// the readers further on must see those as they stand.
pub(super) fn with_plain_conflict_markers(text: &str) -> String {
    if !text.contains(MARKER) || text.replace(MARKER, "").contains("<<") {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let (mut single, mut double, mut start, mut index) = (false, false, 0, 0);
    let mut outer = Vec::new();
    while let Some(character) = text[index..].chars().next() {
        let quoted = single || double;
        if quoted && text[index..].starts_with(MARKER) && searches(&text[start..index]) {
            out.push_str("+++++++");
            index += MARKER.len();
            continue;
        }
        let mut next = index + character.len_utf8();
        match character {
            '\'' if !double => single = !single,
            _ if single => {}
            '\\' => next += text[next..].chars().next().map_or(0, char::len_utf8),
            '"' => double = !double,
            '(' if !double || text[..index].ends_with('$') => {
                outer.push((double, start));
                (double, start) = (false, next);
            }
            _ if double => {}
            ')' => (double, start) = outer.pop().unwrap_or((false, next)),
            ';' | '&' | '|' | '\n' => start = next,
            // The quotes of a comment open nothing.
            '#' if text[..index].ends_with(char::is_whitespace) => {
                next = text[index..].find('\n').map_or(text.len(), |at| index + at);
            }
            _ => {}
        }
        out.push_str(&text[index..next]);
        index = next;
    }
    out
}

const MARKER: &str = "<<<<<<<";

/// Whether the command that starts with `before` searches for its operand.
fn searches(before: &str) -> bool {
    let command = super::compound::past_reserved_words(before).unwrap_or(before);
    let mut words = command.split_whitespace();
    match words.next() {
        Some("grep" | "egrep" | "fgrep" | "rg") => true,
        Some("git") => words.next() == Some("grep"),
        _ => false,
    }
}

/// The text with every `<` and `>` inside a double-quoted span written as
/// `_`, or `None` when the quoting cannot be followed exactly: an
/// unterminated quote, a substitution or backtick still in the text, whose
/// own quotes would open spans this walk does not track, an ANSI-C `$'...'`
/// or locale `$"..."` string, whose escaped quotes this walk would read as
/// closing ones, or a shell comment, whose quotes the shell never reads.
pub(super) fn with_quoted_angles_inert(text: &str) -> Option<String> {
    if ["$(", "`", "<<", "$'", "$\""]
        .iter()
        .any(|marker| text.contains(marker))
    {
        return None;
    }
    let mut out = String::with_capacity(text.len());
    let (mut single, mut double, mut escaped) = (false, false, false);
    let mut word_start = true;
    for character in text.chars() {
        if escaped {
            escaped = false;
            // A backslash-newline is a line continuation the shell removes
            // before splitting words, so it keeps the word-start state.
            if character != '\n' {
                word_start = false;
            }
            out.push(character);
            continue;
        }
        let quoted = single || double;
        if character == '#' && !quoted && word_start {
            return None;
        }
        if character != '\\' || quoted {
            word_start = !quoted && (character.is_whitespace() || ";&|()".contains(character));
        }
        match character {
            '\\' if !single => escaped = true,
            '\'' if !double => single = !single,
            '"' if !single => double = !double,
            '<' | '>' if double => {
                out.push('_');
                continue;
            }
            _ => {}
        }
        out.push(character);
    }
    (!single && !double && !escaped).then_some(out)
}

/// A command with its heredocs removed that moves no data, or only to
/// literal paths.
pub(super) fn plain_after_heredocs(shell: &str) -> bool {
    // A `>` inside double quotes is text the command receives, as in
    // `ssh web-1 "cat > /tmp/app.py" <<'EOF'`, which writes the file on the
    // remote host. Read as a local redirect, it blocked that upload outright
    // with no approval left to give, while the single-quoted spelling
    // reached review.
    let inert = with_quoted_angles_inert(shell);
    let shell = inert.as_deref().unwrap_or(shell);
    !super::moves_data(&super::unquoted_literal(shell)) || super::literal_redirects_only(shell)
}

#[cfg(test)]
mod tests {
    use super::{with_plain_conflict_markers, with_quoted_angles_inert};

    #[test]
    fn only_a_searched_marker_is_rewritten() {
        for (text, expected) in [
            ("grep -c '<<<<<<<' a", "grep -c '+++++++' a"),
            (
                "n=\"$(git grep -E '^(<<<<<<<|=======)' é)\"; ls",
                "n=\"$(git grep -E '^(+++++++|=======)' é)\"; ls",
            ),
            (
                "ls # it's\nif grep -q \"<<<<<<<\" a; then ls; fi",
                "ls # it's\nif grep -q \"+++++++\" a; then ls; fi",
            ),
        ] {
            assert_eq!(with_plain_conflict_markers(text), expected, "{text}");
        }
        for text in [
            "bash '<<<<<<<'",
            "grep a b; python3 'x<<<<<<<.py'",
            "bash \"$(grep a b)<<<<<<<\"",
            "grep <<<<<<< a",
            "bash <<'E'\ngrep '<<<<<<<' a\nE",
        ] {
            assert_eq!(with_plain_conflict_markers(text), text);
        }
    }

    #[test]
    fn only_double_quoted_angles_become_inert() {
        for (text, expected) in [
            (
                "git commit -m \"x\n\nCo-Authored-By: A <a@example.com>\"",
                Some("git commit -m \"x\n\nCo-Authored-By: A _a@example.com_\""),
            ),
            ("echo \"a\" > out", Some("echo \"a\" > out")),
            ("echo 'a<b' > out", Some("echo 'a<b' > out")),
            ("echo \\\"<in", Some("echo \\\"<in")),
            ("echo \"a\\\"<b\" > out", Some("echo \"a\\\"_b\" > out")),
            ("echo \"<a\" '\"' >out", Some("echo \"_a\" '\"' >out")),
            ("echo \"open <", None),
            ("echo \"$(cat <x)\"", None),
            ("echo \"`cat <x`\"", None),
            ("echo \"x\" # \"\nprintf p > \"$OUT\"\n# \"", None),
            ("echo x;# \"\nprintf p > out", None),
            ("echo \"a#b\" a#b > out", Some("echo \"a#b\" a#b > out")),
            ("echo \"a\" \\\n# \"\nprintf p > \"$OUT\"\n# \"", None),
            ("echo a\\\n#b > out", Some("echo a\\\n#b > out")),
            ("echo $'\\'\"$' >out x'$\"\\'", None),
            ("echo $\"<a\" > out", None),
        ] {
            assert_eq!(
                with_quoted_angles_inert(text).as_deref(),
                expected,
                "{text}"
            );
        }
    }
}
