//! `[[ "$(date +%H%M%S)" < "145135" ]]` sorts two strings.
//!
//! Inside a `[[ ... ]]` conditional, bash and zsh read a lone `<` or `>` as a
//! string comparison, never as a redirection: the shell opens nothing, and the
//! operator is a word of the test. Readers that took it for a redirect either
//! could not place its target and blocked the command with no approval left
//! to give, or stopped at it and asked for a review of a test that reads
//! nothing.
//!
//! [`comparison_positions`] finds each such operator. Only an operator
//! standing alone between blanks counts, and only inside a `[[` the shell
//! reads as the keyword: the first word of a command, after a list separator,
//! a pipe, an opening parenthesis or a keyword that takes a command.
//! `echo [[ > out ]]` and `x=1 [[ a > out ]]` hand `[[` to a program as a
//! word, so their `>` still opens `out`. The conditional ends at its `]]`; a
//! redirection after it is the command's own, and a `[[` the text never
//! closes counts for nothing. Quoted text and escaped characters are never
//! taken, and a separator or `[[` inside quotes never opens a conditional.
//! A `$(...)` or backtick substitution inside the test is a command of its
//! own, so a `>` there stays that command's redirect. A substitution holding a
//! `case` or a here-document can end on an unmatched `)`, so its conditional
//! counts for nothing. A comment is skipped to the end of its line, so a `[[`
//! or `)` written in one opens or closes nothing; an escaped blank before `#`
//! joins the word and starts no comment. Words split only at space, tab and
//! newline, the blanks the shell itself splits at.
//!
//! The same file holds the rewrite of a whole `[[ ... ]]` segment into the
//! `[ ... ]` the model already reads.

/// Words after which the next word is read as a command.
const COMMAND_KEYWORDS: &[&str] = &[
    "if", "then", "elif", "else", "while", "until", "do", "!", "{", "time",
];

/// The character index of each comparison operator of a `[[ ... ]]` in
/// `text`.
pub(crate) fn comparison_positions(text: &str) -> Vec<usize> {
    let mut positions = Vec::new();
    if !text.contains("[[") {
        return positions;
    }
    let chars: Vec<char> = text.chars().collect();
    let (mut double, mut single, mut ansi, mut escaped) = (false, false, false, false);
    let mut command_position = true;
    let mut conditional = false;
    // Operators found inside conditionals that have closed. One found in a
    // conditional the text never closes is dropped at the end.
    let mut closed = 0usize;
    // Open `$(` substitutions and backtick spans inside a conditional. Their
    // text is a command of its own, so a `>` there is that command's
    // redirect, never a comparison of the test.
    let (mut depth, mut backtick) = (0usize, false);
    // A comment runs to the end of its line and is never read: a `[[` or
    // `)` in it opens or closes nothing. A `#` starts one only where a word
    // could begin: after an unquoted, unescaped blank or operator.
    let (mut comment, mut boundary) = (false, true);
    // A conditional whose substitution holds a `case` or a here-document can
    // close that substitution early on an unmatched `)`. None of its
    // comparisons is trusted.
    let mut poisoned = false;
    let mut word = String::new();
    for (index, &character) in chars.iter().enumerate() {
        if comment {
            comment = character != '\n';
            if comment {
                continue;
            }
        }
        let at_boundary = boundary;
        boundary = false;
        if escaped {
            escaped = false;
            word.push(character);
            continue;
        }
        if double {
            double = character != '"';
            escaped = character == '\\';
            word.push(character);
            continue;
        }
        // Single-quoted text is one literal word: a separator or `[[` in it
        // never moves the command position, and only `$'...'` reads `\'`.
        if single {
            single = character != '\'';
            ansi &= single;
            escaped = ansi && character == '\\';
            word.push(character);
            continue;
        }
        if character == '#' && at_boundary {
            comment = true;
            continue;
        }
        boundary = blank(character) || matches!(character, ';' | '&' | '|' | '(' | ')');
        if conditional
            && (depth > 0
                || backtick
                || character == '`'
                || (character == '(' && word.ends_with('$')))
        {
            let open = depth > 0 || backtick;
            match character {
                '\\' => escaped = true,
                '"' => double = true,
                '\'' => {
                    single = true;
                    ansi = word.ends_with('$');
                }
                '`' if depth == 0 => backtick = !backtick,
                '(' if !backtick => depth += 1,
                ')' if !backtick => depth = depth.saturating_sub(1),
                _ => {}
            }
            word.push(character);
            if open && depth == 0 && !backtick && (word.contains("case") || word.contains("<<")) {
                poisoned = true;
            }
            continue;
        }
        // An operator character ends the word before it, so `]]>out` closes
        // the conditional ahead of the command's own redirection.
        if conditional && word == "]]" && matches!(character, '<' | '>' | ';' | '&' | '|' | ')') {
            finish(&mut word, &mut command_position, &mut conditional);
        }
        let blank_before = index == 0 || blank(chars[index - 1]);
        let blank_after = chars.get(index + 1).is_none_or(|next| blank(*next));
        match character {
            '<' | '>' if conditional && word.is_empty() && blank_before && blank_after => {
                positions.push(index);
                word.push(character);
            }
            '"' => {
                double = true;
                word.push(character);
            }
            '\'' => {
                single = true;
                ansi = word.ends_with('$');
                word.push(character);
            }
            '\\' => {
                escaped = true;
                word.push(character);
            }
            ';' | '&' | '|' | '(' | '\n' if !conditional => {
                finish(&mut word, &mut command_position, &mut conditional);
                command_position = true;
            }
            c if blank(c) => finish(&mut word, &mut command_position, &mut conditional),
            _ => word.push(character),
        }
        if !conditional {
            if poisoned {
                positions.truncate(closed);
                poisoned = false;
            }
            closed = positions.len();
        }
    }
    finish(&mut word, &mut command_position, &mut conditional);
    if conditional || poisoned {
        positions.truncate(closed);
    }
    positions
}

/// Whether the shell splits words at this character. Only space, tab and
/// newline do: a no-break space or another Unicode blank is part of a word,
/// so `[[<U+00A0>a` is one command name.
fn blank(character: char) -> bool {
    matches!(character, ' ' | '\t' | '\n')
}

/// `text` with each comparison operator of a `[[ ... ]]` written as `_`, a
/// plain word that opens nothing.
pub(crate) fn comparisons_as_words(text: &str) -> String {
    let positions = comparison_positions(text);
    if positions.is_empty() {
        return text.to_owned();
    }
    text.chars()
        .enumerate()
        .map(|(index, character)| {
            if positions.contains(&index) {
                '_'
            } else {
                character
            }
        })
        .collect()
}

/// Close the word just read, updating whether the next word is a command and
/// whether a conditional is open.
fn finish(word: &mut String, command_position: &mut bool, conditional: &mut bool) {
    if word.is_empty() {
        return;
    }
    if *conditional {
        if word == "]]" {
            *conditional = false;
        }
    } else if *command_position && word == "[[" {
        *conditional = true;
        *command_position = false;
    } else {
        *command_position = *command_position && COMMAND_KEYWORDS.contains(&word.as_str());
    }
    word.clear();
}

/// Whether this word is a `[[ ]]` operator whose operands the shell reads as
/// arithmetic. Arithmetic evaluation resolves a bare name through the value it
/// holds and keeps evaluating, so an operand can carry a command substitution
/// the text in front of us never spells. `[` and `test` compare the two words
/// as integers and stop there.
pub(crate) fn arithmetic_test(word: &str) -> bool {
    matches!(word, "-eq" | "-ne" | "-lt" | "-le" | "-gt" | "-ge")
}

/// The same segment text with its bracket pair written the way `[ ... ]`
/// writes it. Layers that read a segment's own text rather than its words
/// would otherwise still see the `[[` spelling the words no longer carry.
pub(crate) fn single_bracket_text(text: &str) -> Option<String> {
    let leading = text.len() - text.trim_start().len();
    let trailing = text.len() - text.trim_end().len();
    let inner = text[leading..text.len() - trailing]
        .strip_prefix("[[")
        .and_then(|rest| rest.strip_suffix("]]"))
        // Each bracket has to be a whole word. `[['' -f NAME ]]` leaves the
        // same tokens behind quote removal and opens on the same two
        // characters, and bash runs it as a command named `[[`.
        .filter(|inner| {
            inner.starts_with(|c: char| c.is_ascii_whitespace())
                && inner.ends_with(|c: char| c.is_ascii_whitespace())
        })?;
    Some(format!(
        "{}[{inner}]{}",
        &text[..leading],
        &text[text.len() - trailing..]
    ))
}

#[cfg(test)]
mod tests {
    use super::{comparison_positions, comparisons_as_words};

    #[test]
    fn a_conditional_comparison_is_a_word() {
        for (text, read) in [
            (r#"[[ "a" < "b" ]]"#, r#"[[ "a" _ "b" ]]"#),
            (
                r#"while [[ "$(date +%H%M%S)" < "145135" ]]; do sleep 5; done"#,
                r#"while [[ "$(date +%H%M%S)" _ "145135" ]]; do sleep 5; done"#,
            ),
            (
                r#"if [[ "$v" > "1.2" ]]; then echo new; fi"#,
                r#"if [[ "$v" _ "1.2" ]]; then echo new; fi"#,
            ),
            ("true && [[ a < b ]]", "true && [[ a _ b ]]"),
            ("! [[ a > b ]]", "! [[ a _ b ]]"),
            ("[[ a < b ]] > out", "[[ a _ b ]] > out"),
            ("[[ 'a' < 'b' ]]", "[[ 'a' _ 'b' ]]"),
            ("echo 'a; b' && [[ x > y ]]", "echo 'a; b' && [[ x _ y ]]"),
            ("[[ $(date +%s) > 5 ]]", "[[ $(date +%s) _ 5 ]]"),
            ("[[ `date +%s` < 5 ]]", "[[ `date +%s` _ 5 ]]"),
        ] {
            assert_eq!(comparisons_as_words(text), read, "{text}");
        }
    }

    #[test]
    fn a_redirection_keeps_its_reading() {
        for text in [
            "echo [[ > out ]]",
            "x=1 [[ a > out ]]",
            "[[ a ]] > out",
            "[[ a ]]; cat > out",
            "[[ a >> b ]]",
            "[[ a >b ]]",
            r#"[[ "a > b" ]]"#,
            r"[[ a \> b ]]",
            "echo a > b",
            // A separator and `[[` inside single quotes are one literal word.
            "echo 'x ; [[ y' > out",
            "echo 'a; [[ b' > /tmp/x",
            r"echo $'x\' ; [[ y' > out",
            "echo 'x' && echo '; [[ y' > out ]]",
            // A conditional the text never closes is not one.
            "[[ a > out",
            "true; [[ a > out; cat out",
            // A substitution in the test runs a command whose `>` writes.
            "[[ $(printf x > /tmp/poll-out) == x ]]",
            "[[ `printf x > /tmp/poll-out` == x ]]",
            "[[ $(echo ')' ; printf x > out) == x ]]",
            "[[ $(cd sub && (printf x > out)) == x ]]",
            // A quoted `[[` is a command name, not the keyword.
            "true & [['' a > out ]]",
            "''[[ a > out ]]",
            // A `[[` or `)` inside a comment opens or closes nothing.
            "true # ; [[ a\necho b > out ]]",
            "[[ $(echo # )\nprintf x > out) == x ]]",
            // An escaped blank joins the word, so `#` starts no comment.
            "[[ x\\ # ]]\nprintf a > out ]]",
            // A `case` pattern or here-document `)` can end the substitution
            // early.
            "[[ $(case x in x) printf x > out;; esac) == x ]]",
            "[[ `case x in x) printf x > out;; esac` == x ]]",
            "[[ $(cat <<E\n)\nE\nprintf x > out\n) == x ]]",
            // A no-break space is part of a word: `[[\u{a0}a` is a command.
            "[[\u{a0}a > out ]]",
            "true; [[\u{a0}a > out ]]",
        ] {
            assert_eq!(comparison_positions(text), Vec::<usize>::new(), "{text}");
        }
        // `]]>out` closes the conditional before its own redirection.
        assert_eq!(comparison_positions("[[ a < b ]]>out"), vec![5]);
        // A comment after the conditional is skipped.
        assert_eq!(comparison_positions("[[ a < b ]] # c > d"), vec![5]);
        // Only the conditional with the `case` loses its comparisons.
        assert_eq!(
            comparison_positions("[[ $(case x in x) echo;; esac) > b ]]; [[ a < b ]]"),
            vec![44]
        );
    }
}
