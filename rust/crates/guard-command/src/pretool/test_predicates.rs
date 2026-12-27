//! The `test` and `[` predicates that answer from their operands alone.
//!
//! `[ -z "$DEBUG" ] && echo quiet` and `[ "$NODE_ENV" = production ] && …`
//! are how a script reads a variable it already has. The shell expands both
//! operands before `test` starts, so the predicate compares two strings in
//! memory and touches nothing: no file is opened, no directory is listed and
//! no process is started. A comparison therefore needs none of the read
//! bounds a file predicate needs, and holding one back only asks the user
//! about a branch the script takes either way.
//!
//! An operand that is itself produced by a command substitution is a command
//! of its own in the model and is judged there, so it cannot reach a verdict
//! through this proof; the substitution spellings are refused here as well,
//! because a word carrying one is not the plain string this proof stands for.
//!
//! An expansion has to be quoted. The shell splits an unquoted `$P` into
//! words and expands each as a pathname pattern, so `P=~/.ssh/id_*; [ $P = x ]`
//! lists `~/.ssh` before `test` starts, and what the directory holds decides
//! how many operands `test` receives. `"$P"` and `'$P'` reach `test` as one
//! word that nothing has expanded.
//!
//! `[ -t 0 ]` belongs here too. It asks whether a descriptor the shell
//! already holds is a terminal, which opens nothing and reads no data.

/// Operators that compare two already-expanded operands. The numeric ones
/// parse their operands as integers; neither form reads anything.
///
/// `<` and `>` sort two strings, as in `[ "$(date +%H%M)" \> "1500" ]`. They
/// reach `test` as words only when escaped or quoted: written bare, the shell
/// takes them as a redirection before `test` starts, and the parser has
/// already split that off as a redirect rather than an argument.
const COMPARISONS: [&str; 11] = [
    "=", "==", "!=", "<", ">", "-eq", "-ne", "-lt", "-le", "-gt", "-ge",
];

/// The predicate itself, with a leading `!` removed. `[ ! -f .env ]` asks
/// the same question of the same operands as `[ -f .env ]` and reads no
/// more, so the negation changes which branch runs, not what is admitted.
pub(super) fn without_negation(arguments: &[String]) -> &[String] {
    match arguments.split_first() {
        Some((first, rest)) if first == "!" => rest,
        _ => arguments,
    }
}

/// Whether `arguments` form a predicate that answers from its operands,
/// optionally negated by a leading `!`. `text` is the segment as written,
/// with its quoting, which the arguments no longer carry.
pub(super) fn answers_from_operands(arguments: &[String], text: &str) -> bool {
    let shaped = match without_negation(arguments) {
        [word] => plain_operand(word),
        [predicate, word] => {
            (matches!(predicate.as_str(), "-n" | "-z") && plain_operand(word))
                || (predicate == "-t" && file_descriptor(word))
        }
        [left, operator, right] => {
            COMPARISONS.contains(&operator.as_str()) && plain_operand(left) && plain_operand(right)
        }
        _ => false,
    };
    shaped && expansions_quoted(arguments, text)
}

/// Whether every argument that carries a `$` is written quoted, in order.
///
/// The arguments arrive with their quotes removed, so each one holding a `$`
/// is looked for as a quoted word in the text, after the previous match.
/// Matching in order keeps `[ "$P" = $P ]` from reusing the first quoted
/// spelling for the second, unquoted one.
///
/// The text also carries what is not an argument, such as a redirect or an
/// assignment in front of the command, and a quoted copy there would vouch for
/// an operand written bare: `test $P = x 2>"$P"`. So once each argument has
/// claimed its quoted spelling, no `$` may be left anywhere else in the text.
///
/// The quoted spelling must also stand as a whole word, between whitespace or
/// the ends of the text. Inside `[ ""$P"" = x ]` the substring `"$P"` runs from
/// the closing quote of one empty pair to the opening quote of the next, and
/// the shell still reads `$P` there unquoted.
///
/// An escape-free `$'word'` is the word `'word'` and expands nothing, so it is
/// read in that spelling first.
fn expansions_quoted(arguments: &[String], text: &str) -> bool {
    let plain = crate::shell_plain_ansi_c::with_plain_ansi_c(text);
    let mut rest = plain.as_str();
    for word in arguments.iter().filter(|word| word.contains('$')) {
        let found = ['"', '\'']
            .iter()
            .filter_map(|quote| {
                let quoted = format!("{quote}{word}{quote}");
                rest.match_indices(&quoted)
                    .find(|(start, _)| {
                        let before = rest[..*start].chars().next_back();
                        let after = rest[start + quoted.len()..].chars().next();
                        before.is_none_or(char::is_whitespace)
                            && after.is_none_or(char::is_whitespace)
                    })
                    .map(|(start, _)| (start, quoted.len()))
            })
            .min();
        let Some((start, length)) = found else {
            return false;
        };
        if rest[..start].contains('$') {
            return false;
        }
        rest = &rest[start + length..];
    }
    !rest.contains('$')
}

/// `0`, `1` or `2`: a descriptor number written out, as `-t` takes it.
fn file_descriptor(word: &str) -> bool {
    (1..=3).contains(&word.len()) && word.bytes().all(|byte| byte.is_ascii_digit())
}

/// A word the shell has already expanded to a plain string. A leading `-`
/// would be read as a predicate rather than as an operand, and a command
/// substitution runs a command this proof does not stand for.
///
/// A glob is refused too. The words reach this proof with their quoting
/// removed, so `*`, `?` and `[` cannot be told apart from the literal
/// characters a quoted pattern would carry; the shell expands an unquoted
/// one by listing the directory it names, and the exit status then reports
/// what that directory holds. A pattern can also change how many words
/// `test` receives, and so which form it reads.
fn plain_operand(word: &str) -> bool {
    !word.starts_with('-')
        && !word.contains('`')
        && !word.contains("$(")
        && !word.contains(['*', '?', '['])
}

#[cfg(test)]
mod tests {
    use super::answers_from_operands;

    fn arguments(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_string()).collect()
    }

    /// The segment text a quoting shell would have written for `words`.
    fn quoted_text(words: &[&str]) -> String {
        words
            .iter()
            .map(|word| {
                if word.contains('$') {
                    format!("\"{word}\"")
                } else {
                    (*word).to_string()
                }
            })
            .collect::<Vec<_>>()
            .join(" ")
    }

    #[test]
    fn admits_string_and_numeric_comparisons() {
        for words in [
            vec!["-z", "$DEBUG"],
            vec!["-n", "$CI"],
            vec!["$NODE_ENV", "=", "production"],
            vec!["$NODE_ENV", "!=", "production"],
            vec!["$COUNT", "-gt", "0"],
            vec!["$NOW", ">", "145135"],
            vec!["$HOUR", "<", "18"],
            vec!["!", "-z", "$CI"],
            vec!["$CI"],
            vec!["-t", "0"],
            vec!["!", "-t", "1"],
        ] {
            assert!(
                answers_from_operands(&arguments(&words), &format!("test {}", quoted_text(&words))),
                "{words:?}"
            );
        }
    }

    #[test]
    fn refuses_file_predicates_and_substituted_operands() {
        for words in [
            vec!["-f", "README.md"],
            vec!["-z", "$(cat /etc/shadow)"],
            vec!["-z", "`cat /etc/shadow`"],
            vec!["-z", "$DEBUG", "-a", "-f", ".env"],
            vec!["$NODE_ENV", "-a", "production"],
            vec!["~/.ssh/id_*", "=", "x"],
            vec!["/root/?", "=", "x"],
            vec!["-z", "/etc/[a-z]*"],
            vec!["-t", "$FD"],
            vec!["-t", "/dev/tty"],
            vec![],
        ] {
            assert!(
                !answers_from_operands(
                    &arguments(&words),
                    &format!("test {}", quoted_text(&words))
                ),
                "{words:?}"
            );
        }
    }

    #[test]
    fn refuses_an_unquoted_expansion() {
        for (words, text) in [
            (vec!["$P", "=", "x"], "[ $P = x ]"),
            (vec!["-z", "$DEBUG"], "test -z $DEBUG"),
            (vec!["$P", "=", "$P"], "[ \"$P\" = $P ]"),
            (vec!["$P", "=", "$P"], "[ $P = \"$P\" ]"),
            // A quoted copy outside the arguments does not quote them.
            (vec!["$P", "=", "x"], "test $P = x 2>\"$P\""),
            (vec!["$P", "=", "x"], "X=\"$P\" [ $P = x ]"),
            (vec!["$P", "=", "x"], "[ \"$P\" = x ] 2>\"$LOG\""),
            // Adjacent empty quotes leave the expansion itself unquoted.
            (vec!["$P", "=", "x"], "[ \"\"$P\"\" = x ]"),
            (vec!["$P", "=", "x"], "[ ''$P'' = x ]"),
        ] {
            assert!(!answers_from_operands(&arguments(&words), text), "{text}");
        }
        for (words, text) in [
            (vec!["$P", "=", "x"], "[ \"$P\" = x ]"),
            (vec!["$P", "=", "x"], "[ '$P' = x ]"),
            (vec!["$P", "=", "$P"], "[ \"$P\" = \"$P\" ]"),
            (vec!["$P", "=", "$P"], "[ '$P' = \"$P\" ]"),
            (vec!["x", "=", "y"], "[ x = y ]"),
            (vec!["$P", "=", "x"], "[ \"$P\" = x ] 2>/dev/null"),
        ] {
            assert!(answers_from_operands(&arguments(&words), text), "{text}");
        }
    }
}
