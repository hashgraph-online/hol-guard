//! Whether a `printf` assigns a shell variable rather than only printing.
//!
//! `printf -v NAME` stores its output in `NAME`, and a `%n` conversion stores
//! a count in the variable it names. Both change the shell state a later step
//! of the same command runs under, so neither is a step that only prints.

use crate::CommandSegmentV1;

/// Whether a `printf` segment may assign a shell variable; see [`printf_assigns`].
pub(super) fn printf_sets_variable(segment: &CommandSegmentV1) -> bool {
    segment
        .executable
        .as_deref()
        .is_some_and(|executable| super::executable_basename(executable) == "printf")
        && printf_assigns(&segment.text)
}

/// Whether a step may leave a shell variable changed for the steps after it.
/// The command word alone does not show it: `2>/dev/null printf -v PATH .` and
/// `time printf -v PATH .` start with another word, and `echo $((PATH=1))`
/// assigns through its operand, as `test -t PATH=1` does in zsh. Whatever a
/// name holds is worked out in turn, so only a plain number is a safe operand
/// where the shell reads arithmetic.
pub(super) fn step_may_assign(segment: &CommandSegmentV1) -> bool {
    let not_a_number = |word: &ShellWord| word.expands || !plain_number(&word.value);
    match segment
        .executable
        .as_deref()
        .map(super::executable_basename)
    {
        Some("printf") if printf_may_assign(&segment.text, not_a_number) => return true,
        Some("print") if print_may_assign(&segment.text) => return true,
        Some("test" | "[" | "[[") if test_may_assign(&segment.text) => return true,
        _ => {}
    }
    super::shell_arithmetic::arithmetic_assigns(&segment.text)
        || super::shell_flow::expansion_assigns(&segment.text)
        || super::control_flow_flatten::command_word_changes_shell_state(&segment.text)
}

/// Whether a zsh `print` may store its output (`-v NAME`), read a format
/// (`-f`) or work out a prompt or a count: an option beyond the ones that only
/// change how the words are written.
fn print_may_assign(text: &str) -> bool {
    let words = shell_words(text);
    let Some(at) = words.iter().position(|word| word.value == "print") else {
        return true;
    };
    let Some(words) = operands(&words[at + 1..]) else {
        return true;
    };
    for word in words {
        if word.expands {
            return true;
        }
        match word.value.strip_prefix('-') {
            None | Some("" | "-") => return false,
            Some(options) if options.bytes().all(|byte| b"nrlNReE".contains(&byte)) => {}
            Some(_) => return true,
        }
    }
    false
}

/// Whether a `test` hands the shell an operand it may work out as arithmetic
/// or as a subscript: `-v` with more than a name, or `-t` or a numeric
/// comparison with more than a number.
fn test_may_assign(text: &str) -> bool {
    let words = shell_words(text);
    let Some(at) = words
        .iter()
        .position(|word| matches!(word.value.as_str(), "test" | "[" | "[["))
    else {
        return true;
    };
    let Some(mut words) = operands(&words[at + 1..]) else {
        return true;
    };
    words.pop_if(|word| matches!(word.value.as_str(), "]" | "]]"));
    let number = |word: &&ShellWord| !word.expands && plain_number(&word.value);
    let name = |word: &&ShellWord| {
        !word.expands
            && word
                .value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    };
    words.iter().enumerate().any(|(index, word)| {
        let next = words.get(index + 1);
        match word.value.as_str() {
            "-v" => next.is_some_and(|word| !name(word)),
            "-t" => next.is_some_and(|word| !number(word)),
            "-eq" | "-ne" | "-lt" | "-le" | "-gt" | "-ge" => {
                next.is_some_and(|word| !number(word)) || index > 0 && !number(&words[index - 1])
            }
            _ => false,
        }
    })
}

/// A decimal number with at most one point, or a hexadecimal one (`0x1f`),
/// with at most one sign.
fn plain_number(value: &str) -> bool {
    let digits = value.strip_prefix(['+', '-']).unwrap_or(value);
    if let Some(hex) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        return !hex.is_empty() && hex.bytes().all(|byte| byte.is_ascii_hexdigit());
    }
    digits.bytes().any(|byte| byte.is_ascii_digit())
        && digits
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.')
        && digits.matches('.').count() < 2
}

/// Whether the `printf` in `text` may assign a variable: `-v NAME` before the
/// format or `--`, or a `%n` conversion. zsh works out a numeric conversion's
/// operand as arithmetic, so one that spells an assignment
/// (`printf %d PATH=1`, `printf %d PATH++`) counts as well. Quotes are removed
/// (`"-"v` is `-v`) and redirections dropped wherever they stand; another
/// leading option, an expanded format or a mixed redirect word counts.
pub(super) fn printf_assigns(text: &str) -> bool {
    printf_may_assign(text, |word| {
        let substitution = word.expands && word.value.starts_with(['`', '$']);
        !substitution && ["=", "++", "--"].iter().any(|at| word.value.contains(at))
    })
}

/// As [`printf_assigns`], with `assigns` judging each operand the shell works
/// out as arithmetic.
fn printf_may_assign(text: &str, assigns: impl Fn(&ShellWord) -> bool) -> bool {
    let words = shell_words(text);
    let Some(at) = words
        .iter()
        .position(|word| word.value == "printf" || word.value.ends_with("/printf"))
    else {
        return true;
    };
    let Some(arguments) = format_and_operands(&words[at + 1..]) else {
        return true;
    };
    let Some((format, operands)) = arguments.split_first() else {
        return false;
    };
    if format.expands || format_counts(&format.value) {
        return true;
    }
    let numeric = numeric_operands(&format.value);
    // The format repeats until every operand is used.
    !numeric.is_empty()
        && operands
            .iter()
            .enumerate()
            .any(|(index, word)| numeric[index % numeric.len()] && assigns(word))
}

/// For each operand one pass of a printf format takes, whether the shell reads
/// it as a number: a `*` width or precision, or a conversion that does not
/// print text. A format that numbers its operands (`%2$d`) reads as one number
/// for all of them.
fn numeric_operands(format: &str) -> Vec<bool> {
    let mut operands = Vec::new();
    let mut characters = format.chars();
    while characters.any(|character| character == '%') {
        for character in characters.by_ref() {
            match character {
                '*' => operands.push(true),
                '$' => return vec![true],
                '%' => break,
                's' | 'b' | 'q' | 'c' => {
                    operands.push(false);
                    break;
                }
                character if "-+ #'0123456789.hjlLtz".contains(character) => {}
                _ => {
                    operands.push(true);
                    break;
                }
            }
        }
    }
    operands
}

/// Whether a `printf` among the `words` of `text` may bind a name. One that
/// only prints binds nothing: in `printf "\n"` the `n` belongs to the format,
/// not to a loop over `n`. `marker` stands for an expansion of the loop
/// variable.
pub(super) fn one_may_bind(words: &[String], text: &str, marker: char) -> bool {
    let printfs = words.iter().filter(|word| *word == "printf").count();
    printfs > 0 && !each_printf_only_prints(&text.replace(marker, "`"), printfs)
}

/// Whether `text` holds `expected` words that are `printf`, each standing on
/// its own, and every one has a fixed format whose conversions only print
/// text. zsh and ksh work a numeric conversion's argument out as arithmetic,
/// which can assign, so only `%s`, `%b`, `%q`, `%c` and `%%` are read here.
pub(super) fn each_printf_only_prints(text: &str, expected: usize) -> bool {
    let words = shell_words(text);
    let starts: Vec<usize> = (0..words.len())
        .filter(|&at| words[at].value == "printf")
        .collect();
    starts.len() == expected
        && starts.into_iter().all(|at| {
            matches!(
                format_and_operands(&words[at + 1..]).as_deref(),
                Some([format, ..]) if !format.expands && prints_text(&format.value)
            )
        })
}

/// Whether every conversion in a printf format prints its argument as text.
fn prints_text(format: &str) -> bool {
    let mut characters = format.chars();
    while characters.any(|character| character == '%') {
        if !characters
            .by_ref()
            .find(|character| !"-+ #0123456789.".contains(*character))
            .is_some_and(|conversion| "sbqc%".contains(conversion))
        {
            return false;
        }
    }
    true
}

/// The format and its operands among the words after `printf`, empty when
/// there is no format, or `None` when an option or a redirection leaves it
/// unread.
fn format_and_operands(words: &[ShellWord]) -> Option<Vec<&ShellWord>> {
    let mut arguments = operands(words)?;
    let first = arguments.first();
    if first.is_some_and(|word| word.value == "--" && !word.expands) {
        arguments.remove(0);
    } else if first.is_some_and(|word| word.value.starts_with('-')) {
        return None;
    }
    Some(arguments)
}

/// `words` without their redirections, or `None` when a word mixes one with
/// other text.
fn operands(words: &[ShellWord]) -> Option<Vec<&ShellWord>> {
    let mut arguments = Vec::new();
    let mut rest = words.iter();
    while let Some(word) = rest.next() {
        if !word.redirect {
            arguments.push(word);
            continue;
        }
        let operator = word
            .value
            .trim_start_matches(|character: char| character.is_ascii_digit());
        match operator.trim_start_matches(['<', '>', '&', '|']) {
            // A bare operator (`2>`) takes the next word as its target.
            "" => drop(rest.next()),
            target if target.len() < operator.len() && !target.contains(['<', '>']) => {}
            _ => return None,
        }
    }
    Some(arguments)
}

/// A word of shell text with its quoting removed.
#[derive(Default)]
struct ShellWord {
    value: String,
    /// `$` or backquote outside single quotes, or unquoted brace or glob syntax.
    expands: bool,
    /// An unquoted `<` or `>`.
    redirect: bool,
}

/// The words of `text`. ANSI-C quoting (`$'...'`) is literal text.
fn shell_words(text: &str) -> Vec<ShellWord> {
    let mut words = Vec::new();
    let mut word = ShellWord::default();
    let (mut started, mut single, mut double, mut ansi) = (false, false, false, false);
    let mut characters = text.chars().peekable();
    while let Some(character) = characters.next() {
        match character {
            '\'' if ansi => ansi = false,
            // A numeric escape is the character it names (`$'\x25n'` is `%n`);
            // an octal one keeps only its low byte.
            '\\' if ansi => match characters.next() {
                Some(kind @ ('x' | 'u' | 'U' | '0'..='7')) => {
                    let (radix, most) = match kind {
                        'x' => (16, 2),
                        'u' => (16, 4),
                        'U' => (16, 8),
                        _ => (8, 3),
                    };
                    let mut digits: String = kind.is_digit(8).then_some(kind).into_iter().collect();
                    while digits.len() < most
                        && characters.peek().is_some_and(|next| next.is_digit(radix))
                    {
                        digits.extend(characters.next());
                    }
                    let value = u32::from_str_radix(&digits, radix).ok();
                    match value
                        .map(|value| if radix == 8 { value & 0xff } else { value })
                        .filter(|value| *value != 0)
                        .and_then(char::from_u32)
                    {
                        Some(decoded) => word.value.push(decoded),
                        // A NUL ends the string in bash (`$'%\0'n` is `%n`).
                        None => word.expands = true,
                    }
                }
                Some('c') => word.expands = true,
                escaped => word.value.extend(escaped),
            },
            character if ansi => word.value.push(character),
            '$' if !single && !double && characters.peek() == Some(&'\'') => {
                characters.next();
                ansi = true;
            }
            '\'' if !double => single = !single,
            '"' if !single => double = !double,
            // A backslash-newline is a line continuation; the shell drops both,
            // and no word starts there.
            '\\' if !single => match characters.next() {
                Some('\n') => continue,
                escaped => word.value.extend(escaped),
            },
            '$' | '`' if !single => {
                word.expands = true;
                word.value.push(character);
            }
            // Brace and glob expansion can build a word: `{-v,PATH,%s,dir}`.
            '{' | '*' | '?' | '[' if !single && !double => {
                word.expands = true;
                word.value.push(character);
            }
            '<' | '>' if !single && !double => {
                word.redirect = true;
                word.value.push(character);
            }
            character if character.is_whitespace() && !single && !double => {
                let ended = std::mem::take(&mut word);
                if started {
                    words.push(ended);
                }
                started = false;
                continue;
            }
            character => word.value.push(character),
        }
        started = true;
    }
    if started {
        words.push(word);
    }
    words
}

/// Whether a printf format holds `%n` after flags, width, precision and length (`%%` is `%`).
fn format_counts(format: &str) -> bool {
    let mut characters = format.chars();
    while characters.any(|character| character == '%') {
        if characters
            .by_ref()
            .find(|character| !"-+ #'0123456789.*$hjlLqtz".contains(*character))
            == Some('n')
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn may_assign(text: &str) -> bool {
        let model = crate::parse_command(&crate::CommandModelRequestV1 {
            command: text.to_owned(),
            dialect: "posix".into(),
            transport: "shell_string".into(),
            extraction_provenance: "test".into(),
        })
        .unwrap();
        step_may_assign(&model.segments[0])
    }

    #[test]
    fn only_a_print_that_may_store_or_work_out_a_value_counts() {
        for text in [
            "print ready",
            "print -r -- ready -v",
            "print -n 'a b'",
            "print -R -e ready",
            "print -n \\\n ready",
            "printf \\\n '%s' ready",
            "print",
        ] {
            assert!(!may_assign(text), "{text}");
        }
        for text in [
            "print -v PATH .",
            "print -rv PATH .",
            "print -n -v PATH .",
            "print -n \\\n -v PATH ''",
            "printf \\\n -v PATH ''",
            "print -f '%d' PATH=1",
            "print -P x",
            "print -C PATH=1 x",
            "print $OPTIONS PATH .",
            "print \"-v\" PATH .",
        ] {
            assert!(may_assign(text), "{text}");
        }
    }
}
