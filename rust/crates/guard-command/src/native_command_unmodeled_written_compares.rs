//! Which `test` and `[` steps only look at files and text.
//!
//! The shell runs both itself, and some forms evaluate an operand as
//! arithmetic: bash `test -v 'a[HOME=0]'` and zsh `test -t 'HOME=0'` set
//! `HOME`. So a step is read only in a plain shape whose operator is spelled
//! out and only looks.

use crate::native_command_controls::unmodeled::compound::split_unquoted;

use super::launch::SILENT_REDIRECTS;

/// Operators that look at one file or one text.
const LOOKS: &[&str] = &[
    "-L", "-d", "-e", "-f", "-h", "-n", "-r", "-s", "-w", "-x", "-z",
];

/// Operators that compare two operands. A number is not evaluated further.
const COMPARES: &[&str] = &[
    "!=", "-ef", "-eq", "-ge", "-gt", "-le", "-lt", "-ne", "-nt", "-ot", "=", "==",
];

/// Whether `words`, a whole `test` or `[` step, set nothing.
pub(super) fn only_compares(words: &[String]) -> bool {
    // A step's words are cut at every space, so `"a b"` is put together again.
    let text = words.join(" ");
    let Some(words) = split_unquoted(&text, char::is_whitespace) else {
        return false;
    };
    let words: Vec<&str> = words
        .into_iter()
        .filter(|word| !word.is_empty() && !SILENT_REDIRECTS.contains(word))
        .collect();
    let operands = match words.as_slice() {
        ["test", operands @ ..] | ["[", operands @ .., "]"] => operands,
        _ => return false,
    };
    match operands {
        ["!", rest @ ..] => one_look(rest),
        operands => one_look(operands),
    }
}

fn one_look(operands: &[&str]) -> bool {
    match operands {
        [text] => one_word(text),
        [look, operand] => LOOKS.contains(look) && one_word(operand),
        [left, compare, right] => COMPARES.contains(compare) && one_word(left) && one_word(right),
        _ => false,
    }
}

/// Whether the shell keeps `word` as one word. Text outside quotes that it
/// splits or matches against files could bring an operator of its own.
fn one_word(word: &str) -> bool {
    if matches!(word, "$?" | "$#") {
        return true;
    }
    let mut quote = None;
    for character in word.chars() {
        match quote {
            Some(open) if character == open => quote = None,
            // `"$@"` and `"${a[@]}"` become as many words as they hold.
            Some('"') if character == '@' => return false,
            Some(_) => {}
            None if matches!(character, '"' | '\'') => quote = Some(character),
            None if "$*?[(){}".contains(character) => return false,
            None => {}
        }
    }
    quote.is_none()
}

#[cfg(test)]
mod tests {
    use super::only_compares;

    fn read(step: &str) -> bool {
        let words: Vec<String> = step.split(' ').map(str::to_owned).collect();
        only_compares(&words)
    }

    #[test]
    fn a_plain_look_or_comparison_sets_nothing() {
        for step in [
            "[ -f g.py ]",
            "[ ! -s notes.md ]",
            "test -d docs",
            "test ready",
            "[ \"$n\" = \"two words\" ]",
            "[ $? -eq 0 ]",
            "test \"$n\" -gt 3",
            "[ a.md -nt b.md ]",
            "[ \"$n\" -gt 3 ] 2>/dev/null",
        ] {
            assert!(read(step), "{step}");
        }
    }

    #[test]
    fn a_form_that_may_evaluate_an_operand_is_not_read() {
        for step in [
            "test -v 'a[HOME=0]'",
            "[ -v 'a[HOME=0]' ]",
            "[ -v a ]",
            "test \"-v\" 'a[HOME=0]'",
            "test -t 'HOME=0'",
            "test \"$o\" \"$n\"",
            "test $o",
            "[ -f $f ]",
            "[ -f *.py ]",
            "[ -f \"$@\" ]",
            "test -f a -o -v 'a[HOME=0]'",
            "[ ! -v 'a[HOME=0]' ]",
            "[ -f g.py",
            "test",
        ] {
            assert!(!read(step), "{step}");
        }
    }
}
