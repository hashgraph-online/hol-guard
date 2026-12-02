//! A kept value read through an arithmetic expansion.
//!
//! Bash evaluates the text a name holds as an arithmetic expression, and an
//! array subscript in that text runs its command substitutions:
//! `n=$(cat a.txt); echo $((n))` runs whatever `a[$(id)]` names when `a.txt`
//! holds it, and no program it names is in the command text. A kept value
//! may therefore reach arithmetic only when the substitution that kept it is
//! read here as one that prints a number: a count (`wc -l`, `grep -c`,
//! `git rev-list --count`, `nproc`) or the line number `grep -n` prints for a
//! single input, cut out with `cut -d: -f1`.

use std::collections::BTreeSet;

/// The names an arithmetic expansion in the text reads, bare (`$((n+1))`) or
/// expanded (`$(($n+1))`, `$((${n}+1))`). Digits glued to letters, as in
/// `0x1f` or `16#ff`, are part of a number and name nothing.
pub(super) fn arithmetic_names(text: &str) -> BTreeSet<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut names = BTreeSet::new();
    let mut index = 0;
    while index < chars.len() {
        let opens = chars[index] == '$'
            && chars.get(index + 1) == Some(&'(')
            && chars.get(index + 2) == Some(&'(');
        let Some(close) = opens
            .then(|| crate::parser_segments::arithmetic_close(&chars, index))
            .flatten()
        else {
            index += 1;
            continue;
        };
        let body = &chars[index + 3..close - 1];
        let mut position = 0;
        while position < body.len() {
            let character = body[position];
            let glued = position > 0
                && (body[position - 1].is_ascii_alphanumeric()
                    || matches!(body[position - 1], '_' | '#'));
            if (character.is_ascii_alphabetic() || character == '_') && !glued {
                let start = position;
                while position < body.len()
                    && (body[position].is_ascii_alphanumeric() || body[position] == '_')
                {
                    position += 1;
                }
                names.insert(body[start..position].iter().collect());
                continue;
            }
            position += 1;
        }
        index = close + 1;
    }
    names
}

/// Whether the text of a `$(...)` prints only a number, as the module
/// documentation lists. Any expansion, escape, redirect, list or grouping
/// refuses, so only the words written here run.
pub(super) fn prints_a_number(inner: &str) -> bool {
    let Some(mut stages) = pipeline(inner) else {
        return false;
    };
    // `| head -1` or `| tail -n 1` keep a line of what came before.
    while stages.len() > 1 && stages.last().is_some_and(|stage| keeps_lines(stage)) {
        stages.pop();
    }
    let Some((last, before)) = stages.split_last() else {
        return false;
    };
    let reads_input = !before.is_empty();
    match last.first().map(String::as_str) {
        Some("wc") => counts_with_wc(&last[1..]),
        Some("nproc") => last.len() == 1 && !reads_input,
        Some("git") => {
            !reads_input
                && last.get(1).is_some_and(|word| word == "rev-list")
                && last.iter().any(|word| word == "--count")
                && last[2..].iter().all(|word| safe_word(word))
        }
        Some("grep") => grep_prints(&last[1..]) == Some(GrepOutput::Count),
        Some("cut") => {
            cuts_first_colon_field(&last[1..])
                && before
                    .iter()
                    .rposition(|stage| !keeps_lines(stage))
                    .is_some_and(|source| {
                        let stage = &before[source];
                        stage.first().is_some_and(|word| word == "grep")
                            && grep_prints(&stage[1..]) == Some(GrepOutput::LineNumbers)
                    })
        }
        _ => false,
    }
}

#[derive(PartialEq)]
enum GrepOutput {
    Count,
    LineNumbers,
}

/// What `grep` prints first on each line, when that is a count or a line
/// number: one input at most (or the pipe before it), no file names, no
/// context lines whose text the line would carry.
fn grep_prints(arguments: &[String]) -> Option<GrepOutput> {
    let mut count = false;
    let mut numbers = false;
    let mut pattern_given = false;
    let mut operands = Vec::new();
    let mut words = arguments.iter();
    while let Some(word) = words.next() {
        match word.as_str() {
            "--count" => count = true,
            "--line-number" => numbers = true,
            "--ignore-case" | "--fixed-strings" | "--extended-regexp" | "--word-regexp"
            | "--no-filename" => {}
            "-e" => {
                words.next()?;
                pattern_given = true;
            }
            "--" => operands.extend(words.by_ref()),
            option if option.starts_with("--") => return None,
            option if option.starts_with('-') && option.len() > 1 => {
                let mut letters = option[1..].chars();
                while let Some(letter) = letters.next() {
                    match letter {
                        'c' => count = true,
                        'n' => numbers = true,
                        'i' | 'v' | 'w' | 'x' | 'F' | 'E' | 'h' | 's' => {}
                        // `-m1`: the limit only shortens the output.
                        'm' if letters.clone().next().is_some() => {
                            if !letters.all(|digit| digit.is_ascii_digit()) {
                                return None;
                            }
                        }
                        _ => return None,
                    }
                }
            }
            _ => operands.push(word),
        }
    }
    if !pattern_given {
        if operands.is_empty() {
            return None;
        }
        operands.remove(0);
    }
    // No file reads the pipe before it, or the standard input of the shell,
    // and one file prints no name; anything more names files.
    if operands.len() > 1 || !operands.iter().all(|operand| safe_word(operand)) {
        return None;
    }
    match (count, numbers) {
        (true, _) => Some(GrepOutput::Count),
        (false, true) => Some(GrepOutput::LineNumbers),
        _ => None,
    }
}

/// `cut -d: -f1`, in any of the usual spellings, reading the pipe.
fn cuts_first_colon_field(arguments: &[String]) -> bool {
    let mut delimiter = false;
    let mut field = false;
    let mut words = arguments.iter();
    while let Some(word) = words.next() {
        match word.as_str() {
            "-d:" => delimiter = true,
            "-d" => delimiter = words.next().is_some_and(|value| value == ":"),
            "-f1" => field = true,
            "-f" => field = words.next().is_some_and(|value| value == "1"),
            _ => return false,
        }
    }
    delimiter && field
}

/// `wc` with one count option and at most one plain file. A file name
/// follows the count (`12 src/main.rs`), which arithmetic refuses as a
/// syntax error without evaluating it, and a plain name holds no subscript.
fn counts_with_wc(arguments: &[String]) -> bool {
    let (options, operands): (Vec<&String>, Vec<&String>) =
        arguments.iter().partition(|word| word.starts_with('-'));
    matches!(options.as_slice(), [option] if matches!(option.as_str(), "-l" | "-c" | "-w" | "-m"))
        && operands.len() <= 1
        && operands.iter().all(|operand| safe_word(operand))
}

/// `head` or `tail` keeping whole lines by count, reading the pipe.
fn keeps_lines(stage: &[String]) -> bool {
    matches!(stage.first().map(String::as_str), Some("head" | "tail"))
        && match &stage[1..] {
            [] => true,
            [count] => count
                .strip_prefix("-n")
                .or_else(|| count.strip_prefix('-'))
                .is_some_and(digits),
            [flag, value] => flag == "-n" && digits(value),
            _ => false,
        }
}

fn digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
}

/// A file name or ref spelled as plain characters: no glob, expansion or
/// subscript, and no option.
fn safe_word(word: &str) -> bool {
    !word.is_empty()
        && !word.starts_with('-')
        && word
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._/+@%,=:-".contains(&byte))
}

/// The words of each `|` stage, with quotes removed. A quoted word holds no
/// expansion here; anything that could run or redirect refuses.
fn pipeline(text: &str) -> Option<Vec<Vec<String>>> {
    let mut stages = vec![Vec::new()];
    let mut word = String::new();
    let mut in_word = false;
    let mut chars = text.trim().chars().peekable();
    while let Some(character) = chars.next() {
        match character {
            '\'' => {
                in_word = true;
                loop {
                    match chars.next()? {
                        '\'' => break,
                        inner => word.push(inner),
                    }
                }
            }
            '"' => {
                in_word = true;
                loop {
                    match chars.next()? {
                        '"' => break,
                        '$' | '`' | '\\' => return None,
                        inner => word.push(inner),
                    }
                }
            }
            ' ' | '\t' => {
                if in_word {
                    stages.last_mut()?.push(std::mem::take(&mut word));
                    in_word = false;
                }
            }
            '|' => {
                if chars.peek() == Some(&'|') {
                    return None;
                }
                if in_word {
                    stages.last_mut()?.push(std::mem::take(&mut word));
                    in_word = false;
                }
                if stages.last()?.is_empty() {
                    return None;
                }
                stages.push(Vec::new());
            }
            '$' | '`' | '\\' | ';' | '&' | '<' | '>' | '(' | ')' | '{' | '}' | '\n' | '\r'
            | '*' | '?' | '[' | ']' | '~' | '#' | '!' => return None,
            other => {
                in_word = true;
                word.push(other);
            }
        }
    }
    if in_word {
        stages.last_mut()?.push(word);
    }
    if stages.iter().any(Vec::is_empty) {
        return None;
    }
    Some(stages)
}
