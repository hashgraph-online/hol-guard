//! A kept value read through an arithmetic expansion.
//!
//! Bash evaluates the text a name holds as an arithmetic expression, and an
//! array subscript in that text runs its command substitutions:
//! `n=$(cat a.txt); echo $((n))` runs whatever `a[$(id)]` names when `a.txt`
//! holds it, and no program it names is in the command text. A kept value
//! may therefore reach arithmetic only when the substitution that kept it is
//! read here as one that prints a number: a count (`wc -l` of a pipe, `grep -c`,
//! `git rev-list --count`, `nproc`), a numeric `ps` column or the line number
//! `grep -n` prints for a single input, cut out with `cut -d: -f1`.

use std::collections::BTreeSet;

#[path = "native_command_unmodeled_arithmetic_binding.rs"]
mod binding;
#[path = "native_command_unmodeled_arithmetic_loop.rs"]
mod number_loop;

/// The names arithmetic in the text reads, bare (`$((n+1))`) or expanded
/// (`$(($n+1))`, `$((${n}+1))`), in a `$((…))` expansion, a `((…))`
/// command, the old `$[…]` form or the words of `let`. Digits glued to
/// letters, as in `0x1f` or `16#ff`, are part of a number and name nothing.
pub(super) fn arithmetic_names(text: &str) -> BTreeSet<String> {
    let chars = padded(text);
    let mut names = BTreeSet::new();
    for (open, close) in arithmetic_spans(&chars) {
        collect_names(&chars[open..=close], &mut names);
    }
    names
}

/// Whether arithmetic in the text reads a name the text binds to anything
/// but a number. Bash evaluates a name's text inside arithmetic, and a
/// subscript there runs its substitutions, so every place the text names a
/// name arithmetic reads must be an expansion (`$n`, `${n}`) or an
/// assignment of digits, of arithmetic, or of a `$(…)` this module reads as
/// printing a number. `read n`, `mapfile n`, `printf -v n`, `n=m` and a
/// `for n in …` over anything but numbers bind text this read cannot bound,
/// so each of them refuses.
pub(crate) fn arithmetic_reads_unbounded_text(text: &str) -> bool {
    let chars = padded(text);
    let spans = arithmetic_spans(&chars);
    let mut names = BTreeSet::new();
    for &(open, close) in &spans {
        collect_names(&chars[open..=close], &mut names);
    }
    names
        .iter()
        .any(|name| !bound_only_to_numbers(&chars, &spans, name))
}

/// The text with one leading space, so a form at the very start has a
/// character before it as every other does.
fn padded(text: &str) -> Vec<char> {
    std::iter::once(' ').chain(text.chars()).collect()
}

/// The character ranges arithmetic reads: `$((…))` and `((…))` as the shell
/// closes them, `$[…]` to its `]`, and `let` to the end of its command.
fn arithmetic_spans(chars: &[char]) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut index = 0;
    while index < chars.len() {
        // `arithmetic_close` reads the `((` after the character it is given.
        if let Some(close) = crate::parser_segments::arithmetic_close(chars, index) {
            spans.push((index, close));
            index = close + 1;
            continue;
        }
        if chars[index] == '$' && chars.get(index + 1) == Some(&'[') {
            let close = (index + 2..chars.len())
                .find(|&at| chars[at] == ']')
                .unwrap_or(chars.len() - 1);
            spans.push((index, close));
            index = close + 1;
            continue;
        }
        let lets = chars[index..].starts_with(&['l', 'e', 't'])
            && index > 0
            && !word_character(chars[index - 1])
            && chars
                .get(index + 3)
                .is_some_and(|next| next.is_whitespace());
        if lets {
            let close = (index + 3..chars.len())
                .find(|&at| matches!(chars[at], ';' | '&' | '|' | '\n'))
                .unwrap_or(chars.len())
                - 1;
            spans.push((index + 3, close));
            index = close + 1;
            continue;
        }
        index += 1;
    }
    spans
}

/// The names in one arithmetic span.
fn collect_names(body: &[char], names: &mut BTreeSet<String>) {
    let mut position = 0;
    while position < body.len() {
        let character = body[position];
        let glued =
            position > 0 && (word_character(body[position - 1]) || body[position - 1] == '#');
        if (character.is_ascii_alphabetic() || character == '_') && !glued {
            let start = position;
            while position < body.len() && word_character(body[position]) {
                position += 1;
            }
            names.insert(body[start..position].iter().collect());
            continue;
        }
        position += 1;
    }
}

fn word_character(character: char) -> bool {
    character.is_ascii_alphanumeric() || character == '_'
}

/// Whether the text binds `name` to a number before arithmetic first reads
/// it, and every place outside arithmetic that names it expands it or
/// assigns it a number. A name the text never binds holds whatever the
/// shell or the caller put there, an inherited variable for one, and Bash
/// evaluates that text, subscripts included, just the same. The binding
/// has to be one that surely runs in this shell before the read, as
/// [`binding`] describes, and a name the shell sets itself, such as `REPLY`
/// after a bare `read`, is never bound by the text.
fn bound_only_to_numbers(chars: &[char], spans: &[(usize, usize)], name: &str) -> bool {
    if binding::SHELL_SET_NAMES.contains(&name) {
        return false;
    }
    let name: Vec<char> = name.chars().collect();
    let mut bound = false;
    // Up to where a `for` over numbers binds the name.
    let mut loop_end = 0;
    let mut read_in_loop = false;
    let mut index = 1;
    while index + name.len() <= chars.len() {
        let after = chars.get(index + name.len()).copied();
        let occurs = chars[index..index + name.len()] == name[..]
            && !word_character(chars[index - 1])
            && !after.is_some_and(word_character);
        if !occurs {
            index += 1;
            continue;
        }
        let assigned = after == Some('=') && chars.get(index + name.len() + 1) != Some(&'=');
        if spans
            .iter()
            .any(|&(open, close)| (open..=close).contains(&index))
        {
            // An assignment inside arithmetic stores a number, but it may
            // sit in a branch or a child shell, so it binds nothing here.
            // Any other place there reads the name, which must hold a
            // number by then.
            if !assigned && !bound {
                if index >= loop_end {
                    return false;
                }
                read_in_loop = true;
            }
            index += name.len();
            continue;
        }
        // An option letter such as `grep -n` or `sed -n` binds nothing.
        let option = chars[index - 1] == '-'
            && index >= 2
            && (chars[index - 2].is_whitespace() || chars[index - 2] == '-');
        let expanded = option
            || chars[index - 1] == '$'
            || (chars[index - 1] == '{' && index >= 2 && chars[index - 2] == '$');
        if !expanded {
            if let Some(end) =
                number_loop::number_loop_body(chars, spans, index, index + name.len())
            {
                loop_end = loop_end.max(end);
                index += name.len();
                continue;
            }
            let Some(end) = assigned
                .then(|| number_value_end(chars, index + name.len() + 1))
                .flatten()
            else {
                return false;
            };
            // `n=0; while …; do n=$((n+1)); done`: a name that already holds
            // a number holds one whether or not a later number assignment in
            // a loop, a branch or a child shell runs.
            let binds = binding::runs_before_what_follows(chars, index, end);
            if !binds && !bound {
                return false;
            }
            bound |= binds;
        }
        index += name.len();
    }
    // A read outside both a binding and a loop over numbers has already
    // refused, so a name only such loops cover held a number at every read.
    // A write through a name the text does not spell could still replace it.
    (bound || read_in_loop) && !number_loop::may_write_unnamed(chars, spans, read_in_loop || !bound)
}

/// Where the value that starts at `at` ends, when it is digits, arithmetic
/// or a `$(…)` that prints a number, and nothing else: `n=$(nproc)$m` or
/// `n=5+b` holds text after the number, and Bash evaluates that text too.
fn number_value_end(chars: &[char], at: usize) -> Option<usize> {
    let quoted = chars.get(at) == Some(&'"');
    let at = if quoted { at + 1 } else { at };
    let end = if chars.get(at) == Some(&'$') && chars.get(at + 1) == Some(&'(') {
        match crate::parser_segments::arithmetic_close(chars, at) {
            Some(close) => close + 1,
            None => {
                let close = (at + 2..chars.len()).find(|&index| chars[index] == ')')?;
                if !prints_a_number(&chars[at + 2..close].iter().collect::<String>()) {
                    return None;
                }
                close + 1
            }
        }
    } else {
        let end = (at..chars.len())
            .find(|&index| !chars[index].is_ascii_digit())
            .unwrap_or(chars.len());
        if end == at {
            return None;
        }
        end
    };
    let end = end + usize::from(quoted);
    value_ends(chars, end - usize::from(quoted), quoted).then_some(end)
}

/// Whether a value ends at `end`: at the quote that opened it when it was
/// quoted, then at the end of the text or a character that ends the word.
pub(super) fn value_ends(chars: &[char], end: usize, quoted: bool) -> bool {
    let end = match quoted {
        true if chars.get(end) == Some(&'"') => end + 1,
        true => return false,
        false => end,
    };
    chars
        .get(end)
        .is_none_or(|next| matches!(next, ' ' | '\t' | '\n' | ';' | '&' | '|' | ')'))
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
        Some("ps") => {
            !reads_input
                && crate::read_only_fanout::process::prints_one_number(
                    &last[1..].iter().map(String::as_str).collect::<Vec<_>>(),
                )
        }
        Some("git") => {
            !reads_input
                && last.get(1).is_some_and(|word| word == "rev-list")
                && last.iter().any(|word| word == "--count")
                && last[2..]
                    .iter()
                    .filter(|word| *word != "--count")
                    .all(|word| safe_word(word))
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

/// `wc` with one count option and no file. With a file the name follows
/// the count (`0 +payload`, `12 /tmp/x`), and arithmetic reads that name as
/// operators and names of its own.
fn counts_with_wc(arguments: &[String]) -> bool {
    matches!(arguments, [option] if matches!(option.as_str(), "-l" | "-c" | "-w" | "-m"))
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
