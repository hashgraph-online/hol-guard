//! Arithmetic over the clock's seconds.
//!
//! `$(( $(date +%s) - start ))` is how agents time a step. Arithmetic
//! evaluates the text a substitution prints, and a subscript in that text,
//! `a[$(cmd)]`, runs the command it names, so a substitution inside `$(( ))`
//! is refused unless its output is known before it runs. A clock reading
//! whose format holds only the seconds and nanoseconds directives prints
//! digits and nothing else (or, where `%N` is unsupported, the letter `N`,
//! which arithmetic reads as an unset name), so the arithmetic around it
//! evaluates a number the way `$((count + 1))` does.

/// The index of the second `)` closing the `$((` at `start`, read as
/// [`crate::parser_segments::arithmetic_close`] reads it once each
/// substitution inside is a [`clock_reading`].
pub(super) fn clock_arithmetic_close(chars: &[char], start: usize) -> Option<usize> {
    reading_arithmetic_close(chars, start, &clock_reading).map(|(close, _)| close)
}

/// The index of the second `)` closing the `$((` at `start` when every
/// substitution inside is a clock reading or a count `prints_a_number` reads.
/// `date` joins `programs` for a clock reading; a count's programs are named
/// in its text and join through `named`, like any substitution's.
pub(super) fn number_arithmetic_close(
    chars: &[char],
    start: usize,
    programs: &mut std::collections::BTreeSet<String>,
    named: impl Fn(&str) -> Option<Vec<String>>,
) -> Option<usize> {
    if let Some(close) = clock_arithmetic_close(chars, start) {
        programs.insert("date".to_owned());
        return Some(close);
    }
    let (close, counts) =
        reading_arithmetic_close(chars, start, &super::arithmetic_value::prints_a_number)?;
    if reads_a_name(&chars[start + 3..close]) {
        return None;
    }
    for count in counts {
        programs.extend(named(&count)?);
    }
    Some(close)
}

/// Whether an arithmetic body over counts reads a name outside its
/// substitutions. Bash evaluates the text a name holds, and a subscript in
/// it runs its own substitutions: with `x='a[$(id)]'` inherited,
/// `$(( $(nproc) + x ))` runs `id`. The name checks read only arithmetic
/// the shell closes on its own, so a count's arithmetic refuses any name.
/// Digits glued to letters, as in `0x1f` or `16#ff`, name nothing.
fn reads_a_name(body: &[char]) -> bool {
    let mut index = 0;
    while let Some(&character) = body.get(index) {
        if character == '$' && body.get(index + 1) == Some(&'(') {
            match body[index + 2..].iter().position(|value| *value == ')') {
                Some(offset) => index += offset + 3,
                None => return true,
            }
            continue;
        }
        let glued = index > 0
            && (body[index - 1].is_ascii_alphanumeric() || matches!(body[index - 1], '_' | '#'));
        if (character.is_ascii_alphabetic() || character == '_') && !glued {
            return true;
        }
        index += 1;
    }
    false
}

/// The index of the second `)` closing the `$((` at `start` and the text of
/// each substitution inside it, when every one of them `reads` as a command
/// whose output is only a number. The arithmetic then evaluates a number,
/// and the substitutions run only the programs their text names.
pub(super) fn reading_arithmetic_close(
    chars: &[char],
    start: usize,
    reads: &dyn Fn(&str) -> bool,
) -> Option<(usize, Vec<String>)> {
    let mut inners = Vec::new();
    let mut replaced = Vec::with_capacity(chars.len() - start);
    let mut origin = Vec::with_capacity(chars.len() - start);
    // Parentheses open outside the clock readings. The scan ends where the
    // arithmetic at `start` closes, so a later substitution in the same text
    // is read by the scan that reaches it, not refused here.
    let mut depth = 0usize;
    let mut index = start;
    while let Some(&character) = chars.get(index) {
        let opens = character == '$'
            && chars.get(index + 1) == Some(&'(')
            && chars.get(index + 2) != Some(&'(');
        if opens && index > start {
            let close = chars[index + 2..]
                .iter()
                .position(|value| *value == ')')
                .map(|offset| index + 2 + offset)?;
            let inner: String = chars[index + 2..close].iter().collect();
            if !reads(&inner) {
                return None;
            }
            inners.push(inner);
            replaced.push('1');
            origin.push(close);
            index = close + 1;
            continue;
        }
        replaced.push(character);
        origin.push(index);
        index += 1;
        match character {
            '(' => depth += 1,
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    break;
                }
            }
            _ => {}
        }
    }
    if inners.is_empty() {
        return None;
    }
    let close = crate::parser_segments::arithmetic_close(&replaced, 0)?;
    origin.get(close).map(|&close| (close, inners))
}

/// The text with each arithmetic over the clock or a count read as the number
/// it prints.
///
/// The word scans split at parentheses, so the `$(` that opens the clock
/// reading in `$(( $(date +%s) + 60 ))` read as a command word the text builds
/// at run time. An arithmetic whose only expansions are clock readings prints
/// a number, so it is read as one. Any other `$` inside keeps the span as
/// written.
pub(crate) fn without_clock_arithmetic(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut index = 0;
    while index < chars.len() {
        let opens = chars[index] == '$'
            && chars.get(index + 1) == Some(&'(')
            && chars.get(index + 2) == Some(&'(');
        if opens && crate::parser_segments::arithmetic_close(&chars, index).is_none() {
            if let Some((close, _)) = reading_arithmetic_close(&chars, index, &number_reading)
                .filter(|(close, _)| only_clock_expansions(&chars[index + 3..*close]))
            {
                out.push('1');
                index = close + 1;
                continue;
            }
        }
        out.push(chars[index]);
        index += 1;
    }
    out
}

/// The text with the brackets of each closed arithmetic expansion, and the
/// operators inside it, read as blank space.
///
/// The word scans split at parentheses and at `|`, `&`, `<` and `>`, so in
/// `sed -n "$((n-5)),$((n+5))p" src/main.rs` the `$` that opens the second
/// expansion read as a command word the text builds at run time. Reading a
/// few lines around a located line then blocked with no approval left to give
/// it, while the same read with one expansion reached review. An arithmetic
/// expansion prints a number and starts no program. The `$` and the names in
/// the body stay, so an expansion standing where a program goes, or glued to
/// a program's name as in `python$((3))`, still reads as a word built at run
/// time, and a name the body reads, bare or expanded, is spelled `$name` so
/// it is still seen where its value goes.
///
/// `n=$((n+1))` assigns a number and starts nothing, so there the body is
/// kept as one word with the assignment. Split at its blanks, `$n+1` stood
/// where a program goes, and every loop that steps a counter blocked.
/// An expansion `arithmetic_close` does not close, such as one holding a
/// substitution or a quote, is left as written.
pub(crate) fn without_arithmetic_brackets(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut index = 0;
    while index < chars.len() {
        let opens = chars[index] == '$'
            && chars.get(index + 1) == Some(&'(')
            && chars.get(index + 2) == Some(&'(');
        if let Some(close) = opens
            .then(|| crate::parser_segments::arithmetic_close(&chars, index))
            .flatten()
        {
            let value = opens_an_assigned_value(&out);
            out.push_str(if value { "" } else { "$  " });
            let body = &chars[index + 3..close - 1];
            for (position, &character) in body.iter().enumerate() {
                // A bare name reads the value it holds, so it is spelled as
                // the expansion it is and the program around it is seen to
                // receive that value.
                let previous = position.checked_sub(1).map(|before| body[before]);
                if (character.is_ascii_alphabetic() || character == '_')
                    && !previous.is_some_and(|before| {
                        before.is_ascii_alphanumeric() || matches!(before, '_' | '#' | '$' | '{')
                    })
                {
                    out.push('$');
                }
                if !"()|&<>".contains(character) && !character.is_whitespace() {
                    out.push(character);
                } else if !value {
                    out.push(' ');
                }
            }
            out.push_str(if value { "" } else { "  " });
            index = close + 1;
            continue;
        }
        out.push(chars[index]);
        index += 1;
    }
    out
}

/// Whether the text read so far ends in `NAME=` or `NAME="` that opens a word.
fn opens_an_assigned_value(text: &str) -> bool {
    let Some(before) = text.strip_suffix('"').unwrap_or(text).strip_suffix('=') else {
        return false;
    };
    let named = |character: char| character.is_ascii_alphanumeric() || character == '_';
    let rest = before.trim_end_matches(named);
    !before[rest.len()..].starts_with(|character: char| character.is_ascii_digit())
        && rest.len() < before.len()
        && rest
            .chars()
            .next_back()
            .is_none_or(|character| character.is_whitespace() || ";&|(".contains(character))
}

/// Whether every `$` in an arithmetic body opens a clock reading or a count.
fn only_clock_expansions(body: &[char]) -> bool {
    let mut index = 0;
    while index < body.len() {
        match body[index] {
            '`' => return false,
            '$' => {
                if body.get(index + 1) != Some(&'(') || body.get(index + 2) == Some(&'(') {
                    return false;
                }
                let Some(close) = body[index..].iter().position(|value| *value == ')') else {
                    return false;
                };
                let inner: String = body[index + 2..index + close].iter().collect();
                if !number_reading(&inner) {
                    return false;
                }
                index += close + 1;
            }
            _ => index += 1,
        }
    }
    true
}

/// A clock reading, or a count `prints_a_number` reads: either prints only
/// digits, so arithmetic over it evaluates a number.
fn number_reading(inner: &str) -> bool {
    clock_reading(inner) || super::arithmetic_value::prints_a_number(inner)
}

/// `date +%s`, `date -u +%s` or `date +%s%3N`: the `date` program with at
/// most `-u` and one format made only of `%s`, `%N` and `%<digit>N`.
///
/// Words are separated by spaces only: a newline or other separator ends the
/// `date` command and starts another the shell runs after it.
fn clock_reading(inner: &str) -> bool {
    if inner.contains(|value: char| value.is_whitespace() && value != ' ') {
        return false;
    }
    let mut words = inner.split(' ').filter(|word| !word.is_empty());
    if words.next() != Some("date") {
        return false;
    }
    let mut format = words.next();
    if format == Some("-u") {
        format = words.next();
    }
    words.next().is_none()
        && format
            .and_then(|word| word.strip_prefix('+'))
            .is_some_and(digit_directives)
}

fn digit_directives(format: &str) -> bool {
    let mut rest = format;
    if rest.is_empty() {
        return false;
    }
    while !rest.is_empty() {
        let Some(directive) = rest.strip_prefix('%') else {
            return false;
        };
        rest = if let Some(after) = directive.strip_prefix(['s', 'N']) {
            after
        } else if let Some(after) = directive
            .strip_prefix(|value: char| value.is_ascii_digit())
            .and_then(|after| after.strip_prefix('N'))
        {
            after
        } else {
            return false;
        };
    }
    true
}
