//! Shell redirections blanked out of text the unmodeled floor scans by hand.

/// `shell` with every unquoted redirection and its target blanked, so a
/// leading `</dev/null`, `2>&1`, `>&log` or `>|log` cannot hide the program
/// it feeds once the text is split at `&` and `|`.
pub(crate) fn without_redirections(shell: &str) -> String {
    blank_redirections(shell, true)
}

/// `shell` with every unquoted output redirection and its target blanked, and
/// each input redirection kept, so `ssh web-1 'bash -s' < run.sh > out.txt`
/// still reads its script from standard input.
pub(crate) fn without_output_redirections(shell: &str) -> String {
    blank_redirections(shell, false)
}

fn blank_redirections(shell: &str, input_too: bool) -> String {
    let chars: Vec<char> = shell.chars().collect();
    let mut kept = String::with_capacity(shell.len());
    let mut quote = None;
    let mut index = 0;
    while index < chars.len() {
        let character = chars[index];
        if let Some(open) = quote {
            quote = (character != open).then_some(open);
            kept.push(character);
            index += 1;
            continue;
        }
        if matches!(character, '\'' | '"') {
            quote = Some(character);
            kept.push(character);
            index += 1;
            continue;
        }
        let word_start =
            index == 0 || chars[index - 1].is_whitespace() || ";&|(){}`".contains(chars[index - 1]);
        let mut operator = index;
        if word_start {
            while operator < chars.len() && chars[operator].is_ascii_digit() {
                operator += 1;
            }
        }
        if character == '&' && chars.get(index + 1) == Some(&'>') {
            operator = index + 1;
        } else if !matches!(chars.get(operator), Some('<' | '>'))
            || (operator > index && !word_start)
        {
            kept.push(character);
            index += 1;
            continue;
        }
        if !input_too && chars[operator] == '<' {
            kept.push(character);
            index += 1;
            continue;
        }
        let mut end = operator;
        while end < chars.len() && matches!(chars[end], '<' | '>') {
            end += 1;
        }
        if matches!(chars.get(end), Some('&' | '|')) {
            end += 1;
        }
        while end < chars.len() && chars[end].is_whitespace() {
            end += 1;
        }
        let mut target_quote = None;
        while end < chars.len() {
            let next = chars[end];
            match target_quote {
                Some(open) if next == open => target_quote = None,
                Some(_) => {}
                None if matches!(next, '\'' | '"') => target_quote = Some(next),
                None if next.is_whitespace() || ";&|()<>`".contains(next) => break,
                None => {}
            }
            end += 1;
        }
        kept.push(' ');
        index = end;
    }
    kept
}

/// `text` without each unquoted word that only discards or merges output,
/// such as `2>/dev/null` or `2>&1`. Such a word writes nowhere a review would
/// need to see and starts nothing. A word that carries any quote or escape,
/// or is glued to an operator, is kept as written.
pub(super) fn without_discarded_output(text: &str) -> String {
    let mut kept = String::with_capacity(text.len());
    let mut word = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for character in text.chars() {
        if quote.is_none() && !escaped && character.is_whitespace() {
            if !super::DISCARDED_OUTPUT.contains(&word.as_str()) {
                kept.push_str(&word);
            }
            word.clear();
            kept.push(character);
            continue;
        }
        word.push(character);
        if escaped {
            escaped = false;
        } else if quote == Some('\'') {
            quote = (character != '\'').then_some('\'');
        } else if character == '\\' {
            escaped = true;
        } else if let Some(open) = quote {
            quote = (character != open).then_some(open);
        } else if matches!(character, '\'' | '"') {
            quote = Some(character);
        }
    }
    if !super::DISCARDED_OUTPUT.contains(&word.as_str()) {
        kept.push_str(&word);
    }
    kept
}
