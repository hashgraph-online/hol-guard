//! Split one line of a command at its separators.

/// The pieces of one line, each with the separator that follows it. A quote
/// left open is `None`. A redirect such as `2>&1` or `&>log` is not a
/// separator. So is a line with a comment: a separator after `#` starts no
/// command, and this reader does not skip comments.
pub(super) fn pieces(line: &str) -> Option<Vec<(String, String)>> {
    let chars: Vec<char> = line.chars().collect();
    let mut out = Vec::new();
    let (mut piece, mut quote) = (String::new(), None::<char>);
    let mut index = 0;
    while index < chars.len() {
        let character = chars[index];
        if let Some(open) = quote {
            piece.push(character);
            if character == open {
                quote = None;
            }
            index += 1;
            continue;
        }
        let previous = index.checked_sub(1).map(|at| chars[at]);
        let next = chars.get(index + 1).copied();
        let redirect =
            character == '&' && (matches!(previous, Some('>' | '<')) || next == Some('>'));
        let expansion = matches!(character, '{' | '(') && previous == Some('$');
        if character == '#'
            && previous.is_none_or(|before| {
                before.is_whitespace() || matches!(before, ';' | '&' | '|' | '(' | ')' | '{' | '}')
            })
        {
            return None;
        }
        if matches!(character, '\'' | '"') {
            quote = Some(character);
        } else if character == '\\' {
            piece.push(character);
            if let Some(escaped) = next {
                piece.push(escaped);
            }
            index += 2;
            continue;
        } else if !redirect
            && !expansion
            && matches!(character, ';' | '&' | '|' | '(' | ')' | '{' | '}')
        {
            let mut separator = String::from(character);
            while let Some(&more) = chars.get(index + 1) {
                if !matches!(more, ';' | '&' | '|') {
                    break;
                }
                separator.push(more);
                index += 1;
            }
            out.push((std::mem::take(&mut piece), separator));
            index += 1;
            continue;
        }
        piece.push(character);
        index += 1;
    }
    if quote.is_some() {
        return None;
    }
    out.push((piece, String::new()));
    Some(out)
}
