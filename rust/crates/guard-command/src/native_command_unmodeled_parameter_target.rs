//! The target of an input redirect spelled from names the command binds.

/// The index just past the redirect target starting at `start`, or `None` when
/// it holds no bound parameter or anything besides them and plain path text.
///
/// `< "$f"`, `< src/$f` and `< "$dir/${f}.ts"` each open one file for reading,
/// and an unquoted value of several words is an error the shell reports. A
/// literal part may not name `/dev`, where Bash opens network connections.
pub(super) fn end(chars: &[char], start: usize, bound: impl Fn(&str) -> bool) -> Option<usize> {
    let mut index = start;
    let mut quoted = false;
    let mut parameters = 0;
    let mut literal = String::new();
    loop {
        match chars.get(index) {
            Some('"') => {
                quoted = !quoted;
                index += 1;
            }
            Some('$') => {
                let (name, after) = parameter(chars, index)?;
                if !bound(&name) {
                    return None;
                }
                parameters += 1;
                literal.push('$');
                index = after;
            }
            Some(value) if value.is_ascii_alphanumeric() || "_./-".contains(*value) => {
                literal.push(*value);
                index += 1;
            }
            None | Some(' ' | '\t' | '\n' | ';' | ')' | '|' | '&') if !quoted => break,
            _ => return None,
        }
    }
    (parameters > 0 && !literal.contains("/dev")).then_some(index)
}

/// The name of the `$NAME` or `${NAME}` at `start` and the index past it.
fn parameter(chars: &[char], start: usize) -> Option<(String, usize)> {
    let braced = chars.get(start + 1) == Some(&'{');
    let from = start + 1 + usize::from(braced);
    let name: String = chars[from.min(chars.len())..]
        .iter()
        .take_while(|value| **value == '_' || value.is_ascii_alphanumeric())
        .collect();
    let end = from + name.len();
    if name.is_empty()
        || name.starts_with(|value: char| value.is_ascii_digit())
        || braced && chars.get(end) != Some(&'}')
    {
        return None;
    }
    Some((name, end + usize::from(braced)))
}
