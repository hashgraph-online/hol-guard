//! An earlier step a printed value cannot see: a discarded stream.
//!
//! `ls -la | head; for f in a b; do echo "$f rows=$(wc -l < $f)"; jq . "$f"
//! 2>/dev/null; done` prints what each read shows. `2>/dev/null`,
//! `>/dev/null`, `&>/dev/null` or a descriptor copy such as `2>&1` on an
//! earlier command names no file but the null device and writes nothing
//! anyone reads, so it does not change what the inner command reads or where
//! the print goes. Reading it as a whole keeps its `&` from being taken for a
//! separator. `>|`, `<`, `<>`, `>&-` and every other target still refuse the
//! slot.

/// The index just past a redirect at `at` that sends a stream only to the
/// null device or copies one descriptor to another, or `None`.
pub(super) fn discarded_end(chars: &[char], at: usize) -> Option<usize> {
    let mut index = at;
    if chars.get(index) == Some(&'&') {
        index += 1;
        if chars.get(index) != Some(&'>') {
            return None;
        }
    } else if chars.get(index) != Some(&'>') {
        return None;
    }
    index += 1;
    let both = chars.get(at) == Some(&'&');
    if chars.get(index) == Some(&'>') {
        index += 1;
    }
    if !both && chars.get(index) == Some(&'&') {
        // The shell reads the word after `>&`, so `2>& 1` copies too.
        index += 1;
        while matches!(chars.get(index), Some(' ' | '\t')) {
            index += 1;
        }
        let digits = chars[index..]
            .iter()
            .take_while(|value| value.is_ascii_digit())
            .count();
        if digits == 0 {
            return None;
        }
        index += digits;
    } else {
        while matches!(chars.get(index), Some(' ' | '\t')) {
            index += 1;
        }
        let target: Vec<char> = "/dev/null".chars().collect();
        if chars.get(index..index + target.len()) != Some(target.as_slice()) {
            return None;
        }
        index += target.len();
    }
    chars
        .get(index)
        .is_none_or(|value| value.is_ascii_whitespace() || matches!(value, ';' | '&' | '|'))
        .then_some(index)
}
