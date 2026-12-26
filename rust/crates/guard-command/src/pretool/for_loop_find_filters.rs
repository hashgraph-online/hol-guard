//! The `find` filters a loop list may carry beyond `-type f`, `-name` and
//! `-maxdepth`: a parenthesized group of `-name` tests joined by `-o`, and a
//! final `-exec grep -l WORD {} \;` that keeps only the files holding WORD.
//!
//! `for file in $(find . -type f \( -name '*.py' -o -name '*.rst' \) -exec
//! grep -l _reset {} \;); do sed -i 's/_reset/_reset_impl/g' "$file"; done`
//! is how an agent renames a name across a small tree. With `-exec` as its
//! only action, `find` prints nothing itself, and `grep -l` prints each path
//! it was handed that holds a match, spelled as `find` spelled it. For a
//! pattern made only of letters, digits and `_`, a line matches exactly when
//! the file's bytes hold the pattern, so reading the bytes here lists every
//! file `grep` would list, and never fewer. A file this pass cannot read, or
//! one too large to read, ends the snapshot instead of being left out.

use std::cell::Cell;
use std::path::Path;

/// The largest file the content filter reads.
const MAX_FILE_BYTES: u64 = 1 << 20;
/// The most bytes one walk reads across every file.
pub(super) const MAX_READ_BYTES: u64 = 8 << 20;

/// The byte index of the `)` that closes the `$(` that `from` starts with:
/// the first one outside quotes and not escaped. `None` for a nested
/// substitution, a backquote, or an unescaped `(`, which this pass does not
/// read.
pub(super) fn substitution_end(from: &str) -> Option<usize> {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut previous = ' ';
    for (index, c) in from.char_indices().skip(2) {
        if escaped {
            escaped = false;
            previous = ' ';
            continue;
        }
        match (quote, c) {
            (Some('\''), '\'') | (Some('"'), '"') => quote = None,
            (Some('\''), _) => {}
            (_, '\\') => escaped = true,
            (Some('"'), '`') => return None,
            (Some('"'), '(') if previous == '$' => return None,
            (Some('"'), _) => {}
            (None, '\'' | '"') => quote = Some(c),
            (None, '(' | '`') => return None,
            (None, ')') => return Some(index),
            _ => {}
        }
        previous = c;
    }
    None
}

fn unquoted(word: &str) -> &str {
    ["'", "\""]
        .iter()
        .find_map(|quote| word.strip_prefix(quote)?.strip_suffix(quote))
        .unwrap_or(word)
}

/// The `-name` patterns of a group whose `\(` was just read, up to and
/// including its `\)`: `-name A [-o -name B]...`.
pub(super) fn name_group<'a>(words: &mut impl Iterator<Item = &'a str>) -> Option<Vec<String>> {
    let mut patterns = Vec::new();
    loop {
        if words.next()? != "-name" {
            return None;
        }
        patterns.push(super::name_pattern(words.next()?)?);
        match words.next()? {
            "-o" => {}
            "\\)" | "')'" | "\")\"" => return Some(patterns),
            _ => return None,
        }
    }
}

/// Whether `word` opens a group.
pub(super) fn opens_group(word: &str) -> bool {
    matches!(word, "\\(" | "'('" | "\"(\"")
}

/// The pattern of `grep -l WORD {} \;` (or `+`), read after `-exec`, when it
/// ends the arguments. Only `-l` and `-F` may come before the pattern.
pub(super) fn grep_list<'a>(words: &mut impl Iterator<Item = &'a str>) -> Option<String> {
    if words.next()? != "grep" {
        return None;
    }
    let mut listed = false;
    let pattern = loop {
        let word = words.next()?;
        match word.strip_prefix('-') {
            Some(flags) if !flags.is_empty() && flags.chars().all(|c| matches!(c, 'l' | 'F')) => {
                listed |= flags.contains('l');
            }
            Some(_) => return None,
            None => break unquoted(word),
        }
    };
    let literal = !pattern.is_empty()
        && pattern.len() <= 128
        && pattern
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_');
    let closed = words.next()? == "{}"
        && matches!(words.next()?, "\\;" | "';'" | "\";\"" | "+")
        && words.next().is_none();
    (listed && literal && closed).then(|| pattern.to_owned())
}

/// Whether the file at `path` holds `pattern`; `None` when it is not a
/// regular file or cannot be read in full within `MAX_FILE_BYTES` and the
/// budget `left`. The read opens without blocking and stops one byte past the
/// cap, so a file that grows, or a pipe swapped in after the walk, cannot
/// stall or flood it; the bytes actually read are charged to `left`.
pub(super) fn holds(path: &Path, pattern: &str, left: &Cell<u64>) -> Option<bool> {
    use std::io::Read;
    let file = crate::pretool::regular_file::open_regular(path).ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes).ok()?;
    let read = u64::try_from(bytes.len()).ok()?;
    if read > MAX_FILE_BYTES {
        return None;
    }
    left.set(left.get().checked_sub(read)?);
    let needle = pattern.as_bytes();
    Some(bytes.windows(needle.len()).any(|window| window == needle))
}
