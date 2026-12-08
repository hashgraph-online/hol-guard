//! Formatted strings the comment-line scan in `docstrings` can follow.

/// Whether some formatted or template string in `code` (`f'`, `rf"`, `t'`)
/// may end somewhere other than where the line scan ends it. Since Python
/// 3.12 a replacement field may nest the string's own quotes and span lines,
/// which the line scan cannot follow, so a source holding such a field keeps
/// every line: a field that spans a line, holds the string's own quote, a
/// comment or a backslash, or holds a string that does not close on its line
/// or that itself holds the outer quote or a backslash (`f'{"it's"}'`, where
/// the line scan would close the outer string at the apostrophe); or a string
/// left open. A field holding a one-line string in the other quote
/// (`f'{x if y else " "}'`) stays in step: the line scan reads the whole
/// thing as one string, as Python does.
///
/// The source is walked as Python tokenizes it, skipping comments and the
/// text of every string, so a letter that ends one string and sits before the
/// next quote (`('T', 'P')`) or follows a backslash (`"\t"`) is not read as
/// a prefix. Only a word made of string prefix letters alone, directly before
/// a quote, opens a formatted string.
pub(super) fn formatted_out_of_step(code: &str) -> bool {
    let bytes = code.as_bytes();
    let mut index = 0;
    while let Some(&byte) = bytes.get(index) {
        match byte {
            b'#' => {
                while bytes
                    .get(index)
                    .is_some_and(|&byte| !matches!(byte, b'\n' | b'\r'))
                {
                    index += 1;
                }
            }
            b'\'' | b'"' => {
                let end = if formatted_prefix(&bytes[..index]) {
                    formatted_end(bytes, index)
                } else {
                    plain_end(bytes, index)
                };
                match end {
                    Some(end) => index = end,
                    None => return true,
                }
            }
            _ => index += 1,
        }
    }
    false
}

/// Whether the word just before a quote, at the end of `before`, is a string
/// prefix that makes the string formatted or a template. A longer word is a
/// name (`if`, `print`) and the string after it is plain, as Python reads it.
fn formatted_prefix(before: &[u8]) -> bool {
    let word = before
        .iter()
        .rev()
        .take_while(|&&byte| byte == b'_' || byte.is_ascii_alphanumeric() || !byte.is_ascii())
        .count();
    let word = &before[before.len() - word..];
    word.len() <= 2
        && word.iter().all(|byte| b"rRbBuUfFtT".contains(byte))
        && word.iter().any(|byte| b"fFtT".contains(byte))
}

fn triple_at(bytes: &[u8], index: usize, quote: u8) -> bool {
    bytes.get(index..index + 3) == Some(&[quote; 3][..])
}

/// The index just past a plain string opened at `start`, or `None` when it
/// does not close. A backslash keeps the next character, a line end included,
/// from ending the string, raw or not.
fn plain_end(bytes: &[u8], start: usize) -> Option<usize> {
    let quote = bytes[start];
    let triple = triple_at(bytes, start, quote);
    let mut index = start + if triple { 3 } else { 1 };
    loop {
        match *bytes.get(index)? {
            b'\\' if bytes.get(index + 1..index + 3) == Some(&b"\r\n"[..]) => index += 3,
            b'\\' => index += 2,
            byte if byte == quote && triple && triple_at(bytes, index, quote) => {
                return Some(index + 3)
            }
            byte if byte == quote && !triple => return Some(index + 1),
            b'\n' | b'\r' if !triple => return None,
            _ => index += 1,
        }
    }
}

/// The index just past a formatted string opened at `start`, or `None` when
/// the line scan may end it elsewhere (`formatted_out_of_step`).
fn formatted_end(bytes: &[u8], start: usize) -> Option<usize> {
    let quote = bytes[start];
    let triple = triple_at(bytes, start, quote);
    let mut index = start + if triple { 3 } else { 1 };
    let mut depth = 0usize;
    loop {
        let byte = *bytes.get(index)?;
        if depth == 0 {
            match byte {
                b'\\' => index += 1,
                _ if byte == quote && !triple => return Some(index + 1),
                _ if byte == quote && triple_at(bytes, index, quote) => return Some(index + 3),
                b'\n' | b'\r' if !triple => return None,
                b'{' if bytes.get(index + 1) == Some(&b'{') => index += 1,
                b'{' => depth = 1,
                _ => {}
            }
        } else {
            match byte {
                b'\n' | b'\r' | b'#' | b'\\' => return None,
                _ if byte == quote => return None,
                b'\'' | b'"' => {
                    if triple_at(bytes, index, byte) {
                        return None;
                    }
                    index += 1;
                    loop {
                        match bytes.get(index) {
                            None | Some(b'\n' | b'\r' | b'\\') => return None,
                            Some(&inner) if inner == quote => return None,
                            Some(&inner) if inner == byte => break,
                            Some(_) => {}
                        }
                        index += 1;
                    }
                }
                b'{' => depth += 1,
                b'}' => depth -= 1,
                _ => {}
            }
        }
        index += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::super::read_any;

    #[test]
    fn simple_formatted_strings_keep_comment_lines_out() {
        // One-line fields, including ones holding the other quote, leave the
        // line scan in step, so a comment that names a reader is still prose.
        for code in [
            "def g(a):\n    return f'{a} x'\n# doctest just struggles with it\n",
            "s = f'{d if o else \" \"}{c} {i[-1]}'\n# use getattr here\n",
            "s = f\"{{literal}} {x!r:>{w}}\"\n# __doc__ is fine in prose\n",
            "s = f'''\n{a}\n'''\n# __dict__ in a comment\n",
            // Letters that end one string or follow a backslash are not
            // prefixes, a name before a quote is not one either, and a
            // comment's apostrophe opens nothing.
            "UNITS = ('B', 'T', 'P', 'F')\n# doctest just struggles with it\n",
            "q = (\" \" in a) or (\"\\t\" in a) or (\"\\f\" in a)\n# use getattr here\n",
            "# it's a note\nx = 1\n# __doc__ in prose\n",
            "if'x' in s: pass\n# __doc__ in prose\n",
        ] {
            assert!(!read_any(&[code]), "{code}");
        }
        // Fields the line scan cannot follow keep every line, as before.
        for code in [
            "s = f'{d['k']}'\n# __doc__\n",
            "s = f'{\n  a\n}'\n# __doc__\n",
            "s = f'{a # c\n}'\n# __doc__\n",
            "s = f'{\"\"\"x\"\"\"}'\n# __doc__\n",
            "s = f'{\"open}'\n# __doc__\n",
            "s = f'{\"it's\"}'\nexec(\"\"\"\n#print(open.__doc__)\n\"\"\".replace(\"#\", \"\"))\n",
            "s = f'{d[\"a'b\"]}'\n# __doc__\n",
            "s = f'{\"a\\\\\"b\"}'\n# __doc__\n",
            "s = f'{a \\\n}'\n# __doc__\n",
            "s = f'open\n# __doc__\n",
            "s = f'''{a}\n# {f.__doc__}\n'''\n",
            // A real prefix is still found after a comment's apostrophe or
            // right after another string, and an unclosed string keeps
            // every line too.
            "# it's a note\ns = f'{d['k']}'\n# __doc__\n",
            "s = 'a'f'{d['k']}'\n# __doc__\n",
            "s = rb'x' Rf'{d['k']}'\n# __doc__\n",
            "s = 'open\n# __doc__\n",
        ] {
            assert!(read_any(&[code]), "{code}");
        }
    }
}
