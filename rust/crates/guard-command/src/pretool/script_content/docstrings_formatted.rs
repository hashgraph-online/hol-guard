//! Formatted strings the comment-line scan in `docstrings` can follow.

use std::sync::LazyLock;

use regex::Regex;

/// A formatted or template string prefix (`f'`, `rf"`, `t'`). Since Python
/// 3.12 a replacement field may nest the string's own quotes and span lines,
/// which the line scan below cannot follow, so a source holding such a field
/// keeps every line (`formatted_out_of_step`).
static FORMATTED: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\b(?:[fFtT][rRbB]?|[rRbB][fFtT])['"]"#).unwrap());

/// Whether some formatted string in `code` may end somewhere other than where
/// the line scan ends it: a replacement field that spans a line, holds the
/// string's own quote, a comment or a backslash, or holds a string that does
/// not close on its line or that itself holds the outer quote or a backslash
/// (`f'{"it's"}'`, where the line scan would close the outer string at the
/// apostrophe); or a formatted string left open. A field holding
/// a one-line string in the other quote (`f'{x if y else " "}'`) stays in
/// step: the line scan reads the whole thing as one string, as Python does.
pub(super) fn formatted_out_of_step(code: &str) -> bool {
    let bytes = code.as_bytes();
    let triple_at = |index: usize, quote: u8| bytes.get(index..index + 3) == Some(&[quote; 3][..]);
    FORMATTED.find_iter(code).any(|found| {
        let quote = bytes[found.end() - 1];
        let triple = triple_at(found.end() - 1, quote);
        let mut index = found.end() + if triple { 2 } else { 0 };
        let mut depth = 0usize;
        loop {
            let Some(&byte) = bytes.get(index) else {
                return true;
            };
            if depth == 0 {
                match byte {
                    b'\\' => index += 1,
                    _ if byte == quote && (!triple || triple_at(index, quote)) => return false,
                    b'\n' | b'\r' if !triple => return true,
                    b'{' if bytes.get(index + 1) == Some(&b'{') => index += 1,
                    b'{' => depth = 1,
                    _ => {}
                }
            } else {
                match byte {
                    b'\n' | b'\r' | b'#' | b'\\' => return true,
                    _ if byte == quote => return true,
                    b'\'' | b'"' => {
                        if triple_at(index, byte) {
                            return true;
                        }
                        index += 1;
                        loop {
                            match bytes.get(index) {
                                None | Some(b'\n' | b'\r' | b'\\') => return true,
                                Some(&inner) if inner == quote => return true,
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
    })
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
        ] {
            assert!(read_any(&[code]), "{code}");
        }
    }
}
