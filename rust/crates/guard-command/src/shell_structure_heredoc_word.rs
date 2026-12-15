//! The rest of a heredoc delimiter word after its first part.
//!
//! Bash joins quoted and unquoted parts into one word, so `<<'EOF'foo` and
//! `<<EOF'foo'` both declare `EOFfoo`, and any quoted part makes the body
//! literal. Reading only the first part would close the heredoc at a line bash
//! keeps in its body, and read the lines after it as commands, or the reverse.

/// The parts of the delimiter word from `cursor` to its end: the text they
/// add, whether any part was quoted, and where the word ends. `None` for a
/// quote or escape the line never completes.
pub(super) fn word_tail(line: &[char], mut cursor: usize) -> Option<(String, bool, usize)> {
    let mut text = String::new();
    let mut quoted = false;
    while let Some(&character) = line.get(cursor) {
        match character {
            ' ' | '\t' | '\n' | ';' | '&' | '|' | '<' | '>' | '(' | ')' => break,
            // `$'…'` and `$"…"` translate their text, so the word is not known
            // here; leaving it undeclared keeps the body visible.
            '$' if matches!(line.get(cursor + 1), Some('\'' | '"')) => return None,
            // Bash keeps `EOF$(x)` or `EOF${x}` as the literal delimiter,
            // parentheses and all, where a scan for metacharacters would stop
            // at `EOF$` and mask past the real closing line. Those words stay
            // unread, as does a backquote.
            '$' if matches!(line.get(cursor + 1), Some('(' | '{')) => return None,
            '`' => return None,
            // A line continuation joins the next line into the word, which a
            // scan of this line cannot read: `<<'EOF'\` then `foo` declares
            // `EOFfoo`. Stopping at `EOF` would close the body early and hide
            // the commands bash runs after it, so the word stays unread and
            // every later body stays visible.
            '\\' if matches!(line.get(cursor + 1), None | Some('\n')) => return None,
            '\'' => {
                let close = cursor + 1 + line[cursor + 1..].iter().position(|ch| *ch == '\'')?;
                text.extend(&line[cursor + 1..close]);
                quoted = true;
                cursor = close + 1;
            }
            '"' => {
                cursor += 1;
                loop {
                    match line.get(cursor).copied()? {
                        '"' => break,
                        '\\' if matches!(line.get(cursor + 1), Some('"' | '\\' | '$' | '`')) => {
                            text.push(line[cursor + 1]);
                            cursor += 2;
                        }
                        other => {
                            text.push(other);
                            cursor += 1;
                        }
                    }
                }
                quoted = true;
                cursor += 1;
            }
            '\\' => {
                text.push(*line.get(cursor + 1)?);
                quoted = true;
                cursor += 2;
            }
            other => {
                text.push(other);
                cursor += 1;
            }
        }
    }
    Some((text, quoted, cursor))
}
