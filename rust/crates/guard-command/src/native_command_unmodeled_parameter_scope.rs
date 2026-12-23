//! Where a binding the text writes stops being visible to later commands.
//!
//! A name bound inside `( … )` or `$( … )` is gone once the group closes. A
//! command that is one part of a pipeline, or that runs in the background
//! with `&`, may run in a subshell too: `printf x | read f` leaves `f` unset
//! in Bash, so its binding counts only inside that part. A `case` pattern's
//! `)` closes no group, and `while`, `for`, `if`, `case` and `{ … }` run in
//! the current shell, so a binding inside them persists. A substitution in a
//! `case` subject or pattern is a subshell all the same, and `&` sends the
//! whole `&&`/`||` list before it to the background, not only its last part.

/// The spans that end a binding written inside them.
pub(super) struct Scopes {
    spans: Vec<(usize, usize)>,
}

impl Scopes {
    /// Where the innermost span holding `at` ends, or `usize::MAX` when `at`
    /// is in no subshell, pipeline part or background command.
    pub(super) fn end(&self, at: usize) -> usize {
        self.spans
            .iter()
            .filter(|&&(start, end)| start <= at && at < end)
            .map(|&(_, end)| end)
            .min()
            .unwrap_or(usize::MAX)
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Case {
    /// Between `case` and `in`.
    Head,
    /// Where a pattern list is read, up to its `)`.
    Pattern,
    /// A pattern's commands, up to `;;`, `;&` or `;;&`.
    Body,
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Paren,
    Keyword,
    Case(Case),
}

struct Frame {
    kind: Kind,
    open: usize,
    /// Where the current pipeline part starts.
    start: usize,
    /// Where the current `&&`/`||` list starts.
    list: usize,
    piped: bool,
}

/// The scopes of `text`, which has every quoted span and comment masked, or
/// `None` when a group or compound command does not close where it should.
pub(super) fn scopes(text: &str) -> Option<Scopes> {
    let bytes = text.as_bytes();
    let mut spans = Vec::new();
    let mut frames = vec![Frame {
        kind: Kind::Keyword,
        open: 0,
        start: 0,
        list: 0,
        piped: false,
    }];
    let mut index = 0;
    while index < bytes.len() {
        let depth = frames.len();
        let frame = frames.last_mut()?;
        let value = bytes[index];
        let next = bytes.get(index + 1).copied();
        let previous = index.checked_sub(1).map(|at| bytes[at]);
        // `$(`, `<(` and `>(` open a subshell wherever they stand.
        let substitution = value == b'(' && matches!(previous, Some(b'$' | b'<' | b'>'));
        if let Kind::Case(state) = frame.kind {
            if state != Case::Body && !substitution {
                if state == Case::Pattern && value == b')' {
                    frame.kind = Kind::Case(Case::Body);
                    frame.start = index + 1;
                    frame.list = index + 1;
                    frame.piped = false;
                } else if let Some(word) = word_at(text, index) {
                    match (state, word) {
                        (Case::Head, "in") => frame.kind = Kind::Case(Case::Pattern),
                        (Case::Pattern, "esac") => {
                            frames.pop();
                        }
                        _ => {}
                    }
                    index += word.len();
                    continue;
                }
                index += 1;
                continue;
            }
            if value == b';' && matches!(next, Some(b';' | b'&')) {
                close_part(frame, index, &mut spans);
                frame.kind = Kind::Case(Case::Pattern);
                frame.list = index;
                index += if bytes.get(index + 2) == Some(&b'&') {
                    3
                } else {
                    2
                };
                continue;
            }
        }
        match value {
            b'(' => frames.push(Frame {
                kind: Kind::Paren,
                open: index,
                start: index + 1,
                list: index + 1,
                piped: false,
            }),
            b')' => {
                if frame.kind != Kind::Paren {
                    return None;
                }
                close_part(frame, index, &mut spans);
                spans.push((frame.open + 1, index));
                frames.pop();
            }
            // `>|` writes over a file; it is no pipe.
            b'|' if previous == Some(b'>') => {}
            b'|' if next == Some(b'|') => {
                close_part(frame, index, &mut spans);
                frame.start = index + 2;
                index += 2;
                continue;
            }
            b'|' => {
                spans.push((frame.start, index));
                frame.piped = true;
                let width = if next == Some(b'&') { 2 } else { 1 };
                frame.start = index + width;
                index += width;
                continue;
            }
            b'&' if next == Some(b'&') => {
                close_part(frame, index, &mut spans);
                frame.start = index + 2;
                index += 2;
                continue;
            }
            // `2>&1`, `<&0` and `&>` are redirects; a lone `&` backgrounds
            // the command before it in a subshell.
            b'&' if !matches!(previous, Some(b'>' | b'<')) && next != Some(b'>') => {
                close_part(frame, index, &mut spans);
                spans.push((frame.list, index));
                frame.start = index + 1;
                frame.list = index + 1;
            }
            b';' | b'\n' => {
                close_part(frame, index, &mut spans);
                frame.start = index + 1;
                frame.list = index + 1;
            }
            _ => {
                if let Some(word) = word_at(text, index) {
                    if super::command_position(text, index) {
                        match word {
                            "if" | "while" | "until" | "for" | "select" | "{" => {
                                frames.push(Frame {
                                    kind: Kind::Keyword,
                                    open: index,
                                    start: index + word.len(),
                                    list: index + word.len(),
                                    piped: false,
                                });
                            }
                            "case" => frames.push(Frame {
                                kind: Kind::Case(Case::Head),
                                open: index,
                                start: index + word.len(),
                                list: index + word.len(),
                                piped: false,
                            }),
                            "do" | "then" | "else" | "elif" => {
                                close_part(frame, index, &mut spans);
                                frame.start = index + word.len();
                                frame.list = index + word.len();
                            }
                            "done" | "fi" | "}" | "esac" => {
                                let closes = match word {
                                    "esac" => matches!(frame.kind, Kind::Case(_)),
                                    _ => frame.kind == Kind::Keyword && depth > 1,
                                };
                                if !closes {
                                    return None;
                                }
                                close_part(frame, index, &mut spans);
                                frames.pop();
                            }
                            _ => {}
                        }
                    }
                    index += word.len();
                    continue;
                }
            }
        }
        index += 1;
    }
    let last = frames.pop()?;
    if !frames.is_empty() {
        return None;
    }
    if last.piped {
        spans.push((last.start, bytes.len()));
    }
    Some(Scopes { spans })
}

/// Ends the current pipeline part at `end`; the last part of a pipeline is
/// a subshell's too.
fn close_part(frame: &mut Frame, end: usize, spans: &mut Vec<(usize, usize)>) {
    if std::mem::take(&mut frame.piped) {
        spans.push((frame.start, end));
    }
}

/// The word starting at `index`, when a word starts there: letters, digits
/// and `_`, or a lone `{` or `}`. A redirect may follow it, as in `done<"$f"`.
fn word_at(text: &str, index: usize) -> Option<&str> {
    let bytes = text.as_bytes();
    let before = |value: u8| b" \t\n;&|()".contains(&value);
    let after = |value: u8| before(value) || matches!(value, b'<' | b'>');
    if index > 0 && !before(bytes[index - 1]) {
        return None;
    }
    let first = *bytes.get(index)?;
    let end = if matches!(first, b'{' | b'}') {
        index + 1
    } else if first.is_ascii_alphabetic() || first == b'_' {
        bytes[index..]
            .iter()
            .position(|&value| value != b'_' && !value.is_ascii_alphanumeric())
            .map_or(bytes.len(), |offset| index + offset)
    } else {
        return None;
    };
    bytes
        .get(end)
        .is_none_or(|&value| after(value))
        .then(|| &text[index..end])
}
