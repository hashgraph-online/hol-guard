//! A setting quoted in an inline code span, as in
//! `` `TOKEN: ${{ secrets.TOKEN }}` in a publish workflow `` or
//! `` `Answer: No.` ``, ends where the span closes. Prose after the closing
//! backticks is not part of its value, so the setting is judged on the span
//! alone.

/// The longest line a code span cut is tried on. Every match on a cut line
/// reads the line again, so a longer one keeps its plain judgment.
pub(crate) const MAX_CUT_LINE: usize = 4096;

/// Where the inline code span holding the match at `start` closes, as a byte
/// offset into `line`.
///
/// `value_from` is where the value starts, just after the separator. The cut
/// applies only when the span opened before the match, the span closes after
/// a non-empty value, and the closing backticks end a word: a value glued to
/// the closing backticks (`` `KEY=`abc `` or `` `KEY=x`abc ``) is still read
/// whole.
pub(crate) fn span_close(line: &str, start: usize, value_from: usize) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut open: Option<usize> = None;
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'`' {
            index += 1;
            continue;
        }
        let run_start = index;
        while index < bytes.len() && bytes[index] == b'`' {
            index += 1;
        }
        let run = index - run_start;
        if run_start < start {
            open = match open {
                Some(length) if length == run => None,
                Some(length) => Some(length),
                None => Some(run),
            };
            continue;
        }
        if run != open? {
            continue;
        }
        if run_start <= value_from || line[value_from..run_start].trim().is_empty() {
            return None;
        }
        // An operator after the span, as in `` `KEY=mock-` + "value" ``, joins
        // more onto the value, so the line is read whole.
        if crate::continuation::continues_as_expression(&line[index..]) {
            return None;
        }
        return match line[index..].chars().next() {
            None => Some(run_start),
            Some(next) if next.is_whitespace() || ".,;:)]!?".contains(next) => Some(run_start),
            Some(_) => None,
        };
    }
    None
}
