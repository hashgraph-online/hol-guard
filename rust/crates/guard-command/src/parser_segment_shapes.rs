//! The redirect shapes, the single command group and the top-level group list
//! that segment splitting reads out of a command's own text.

use super::*;

pub(crate) fn is_stderr_to_stdout_redirect(
    chars: &[char],
    index: usize,
    preserve_backslash: bool,
) -> bool {
    let start = match chars.get(index) {
        Some('&') => index.checked_sub(2),
        Some('>') => index.checked_sub(1),
        _ => None,
    };
    let Some(start) = start else {
        return false;
    };
    let Some(redirect) = chars.get(start..start.saturating_add(4)) else {
        return false;
    };
    redirect == ['2', '>', '&', '1']
        && starts_at_shell_token_boundary(chars, start, preserve_backslash)
        && chars.get(start + 4).is_none_or(|value| {
            is_shell_token_whitespace(*value) || matches!(*value, '|' | '&' | ';')
        })
}

pub(crate) fn is_stderr_to_null_redirect(
    chars: &[char],
    start: usize,
    preserve_backslash: bool,
) -> bool {
    // Only a fixed stderr sink known to be inert is dropped; arbitrary paths
    // and descriptors must still pass through the unsupported-redirection
    // guard.
    stderr_null_sink_is_inert()
        && chars.get(start..start.saturating_add(11))
            == Some(&['2', '>', '/', 'd', 'e', 'v', '/', 'n', 'u', 'l', 'l'])
        && starts_at_shell_token_boundary(chars, start, preserve_backslash)
        && chars.get(start + 11).is_none_or(|value| {
            is_shell_token_whitespace(*value) || matches!(*value, '|' | '&' | ';')
        })
}

/// Where an inert redirect to the null device starting at `start` ends, or
/// `None` when the text there is not one.
///
/// The shapes read are `>`, `>>`, `1>`, `2>` and `&>` (and their appending
/// spellings) followed by `/dev/null`, with the blanks the shell allows
/// between the operator and its target. Every one of them sends the stream to
/// the null device and nowhere else, so none writes a file and none is an
/// operand the decision needs: `git status > /dev/null` runs the same read
/// `git status` does. Arbitrary paths and descriptors still reach the
/// unsupported-redirection guard.
pub(crate) fn null_sink_redirect_end(
    chars: &[char],
    start: usize,
    preserve_backslash: bool,
) -> Option<usize> {
    const SINK: [char; 9] = ['/', 'd', 'e', 'v', '/', 'n', 'u', 'l', 'l'];
    if !stderr_null_sink_is_inert()
        || !starts_at_shell_token_boundary(chars, start, preserve_backslash)
    {
        return None;
    }
    let mut index = start;
    // The stream being redirected: stdout when the operator stands alone, the
    // descriptor it names, or both streams for `&`.
    if matches!(chars.get(index), Some('1' | '2' | '&')) {
        index += 1;
    }
    if chars.get(index) != Some(&'>') {
        return None;
    }
    index += 1;
    // Appending to the null device still writes nothing.
    if chars.get(index) == Some(&'>') {
        index += 1;
    }
    while matches!(chars.get(index), Some(' ' | '\t')) {
        index += 1;
    }
    if chars.get(index..index.saturating_add(SINK.len())) != Some(&SINK[..]) {
        return None;
    }
    let end = index + SINK.len();
    chars
        .get(end)
        .is_none_or(|value| is_shell_token_whitespace(*value) || matches!(*value, '|' | '&' | ';'))
        .then_some(end)
}

/// Whether the `>` at `index` belongs to a redirect to the null device. The
/// operator may carry a descriptor (`2>`), both streams (`&>`) or a second
/// `>`, so the token can start up to two characters before it.
pub(crate) fn null_sink_redirect_at(
    chars: &[char],
    index: usize,
    preserve_backslash: bool,
) -> bool {
    (0..=2).any(|back| {
        index
            .checked_sub(back)
            .and_then(|start| null_sink_redirect_end(chars, start, preserve_backslash))
            .is_some_and(|end| end > index)
    })
}

/// `/dev/null` is the null device on Unix. On Windows, Git Bash (the shell
/// harnesses run POSIX commands in) maps it to the null device too, while
/// PowerShell and cmd open `\dev\null` on the shell's current drive. That
/// open fails without writing anything while the drive has no `\dev`. The
/// shell may have changed drive since Guard started, or earlier in the same
/// command, so the sink is inert only while no drive letter has a `\dev`.
pub(crate) fn stderr_null_sink_is_inert() -> bool {
    cfg!(unix)
        || (cfg!(windows)
            && (b'A'..=b'Z').all(|drive| {
                std::fs::symlink_metadata(format!("{}:\\dev", drive as char)).is_err_and(|error| {
                    // Not found, no such drive, or no media in the drive.
                    error.kind() == std::io::ErrorKind::NotFound
                        || matches!(error.raw_os_error(), Some(15 | 21))
                })
            }))
}

/// The span inside a command that is nothing but one group: a `( list )`
/// subshell or a `{ list; }` brace group, with no second bracket of its own
/// kind anywhere in the text.
///
/// Requiring the group to be the whole command, and to be the only one, is
/// what makes stripping it sound. A bracket left over would mean a nesting,
/// an expansion such as `$(` or `${`, or a glob this pass has not read, and a
/// redirect, a pipe or a background `&` after the closing bracket would leave
/// text outside the group that the list inside it does not account for.
///
/// A subshell runs its list in a child, so the directory, environment and
/// options it sets do not outlive it; reading the list as though they did can
/// only widen what the command is taken to own, never narrow it.
pub(super) fn sole_command_group(chars: &[char]) -> Option<std::ops::Range<usize>> {
    let open = chars.iter().position(|value| !value.is_whitespace())?;
    let close = chars.iter().rposition(|value| !value.is_whitespace())?;
    let (opener, closer) = match (chars[open], chars[close]) {
        ('(', ')') => ('(', ')'),
        ('{', '}') => ('{', '}'),
        _ => return None,
    };
    if close <= open + 1 {
        return None;
    }
    let brackets = chars
        .iter()
        .filter(|value| **value == opener || **value == closer)
        .count();
    if brackets != 2 {
        return None;
    }
    // `{` is a word unless whitespace separates it from the list, so `{ls; }`
    // runs a program named `{ls`. The list itself has to be terminated, which
    // is what keeps `}` a bracket rather than the list's last word.
    if opener == '{'
        && !(is_shell_token_whitespace(chars[open + 1]) && list_is_closed(chars, open, close))
    {
        return None;
    }
    Some(open + 1..close)
}

/// Whether the list of a brace group running from `open` to `close` ends with
/// a terminator of its own. A `;` or a `&` ends a list, and so does the
/// newline that ends a line, which is why `{ cat one.txt` and `}` on two
/// lines is the same group as `{ cat one.txt; }`. Only spaces and tabs may
/// follow that terminator, because a newline the list does not reach would be
/// the separator of a list this check never saw.
fn list_is_closed(chars: &[char], open: usize, close: usize) -> bool {
    chars[open + 1..close]
        .iter()
        .rposition(|value| !matches!(*value, ' ' | '\t' | '\r'))
        .is_some_and(|last| matches!(chars[open + 1 + last], ';' | '&' | '\n'))
}

/// The command with the parentheses of every top-level subshell group replaced
/// by spaces, or `None` unless every unquoted parenthesis in the text belongs
/// to such a group.
///
/// A subshell group that starts a list element and ends one runs its list in a
/// child shell. Reading the list in place of the group therefore keeps every
/// command the group can run, and the directory, environment and options the
/// child sets are the only thing the reading adds to the commands after it.
/// That can only widen what the command is taken to own, never narrow it,
/// which is the same argument [`sole_command_group`] rests on. The effective
/// directory each command runs in is read from the command's own text by the
/// shell execution context, which tracks the group brackets itself, so
/// blanking them here does not move a command into a directory it never ran
/// in.
///
/// Everything this pass does not fully read returns `None`, which leaves the
/// splitter's own error to describe the text: a nested group, a parenthesis in
/// an assignment or a `case` pattern, an expansion, or a group with a redirect
/// or a background `&` after it.
pub(super) fn blank_top_level_groups(chars: &[char]) -> Option<Vec<char>> {
    let mut blanked = chars.to_vec();
    let mut index = 0usize;
    let mut last_significant: Option<usize> = None;
    let mut found = false;
    while index < chars.len() {
        match chars[index] {
            '\\' => {
                index += 2;
                continue;
            }
            '\'' | '"' => {
                index = quoted_word_end(chars, index)? + 1;
                last_significant = Some(index - 1);
                continue;
            }
            // A descriptor sink opens no file and stays on the command it
            // follows once the brackets are blanked, so it reads as written.
            '>' if inert_sink_end(chars, index).is_some() => {
                let end = inert_sink_end(chars, index)?;
                last_significant = Some(end);
                index = end + 1;
                continue;
            }
            // An expansion, a redirect or a substitution owns the bracket
            // beside it, so this pass reads none of them.
            '`' | '<' | '>' | '$' => return None,
            '(' => {
                if !opens_a_list_element(chars, last_significant) {
                    return None;
                }
                let close = group_close(chars, index)?;
                let sinks_end = list_element_end(chars, close)?;
                blanked[index] = ' ';
                blank_close_and_sinks(&mut blanked, close, sinks_end);
                found = true;
                // `group_close` read the list inside the group already, so
                // the scan carries on after the bracket it closed. The
                // bracket is what the scan last saw, and `list_element_end`
                // has already required the next element's operator to follow
                // it, so that operator is what a later group reads.
                last_significant = Some(close);
                index = close + 1;
                continue;
            }
            ')' => return None,
            '{' => {
                let Some(close) = brace_group_close(chars, index, last_significant) else {
                    if !chars[index].is_whitespace() {
                        last_significant = Some(index);
                    }
                    index += 1;
                    continue;
                };
                let terminator = brace_list_terminator(chars, index, close)?;
                let sinks_end = list_element_end(chars, close)?;
                blanked[index] = ' ';
                blanked[terminator] = ' ';
                blank_close_and_sinks(&mut blanked, close, sinks_end);
                found = true;
                last_significant = Some(close);
                index = close + 1;
                continue;
            }
            value => {
                if !value.is_whitespace() || value == '\n' {
                    last_significant = Some(index);
                }
            }
        }
        index += 1;
    }
    found.then_some(blanked)
}

/// Whether a group opening after the last significant character starts a list
/// element. A list element starts the command or follows the operator that
/// ended the one before it. A single `|` is not one of those, and neither is
/// `|&`: the group is then an element of a pipeline, and the list inside it
/// would feed the next stage on its own once the brackets were gone.
fn opens_a_list_element(chars: &[char], last_significant: Option<usize>) -> bool {
    let Some(last) = last_significant else {
        return true;
    };
    match chars[last] {
        ';' | '\n' => true,
        // `|&` is a pipe that merges stderr, not a background `&` or `&&`.
        '&' => last
            .checked_sub(1)
            .is_none_or(|before| chars[before] != '|'),
        '|' => last
            .checked_sub(1)
            .is_some_and(|before| chars[before] == '|'),
        _ => false,
    }
}

/// Whether the group closing at `close` ends a list element: nothing follows
/// it, or the operator that starts the next element does. A single `|` or `&`
/// after the group keeps the child shell the blanked text loses, so the list
/// inside would pipe or background only its own last command.
///
/// Descriptor sinks may sit between the group and that operator, as in
/// `(cat package.json; node -v) 2>&1 && ls`. A sink that opens no file
/// (`2>&1`, `>&2`, `>/dev/null`) only moves where the group's output goes, so
/// it changes nothing the list inside can run. Any other redirect still ends
/// the reading here.
///
/// Returns the index just past the last sink, or `close + 1` when there is
/// none, so the caller can blank the sinks with the bracket.
fn list_element_end(chars: &[char], close: usize) -> Option<usize> {
    let mut index = close + 1;
    let mut sinks_end = close + 1;
    loop {
        while chars
            .get(index)
            .is_some_and(|value| matches!(*value, ' ' | '\t'))
        {
            index += 1;
        }
        let mut operator = index;
        while chars.get(operator).is_some_and(char::is_ascii_digit) {
            operator += 1;
        }
        if chars.get(operator) != Some(&'>') {
            break;
        }
        let end = inert_sink_end(chars, operator)?;
        index = end + 1;
        sinks_end = index;
    }
    let ends = match chars.get(index) {
        None => true,
        Some(';' | '\n') => true,
        Some(value @ ('&' | '|')) => chars.get(index + 1) == Some(value),
        Some(_) => false,
    };
    ends.then_some(sinks_end)
}

/// Blanks the bracket that closed a group and the descriptor sinks after it.
///
/// Every segment's text is read back from the command as written, by offset.
/// A sink left in place would stretch the last segment of the group over the
/// blanked bracket, so `(cat package.json; ls) 2>&1` would read its last
/// command as `ls) 2>&1`. The sinks open no file, so the commands the list
/// can run are the same without them.
fn blank_close_and_sinks(blanked: &mut [char], close: usize, sinks_end: usize) {
    for value in &mut blanked[close..sinks_end] {
        *value = ' ';
    }
}

/// The index of the `)` that closes the group opened at `open`, or `None` when
/// the group holds a bracket of its own or never closes.
fn group_close(chars: &[char], open: usize) -> Option<usize> {
    let mut index = open + 1;
    while index < chars.len() {
        match chars[index] {
            '\\' => index += 1,
            '\'' | '"' => index = quoted_word_end(chars, index)?,
            '>' if inert_sink_end(chars, index).is_some() => index = inert_sink_end(chars, index)?,
            '`' | '<' | '>' | '$' | '(' => return None,
            ')' => return Some(index),
            _ => {}
        }
        index += 1;
    }
    None
}

/// The index of the `}` closing the brace group opened at `open`, or `None`
/// unless the text there is a brace group this pass reads. `{` is a word
/// unless whitespace separates it from the list, so `{ls; }` runs a program
/// named `{ls` and `a{1,2}.txt` is one word: neither opens a group. A group
/// holding a bracket of its own, an expansion, a redirect or a substitution is
/// left to the splitter's own error, and so is one that never closes.
fn brace_group_close(
    chars: &[char],
    open: usize,
    last_significant: Option<usize>,
) -> Option<usize> {
    if !opens_a_list_element(chars, last_significant) {
        return None;
    }
    if !is_shell_token_whitespace(*chars.get(open + 1)?) {
        return None;
    }
    let mut index = open + 2;
    while index < chars.len() {
        match chars[index] {
            '\\' => index += 1,
            '\'' | '"' => index = quoted_word_end(chars, index)?,
            '>' if inert_sink_end(chars, index).is_some() => index = inert_sink_end(chars, index)?,
            '`' | '<' | '>' | '$' | '(' | ')' | '{' => return None,
            '}' => return Some(index),
            _ => {}
        }
        index += 1;
    }
    None
}

/// The index of the `;` that ends the list of the brace group running from
/// `open` to `close`. A brace group runs its list in the current shell, so the
/// list it holds is what the text after the group already builds on, and
/// blanking the brackets leaves every command pointing at the text it came
/// from. The terminator goes with them, because `{ ls; } && pwd` blanked
/// without it would leave a `;` where the `&&` belongs.
///
/// Only `;` is read. A list a newline ends would leave that newline between
/// the list and the operator after the group, and a list `&` ends backgrounds
/// its last command rather than the group, which is the child the blanked
/// text no longer has.
fn brace_list_terminator(chars: &[char], open: usize, close: usize) -> Option<usize> {
    let last = chars[open + 1..close]
        .iter()
        .rposition(|value| !matches!(*value, ' ' | '\t' | '\r'))?;
    let terminator = open + 1 + last;
    (chars[terminator] == ';').then_some(terminator)
}

/// The index of the last character of an inert descriptor sink whose `>` is
/// at `at`: `>/dev/null`, `>>/dev/null` or a descriptor copy such as `>&1` or
/// `>&-`, with any descriptor number or `&` before the `>` already read as an
/// ordinary character. Such a sink opens no file and feeds no input, so the
/// command it belongs to runs the same programs with or without the brackets
/// around it. Any other target is `None`.
fn inert_sink_end(chars: &[char], at: usize) -> Option<usize> {
    let mut index = at + 1;
    if chars.get(index) == Some(&'>') {
        index += 1;
    }
    // Only a metacharacter or the end of the line ends the target word. A
    // closing brace does not: bash reads `>&1}` as a redirect to a file named
    // `1}`, which writes.
    let boundary = |position: usize| {
        chars
            .get(position)
            .is_none_or(|value| value.is_whitespace() || matches!(*value, ';' | '&' | '|' | ')'))
    };
    if chars.get(index) == Some(&'&') && index == at + 1 {
        let start = index + 1;
        let mut end = start;
        while chars.get(end).is_some_and(char::is_ascii_digit) {
            end += 1;
        }
        if end == start && chars.get(start) == Some(&'-') {
            end += 1;
        }
        return (end > start && boundary(end)).then(|| end - 1);
    }
    while chars
        .get(index)
        .is_some_and(|value| matches!(*value, ' ' | '\t'))
    {
        index += 1;
    }
    // On Windows a drive with a `\dev` directory makes PowerShell and cmd open
    // `\dev\null` as a file, so the null device is inert only where the
    // ordinary redirect path also treats it as inert.
    if !stderr_null_sink_is_inert() {
        return None;
    }
    let target: Vec<char> = "/dev/null".chars().collect();
    let end = index + target.len();
    (chars.get(index..end) == Some(target.as_slice()) && boundary(end)).then(|| end - 1)
}

/// The index of the quote that closes the word opened at `open`.
fn quoted_word_end(chars: &[char], open: usize) -> Option<usize> {
    let quote = chars[open];
    let mut index = open + 1;
    while index < chars.len() {
        if quote == '"' && chars[index] == '\\' {
            index += 2;
            continue;
        }
        if chars[index] == quote {
            return Some(index);
        }
        index += 1;
    }
    None
}

/// A list of top-level groups the splitter can blank, rather than one group
/// that is the whole command. The decision reads that list.
#[cfg(unix)]
pub(crate) fn command_has_top_level_group_list(command: &str) -> bool {
    blanked_top_level_group_list(command).is_some()
}

/// The command list a top-level list of groups runs: the same text with each
/// group's brackets blanked. Every command the groups can run is still named,
/// so reading the list screens each of them on its own merits rather than
/// waving the wrapper through. Blanking returns `None` on an unquoted `$`, a
/// backtick, a redirect, a process substitution or a nested bracket, so a
/// group whose contents cannot be represented this way has no list.
///
/// It is a reading, not the bytes a sink runs: a directory change inside one
/// group does not move the next element, which the blanked text no longer
/// says. A plan built from it must therefore grant nothing outside the
/// workspace.
#[cfg(unix)]
pub(crate) fn blanked_top_level_group_list(command: &str) -> Option<String> {
    let chars: Vec<char> = command.chars().collect();
    if sole_command_group(&chars).is_some() {
        return None;
    }
    Some(blank_top_level_groups(&chars)?.into_iter().collect())
}
