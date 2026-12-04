//! Escaped characters a Windows command reads the way Git Bash does.
//!
//! On Windows the command reader keeps an unquoted backslash literal, so a Git
//! Bash line can name `C:\Users\dev` without escaping every separator. Git Bash
//! itself still reads `\[` and `\(` as escapes, and agents write them that way:
//! `ls app/items/\[slug\]` names a route folder and
//! `find src \( -name '*.ts' -o -name '*.tsx' \)` groups two tests. Read
//! literally, the first became a glob and the second a subshell running
//! `-name`, and the command was held for review on Windows while macOS and
//! Linux allowed it.
//!
//! The agent may hand the same text to PowerShell or cmd instead, where `\` is
//! never an escape. Each shape below is read as an escape only where those
//! shells run the same programs as Git Bash, or none at all. cmd reads `[`, `]`,
//! `(` and `)` in an argument as plain text, so the cases turn on PowerShell:
//!
//! - `\[NAME\]` as a whole path component after a folder, as in
//!   `app/items/\[slug\]`. Every PowerShell file cmdlet refuses `[NAME` as a
//!   malformed wildcard, and a native program receives `app/items/[NAME/]`,
//!   which stays inside `app/items` just as the Git Bash path does. A prefix
//!   such as `.env\[x\]` keeps the literal reading: there the backslash would
//!   turn the prefix into a folder the Git Bash reading never enters. So does a
//!   component at the start of a word, which PowerShell reads from the root of
//!   the drive.
//! - `\(NAME\)` as a whole path component after a folder, as in
//!   `app/\(marketing\)/page.tsx`, a route group. PowerShell reads `(NAME\)`
//!   inside a word as a subexpression and runs a command named `NAME\`, which
//!   ends in a separator and so names a folder, never a program. The command is
//!   not found and PowerShell runs nothing on the line. cmd passes
//!   `app\(NAME\)\page.tsx` to the program, whose folders `(NAME` and `)` stay
//!   inside `app`, just as the Git Bash path does. The same folder and name
//!   rules as the bracket shape apply, and a route group may follow a bracket
//!   folder or another group.
//! - `\( -test … \)` as words of their own. PowerShell runs the group as a
//!   command named by its first word, and a word that starts with `-` or `!`
//!   names no program PowerShell can find; it does not run files from the
//!   current folder either. The group holds no `$`, backtick, brace, operator,
//!   comment or further backslash, so nothing inside it starts another command.

/// How far back a scan looks for the start of a shape. Real route folders and
/// `find` groups are far shorter; a longer run keeps the literal reading.
const SCAN_LIMIT: usize = 4096;

/// Whether the unquoted `\` at `backslash` starts or ends one of the shapes
/// above, so that Git Bash and PowerShell agree it escapes the next character.
pub(crate) fn escapes_word_character(chars: &[char], backslash: usize) -> bool {
    match chars.get(backslash + 1) {
        Some('[' | ']') => escaped_component(chars, backslash, bracket_end),
        Some('(') => {
            test_group_close(chars, backslash).is_some()
                || escaped_component(chars, backslash, route_group_end)
        }
        Some(')') => {
            test_group_open(chars, backslash).is_some()
                || escaped_component(chars, backslash, route_group_end)
        }
        _ => false,
    }
}

fn name_character(value: char) -> bool {
    value.is_ascii_alphanumeric() || matches!(value, '.' | '_' | '-')
}

fn escaped(chars: &[char], index: usize, value: char) -> bool {
    chars.get(index) == Some(&'\\') && chars.get(index + 1) == Some(&value)
}

/// A path component that `end` reads from its start (`\[NAME\]`,
/// `\[\[NAME\]\]` or `\(NAME\)`), with `backslash` one of its escapes.
fn escaped_component(
    chars: &[char],
    backslash: usize,
    end: fn(&[char], usize) -> Option<usize>,
) -> bool {
    let mut start = backslash;
    while backslash - start < SCAN_LIMIT {
        if start >= 2
            && chars[start - 2] == '\\'
            && matches!(chars[start - 1], '[' | ']' | '(' | ')')
        {
            start -= 2;
        } else if start >= 1 && name_character(chars[start - 1]) {
            start -= 1;
        } else {
            break;
        }
    }
    // The component follows a folder name, never the start of the word: there
    // PowerShell would read `\[x\]` from the root of the drive, and `/\[x\]`
    // as a network share.
    let follows_folder = start >= 2
        && chars[start - 1] == '/'
        && (name_character(chars[start - 2])
            || (start >= 3 && matches!(chars[start - 2], ']' | ')') && chars[start - 3] == '\\'));
    // The component must also end the folder name, and fit within the scan
    // limit, so that a scan from either of its escapes finds the same start
    // and both escapes read alike.
    follows_folder
        && end(chars, start).is_some_and(|end| {
            backslash < end && end - start < SCAN_LIMIT && ends_component(chars.get(end))
        })
}

/// Whether the character after an escaped component ends that component: a
/// separator, the end of the word, or a shell operator. `app/\(group\)suffix`
/// is not a whole component and keeps the literal reading.
fn ends_component(next: Option<&char>) -> bool {
    match next {
        None => true,
        Some(value) => value.is_whitespace() || matches!(value, '/' | ';' | '|' | '&' | '<' | '>'),
    }
}

/// The end of a `\(NAME\)` route group starting at `start`.
fn route_group_end(chars: &[char], start: usize) -> Option<usize> {
    if !escaped(chars, start, '(') {
        return None;
    }
    let index = start + 2;
    let name = chars
        .get(index..)?
        .iter()
        .take_while(|value| name_character(**value))
        .count();
    (name > 0 && escaped(chars, index + name, ')')).then_some(index + name + 2)
}

fn bracket_end(chars: &[char], start: usize) -> Option<usize> {
    let mut index = start;
    let mut depth = 0;
    while depth < 2 && escaped(chars, index, '[') {
        index += 2;
        depth += 1;
    }
    let name = chars
        .get(index..)?
        .iter()
        .take_while(|value| name_character(**value))
        .count();
    if depth == 0 || name == 0 {
        return None;
    }
    index += name;
    for _ in 0..depth {
        if !escaped(chars, index, ']') {
            return None;
        }
        index += 2;
    }
    Some(index)
}

/// The `\` of the `\)` that closes the group the `\(` at `open` starts.
fn test_group_close(chars: &[char], open: usize) -> Option<usize> {
    if open == 0 || !matches!(chars[open - 1], ' ' | '\t') {
        return None;
    }
    let mut index = open + 2;
    let blanks = chars[index.min(chars.len())..]
        .iter()
        .take_while(|value| matches!(value, ' ' | '\t'))
        .count();
    index += blanks;
    if blanks == 0 || !matches!(chars.get(index), Some('-' | '!')) {
        return None;
    }
    let mut quote = None;
    while index < chars.len() && index - open < SCAN_LIMIT {
        let value = chars[index];
        if let Some(closing) = quote {
            // Quoted text is the same to both shells only while it holds
            // nothing either one expands or escapes.
            if matches!(value, '\\' | '$' | '`' | '\n' | '\r') {
                return None;
            }
            if value == closing {
                quote = None;
            }
            index += 1;
            continue;
        }
        match value {
            '\'' | '"' => {
                quote = Some(value);
                index += 1;
            }
            '\\' => {
                let closes = escaped(chars, index, ')')
                    && matches!(chars[index - 1], ' ' | '\t')
                    && matches!(
                        chars.get(index + 2),
                        None | Some(' ' | '\t' | '\n' | ';' | '|' | '&')
                    );
                return closes.then_some(index);
            }
            '$' | '`' | '(' | ')' | '{' | '}' | '@' | ';' | '|' | '&' | '<' | '>' | '#' | '\n'
            | '\r' => return None,
            _ => index += 1,
        }
    }
    None
}

/// The `\` of the `\(` that opens the group the `\)` at `close` ends.
fn test_group_open(chars: &[char], close: usize) -> Option<usize> {
    let mut index = close;
    while index > 0 && close - index < SCAN_LIMIT {
        index -= 1;
        if chars[index] == '\\' {
            return (escaped(chars, index, '(') && test_group_close(chars, index) == Some(close))
                .then_some(index);
        }
    }
    None
}
