//! A `sys.path` entry that names the workspace by its absolute path, read as
//! the relative path it names.
//!
//! A program fed to Python in the workspace sandbox adds the checkout's
//! sources to its import path as `sys.path.insert(0, '/work/app/src')` as
//! readily as `sys.path.insert(0, 'src')`. Both name the same directory, and
//! the sandbox's roots are the workspace either way, so the absolute entry is
//! read as the relative one before the reach screen runs.
//!
//! Only a whole statement counts: `sys.path.insert(0, '<path>')` or
//! `sys.path.append('<path>')` alone on its line, whose single string literal
//! is the workspace or a plain path below it. Any other use of the absolute
//! spelling, a path that only starts like the workspace
//! (`/work/app-old`, `/work/app:old`), a `..` part, a concatenation or a
//! call on the literal is left as written and keeps the review its absolute
//! form gets.

use std::borrow::Cow;

use std::path::Path;

/// The absolute spelling of `workspace`, the canonical directory the sandbox
/// roots, when it is plain enough to match as written. Empty otherwise, so
/// nothing is read as local.
pub(super) fn spellings(workspace: Option<&Path>) -> Vec<String> {
    let Some(spelling) = workspace.map(|workspace| portable(&workspace.to_string_lossy())) else {
        return Vec::new();
    };
    if !plain_absolute(&spelling) {
        return Vec::new();
    }
    // Windows reads a drive letter in either case, and a program may spell
    // the checkout with either.
    match drive_letter(&spelling) {
        Some(letter) => {
            let rest = &spelling[1..];
            vec![
                format!("{}{rest}", letter.to_ascii_uppercase()),
                format!("{}{rest}", letter.to_ascii_lowercase()),
            ]
        }
        None => vec![spelling],
    }
}

/// A Windows drive path (`C:\work\app`, or its verbatim `\\?\C:\work\app`
/// form) in the spelling a Python string uses for it, `C:/work/app`: a
/// backslash in a plain string literal starts an escape, so programs write
/// the forward-slash form. Any other path is returned as it is.
fn portable(spelling: &str) -> String {
    let drive = spelling.strip_prefix(r"\\?\").unwrap_or(spelling);
    if drive_letter(drive).is_some() && drive.as_bytes().get(2) == Some(&b'\\') {
        drive.replace('\\', "/")
    } else {
        spelling.to_owned()
    }
}

/// The letter of a `C:/...` drive path.
fn drive_letter(spelling: &str) -> Option<char> {
    let mut chars = spelling.chars();
    let letter = chars.next().filter(char::is_ascii_alphabetic)?;
    (chars.next() == Some(':')).then_some(letter)
}

/// An absolute path below the root, with no character a Python string or the
/// reach screen reads specially. A drive path counts from the `/` after its
/// `C:`.
fn plain_absolute(spelling: &str) -> bool {
    let spelling = if drive_letter(spelling).is_some() {
        &spelling[2..]
    } else {
        spelling
    };
    spelling.len() > 1
        && spelling.starts_with('/')
        && !spelling.ends_with('/')
        && spelling
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '.' | '+' | '@'))
        && !spelling.split('/').any(|part| part == ".." || part == ".")
}

/// `source` with each `sys.path` statement whose entry names the workspace
/// by its absolute path rewritten to the relative entry.
pub(super) fn localize<'a>(source: &'a str, spellings: &[String]) -> Cow<'a, str> {
    if !spellings
        .iter()
        .any(|spelling| source.contains(spelling.as_str()))
    {
        return Cow::Borrowed(source);
    }
    let mut changed = false;
    let statements = statement_lines(source);
    let lines: Vec<String> = source
        .split('\n')
        .zip(statements)
        .map(|(line, statement)| match local_entry(line, spellings) {
            Some(local) if statement => {
                changed = true;
                local
            }
            _ => line.to_owned(),
        })
        .collect();
    if changed {
        Cow::Owned(lines.join("\n"))
    } else {
        Cow::Borrowed(source)
    }
}

/// For each line of `source`, whether Python reads it as the start of a
/// statement: not inside a string, which a triple-quoted literal or a
/// backslash before the line break carries across lines, and not the
/// continuation of the line before it. A line inside a string is data the
/// program may still use as a path, so it is never rewritten.
fn statement_lines(source: &str) -> Vec<bool> {
    #[derive(PartialEq)]
    enum State {
        Code,
        Comment,
        Quoted { quote: char, triple: bool },
    }
    let chars: Vec<char> = source.chars().collect();
    let mut starts = vec![true];
    let mut state = State::Code;
    let mut index = 0;
    while index < chars.len() {
        let c = chars[index];
        match state {
            State::Code => match c {
                '#' => state = State::Comment,
                '\'' | '"' => {
                    let triple =
                        chars.get(index + 1) == Some(&c) && chars.get(index + 2) == Some(&c);
                    state = State::Quoted { quote: c, triple };
                    if triple {
                        index += 2;
                    }
                }
                // A backslash before the line break joins the next line to
                // this statement.
                '\\' if chars.get(index + 1) == Some(&'\n') => {
                    starts.push(false);
                    index += 2;
                    continue;
                }
                _ => {}
            },
            State::Comment => {
                if c == '\n' {
                    state = State::Code;
                }
            }
            State::Quoted { quote, triple } => {
                if c == '\\' {
                    // The escaped character, a line break included, stays in
                    // the string.
                    if chars.get(index + 1) == Some(&'\n') {
                        starts.push(false);
                    }
                    index += 2;
                    continue;
                }
                if c == quote
                    && (!triple
                        || (chars.get(index + 1) == Some(&quote)
                            && chars.get(index + 2) == Some(&quote)))
                {
                    if triple {
                        index += 2;
                    }
                    state = State::Code;
                } else if c == '\n' && !triple {
                    // An unterminated literal does not compile; nothing after
                    // it is read as a statement.
                    state = State::Quoted {
                        quote,
                        triple: true,
                    };
                }
            }
        }
        if c == '\n' {
            starts.push(state == State::Code);
        }
        index += 1;
    }
    starts
}

/// `line` with its `sys.path` entry made relative, when the whole line is
/// one `sys.path.insert(0, ...)` or `sys.path.append(...)` naming the
/// workspace or a plain directory below it.
fn local_entry(line: &str, spellings: &[String]) -> Option<String> {
    let statement = line.trim_start();
    let indent = &line[..line.len() - statement.len()];
    let statement = statement.trim_end();
    let (call, argument) = if let Some(rest) = statement.strip_prefix("sys.path.insert(") {
        let rest = rest.trim_start().strip_prefix('0')?.trim_start();
        ("sys.path.insert(0, ", rest.strip_prefix(',')?.trim_start())
    } else {
        (
            "sys.path.append(",
            statement.strip_prefix("sys.path.append(")?.trim_start(),
        )
    };
    let literal = argument.strip_suffix(')')?.trim_end();
    let quote = literal.chars().next().filter(|c| matches!(c, '\'' | '"'))?;
    let path = literal.strip_prefix(quote)?.strip_suffix(quote)?;
    let relative = spellings.iter().find_map(|spelling| {
        let below = path.strip_prefix(spelling.as_str())?;
        if below.is_empty() {
            return Some(".".to_owned());
        }
        let below = below.strip_prefix('/')?;
        (below
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
            && below
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '.')))
        .then(|| below.to_owned())
    })?;
    Some(format!("{indent}{call}{quote}{relative}{quote})"))
}

#[cfg(test)]
mod tests {
    use super::localize;
    use std::path::Path;

    #[test]
    fn a_sys_path_entry_naming_the_workspace_reads_as_the_relative_entry() {
        let spellings = vec!["/work/app".to_owned()];
        for (source, local) in [
            (
                "import sys\nsys.path.insert(0, '/work/app/src')\nimport pkg",
                "import sys\nsys.path.insert(0, 'src')\nimport pkg",
            ),
            (
                "sys.path.insert(0,\"/work/app\")",
                "sys.path.insert(0, \".\")",
            ),
            (
                "    sys.path.append('/work/app/lib/py')",
                "    sys.path.append('lib/py')",
            ),
            (
                "doc = \"\"\"x\"\"\"  # it's \"\nsys.path.insert(0, '/work/app/src')",
                "doc = \"\"\"x\"\"\"  # it's \"\nsys.path.insert(0, 'src')",
            ),
            (
                "s = 'a\\'b'\nsys.path.append('/work/app')",
                "s = 'a\\'b'\nsys.path.append('.')",
            ),
        ] {
            assert_eq!(localize(source, &spellings), local, "{source:?}");
        }
    }

    #[test]
    fn a_windows_workspace_is_matched_in_its_forward_slash_spelling() {
        let spellings = super::spellings(Some(Path::new(r"\\?\C:\work\app")));
        assert_eq!(spellings, ["C:/work/app", "c:/work/app"]);
        assert_eq!(super::spellings(Some(Path::new(r"C:\work\app"))), spellings);
        for (source, local) in [
            (
                "import sys\nsys.path.insert(0, 'C:/work/app/src')\nimport pkg",
                "import sys\nsys.path.insert(0, 'src')\nimport pkg",
            ),
            ("sys.path.append(\"c:/work/app\")", "sys.path.append(\".\")"),
        ] {
            assert_eq!(localize(source, &spellings), local, "{source:?}");
        }
        for source in [
            "sys.path.insert(0, 'C:/work/app-old/src')",
            "sys.path.insert(0, 'C:/work/app/../x')",
            "sys.path.insert(0, 'D:/work/app/src')",
            "sys.path.insert(0, 'C:\\work\\app\\src')",
            "open('C:/work/app/a.txt')",
        ] {
            assert_eq!(localize(source, &spellings), source, "{source:?}");
        }
        for unusual in [r"C:\work\a pp", r"C:\", r"\\server\share\app", "C:work"] {
            assert!(
                super::spellings(Some(Path::new(unusual))).is_empty(),
                "{unusual:?}"
            );
        }
    }

    #[test]
    fn any_other_use_of_the_spelling_stays_as_written() {
        let spellings = vec!["/work/app".to_owned()];
        for source in [
            "p = '/work/app/src'",
            "open('/work/app/a.txt')",
            "sys.path.insert(0, '/work/app/../x')",
            "sys.path.insert(0, '/work/app/./src')",
            "sys.path.insert(0, '/work/app-old/src')",
            "sys.path.insert(0, '/work/app:old')",
            "sys.path.insert(0, '/work/appx')",
            "sys.path.insert(0, '/other/work/app/src')",
            "sys.path.insert(0, '/work/app' + '-old')",
            "sys.path.insert(0, '/work/app' '-old')",
            "sys.path.insert(0, os.path.dirname('/work/app'))",
            "sys.path.insert(0, '/work/app/src') ; import os",
            "sys.path.insert(1, '/work/app/src')",
            "sys.path.insert(0, '/work/app/src/')",
            "sys.path.insert(0, f'/work/app/{x}')",
            "sys.path.insert(0, '/work/app/src\")",
        ] {
            assert_eq!(localize(source, &spellings), source, "{source:?}");
        }
    }

    #[test]
    fn a_statement_inside_a_string_stays_as_written() {
        let spellings = vec!["/work/app".to_owned()];
        for source in [
            "p = \"\"\"\nsys.path.insert(0, '/work/app')\n\"\"\"",
            "p = '''x\nsys.path.insert(0, '/work/app')\n'''",
            "p = r\"\"\"a \\\"\"\" b\nsys.path.insert(0, '/work/app')\n\"\"\"",
            "p = 'a\\\nsys.path.insert(0, '/work/app')'",
            "x = 1 + \\\nsys.path.insert(0, '/work/app')",
            "p = 'open\nsys.path.insert(0, '/work/app')",
        ] {
            assert_eq!(localize(source, &spellings), source, "{source:?}");
        }
    }
}
