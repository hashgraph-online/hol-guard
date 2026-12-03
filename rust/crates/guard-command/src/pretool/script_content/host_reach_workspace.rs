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
    workspace
        .map(|workspace| workspace.to_string_lossy().into_owned())
        .filter(|spelling| plain_absolute(spelling))
        .into_iter()
        .collect()
}

/// An absolute path below the root, with no character a Python string or the
/// reach screen reads specially.
fn plain_absolute(spelling: &str) -> bool {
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
    let lines: Vec<String> = source
        .split('\n')
        .map(|line| match local_entry(line, spellings) {
            Some(local) => {
                changed = true;
                local
            }
            None => line.to_owned(),
        })
        .collect();
    if changed {
        Cow::Owned(lines.join("\n"))
    } else {
        Cow::Borrowed(source)
    }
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
        ] {
            assert_eq!(localize(source, &spellings), local, "{source:?}");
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
}
