//! The workspace's own absolute spelling, read as the relative path it names.
//!
//! A program fed to Python in the workspace sandbox may name the checkout by
//! its absolute path (`sys.path.insert(0, '/work/app/src')`) as readily as by
//! a relative one (`sys.path.insert(0, 'src')`). Both name the same files, and
//! the sandbox's roots are the workspace either way, so the absolute spelling
//! is read as `.` before the reach screen runs. The rest of the screen still
//! applies to what follows: `<workspace>/../x` climbs out and
//! `<workspace>/.git/config` is inside `.git`, so both keep their review.
//!
//! Only a spelling that stands as a whole path counts. It must start the
//! path, so `/other/work/app` is not read as the workspace, and end at a path
//! boundary, so `/work/app-old` and `/work/appx` are not either. A spelling
//! made of escapes, or built at run time, is left as written and keeps the
//! review its absolute form gets.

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

/// `source` with each whole-path occurrence of a workspace spelling read as
/// `.`, so `'<workspace>/src'` reads as `'./src'`.
pub(super) fn localize<'a>(source: &'a str, spellings: &[String]) -> Cow<'a, str> {
    let mut text = Cow::Borrowed(source);
    for spelling in spellings {
        if !text.contains(spelling.as_str()) {
            continue;
        }
        let mut out = String::with_capacity(text.len());
        let mut rest = text.as_ref();
        while let Some(at) = rest.find(spelling.as_str()) {
            let before = rest[..at].chars().next_back();
            let after = rest[at + spelling.len()..].chars().next();
            out.push_str(&rest[..at]);
            if starts_path(before) && ends_path(after) {
                out.push('.');
            } else {
                out.push_str(spelling);
            }
            rest = &rest[at + spelling.len()..];
        }
        out.push_str(rest);
        text = Cow::Owned(out);
    }
    text
}

/// Whether the character before a spelling leaves it the start of a path:
/// nothing, a quote, a space, or punctuation that ends a token.
fn starts_path(before: Option<char>) -> bool {
    before.is_none_or(|c| {
        c.is_whitespace() || matches!(c, '\'' | '"' | '(' | '[' | ',' | '=' | ':' | ';')
    })
}

/// Whether the character after a spelling ends its last component: nothing,
/// a separator, a quote, a space, or punctuation no path name continues with.
fn ends_path(after: Option<char>) -> bool {
    after.is_none_or(|c| {
        c.is_whitespace() || matches!(c, '/' | '\'' | '"' | ')' | ']' | ',' | ':' | ';')
    })
}

#[cfg(test)]
mod tests {
    use super::localize;

    #[test]
    fn the_workspace_spelling_reads_as_the_relative_path_it_names() {
        let spellings = vec!["/work/app".to_owned()];
        for (source, local) in [
            ("p = '/work/app/src'", "p = './src'"),
            ("p = \"/work/app\"", "p = \".\""),
            ("open('/work/app/a.txt')", "open('./a.txt')"),
            ("p = '/work/app/../x'", "p = './../x'"),
            ("p = '/work/app/.git/config'", "p = './.git/config'"),
        ] {
            assert_eq!(localize(source, &spellings), local, "{source:?}");
        }
    }

    #[test]
    fn a_spelling_that_is_not_the_whole_path_stays_as_written() {
        let spellings = vec!["/work/app".to_owned()];
        for source in [
            "p = '/work/app-old/src'",
            "p = '/work/appx'",
            "p = '/work/app.bak'",
            "p = '/other/work/app/src'",
            "p = 'x/work/app/src'",
            "p = f'{base}/work/app/src'",
            "p = '~/work/app'",
        ] {
            assert_eq!(localize(source, &spellings), source, "{source:?}");
        }
    }
}
