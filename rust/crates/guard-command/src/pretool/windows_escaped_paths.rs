//! The second path a Windows program may open for an escaped route folder.
//!
//! Git Bash reads `app/items/\[slug\]/page.tsx` as `app/items/[slug]/page.tsx`,
//! and the read proofs check that path. A native Windows program started from
//! PowerShell or cmd receives the backslashes and reads them as separators, so
//! it opens `app/items/[slug/]/page.tsx` instead: a folder named `[slug` the
//! proofs never looked at, which could hold a link to a file they would refuse.
//!
//! The escape reading stays sound only when that second path opens nothing.
//! Its first entry, `app/items/[slug`, must be missing; a program that fails to
//! open it reads nothing at all. A route group escaped as `app/\(group\)`
//! splits the same way, into `app/(group` and `)`, so its first entry is
//! checked the same way. Anything this scan cannot resolve to one
//! entry (no working folder, an option value, a home or variable prefix, a
//! quote) keeps the review.
//!
//! `\~/notes` differs the other way round: Git Bash opens the entry named `~`
//! in the working folder, while the proofs see a path at the drive's root. That
//! entry must be missing too.

use std::path::Path;

/// Whether the Git Bash reading of every escaped word in `text` holds for a
/// native Windows program: each word's Windows twin is missing from `cwd`,
/// and, when there is such a word, `peers_create_nothing` confirms that no
/// other step of the command line could create that twin before this one
/// runs. A missing entry is a snapshot taken during the proof, so a step such
/// as `ln -s` beside the read could otherwise plant it first.
pub(in crate::pretool) fn escapes_hold(
    text: &str,
    cwd: Option<&str>,
    peers_create_nothing: impl FnOnce() -> bool,
) -> bool {
    native_spellings_absent(text, cwd) && (!holds_escaped_word(text) || peers_create_nothing())
}

/// Whether `text` holds a word with a Git Bash bracket or route group escape.
fn holds_escaped_word(text: &str) -> bool {
    !every_escaped_word(text, |_, _| false)
}

/// Whether every word in `text` that holds a Git Bash bracket escape leaves
/// nothing for the Windows reading to open from `cwd`.
fn native_spellings_absent(text: &str, cwd: Option<&str>) -> bool {
    every_escaped_word(text, |prefix, rest| first_entry_missing(prefix, rest, cwd))
}

/// Whether `each` holds for every escaped word in `text`, given the text of
/// the word before its first escape and the text from that escape on. Quotes
/// are followed as Git Bash reads them: a backslash inside double quotes, or
/// one before a quote outside them, takes the next character as text, so an
/// escaped quote never opens or closes quoted text that could hide a word.
fn every_escaped_word(text: &str, mut each: impl FnMut(&[char], &[char]) -> bool) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let mut quote: Option<char> = None;
    let mut word_start = 0;
    let mut index = 0;
    while index < chars.len() {
        let value = chars[index];
        if let Some(closing) = quote {
            if closing == '"' && value == '\\' {
                index += 2;
                continue;
            }
            if value == closing {
                quote = None;
            }
            index += 1;
            continue;
        }
        match value {
            '\'' | '"' => quote = Some(value),
            // cmd and PowerShell end a word at a redirect or a command
            // separator too, so `a\(b\)>c/\[d\]` holds two words to check.
            _ if ends_word(value) => word_start = index + 1,
            // A route group always follows a folder; `\(` alone is `find`'s
            // grouping, which names no path.
            '\\' if (chars.get(index + 1) == Some(&'[')
                || (chars.get(index + 1) == Some(&'(')
                    && index > word_start
                    && chars[index - 1] == '/'))
                && crate::command_tokens::windows_backslash_escapes(&chars, index) =>
            {
                if !each(&chars[word_start..index], &chars[index + 1..]) {
                    return false;
                }
                // Only the first entry of the Windows reading can be opened:
                // with it missing, nothing after it is reached.
                // The character that ends the word starts the next one, so
                // the loop reads it again rather than skipping past it.
                index = word_end(&chars, index);
                word_start = index;
                continue;
            }
            '\\' if index == word_start && chars.get(index + 1) == Some(&'~') => {
                if !each(&[], &chars[index + 1..word_end(&chars, index)]) {
                    return false;
                }
                index = word_end(&chars, index);
                word_start = index;
                continue;
            }
            '\\' if quoted_escape(&chars, index) => index += 1,
            _ => {}
        }
        index += 1;
    }
    true
}

/// Whether `value`, outside quotes, ends a word: whitespace, a redirect or a
/// command separator.
fn ends_word(value: char) -> bool {
    value.is_whitespace() || matches!(value, '<' | '>' | '|' | '&' | ';')
}

/// Whether the backslash at `index`, outside quotes, makes the quote after it
/// plain text.
fn quoted_escape(chars: &[char], index: usize) -> bool {
    matches!(chars.get(index + 1), Some('\'' | '"'))
        && crate::command_tokens::windows_backslash_escapes(chars, index)
}

/// The index of the whitespace that ends the word holding `index`, or the
/// end of `chars`. Quoted text, with a space inside it, stays in the word.
fn word_end(chars: &[char], mut index: usize) -> usize {
    let mut quote: Option<char> = None;
    while index < chars.len() {
        let value = chars[index];
        match quote {
            Some('"') if value == '\\' => index += 1,
            Some(closing) if value == closing => quote = None,
            Some(_) => {}
            None if ends_word(value) => break,
            None if value == '\\' && quoted_escape(chars, index) => index += 1,
            None if matches!(value, '\'' | '"') => quote = Some(value),
            None => {}
        }
        index += 1;
    }
    index.min(chars.len())
}

fn first_entry_missing(prefix: &[char], rest: &[char], cwd: Option<&str>) -> bool {
    // Only the entry named by the first part of `\~/notes` is looked up, so a
    // second backslash, or a folder this process cannot resolve, stays unknown.
    if prefix.is_empty() {
        return rest.first() == Some(&'~')
            && !rest.contains(&'\\')
            && cwd.is_some_and(|cwd| {
                let name: String = rest.iter().take_while(|value| **value != '/').collect();
                Path::new(cwd).is_absolute() && missing(&Path::new(cwd).join(name))
            });
    }
    let prefix: String = prefix.iter().collect();
    if prefix.starts_with(['-', '~']) || prefix.contains(['=', '$', '`', '\'', '"', '\\', '*', '?'])
    {
        return false;
    }
    let component: String = rest
        .iter()
        .take_while(|value| !matches!(value, '\\' | '/') && !value.is_whitespace())
        .collect();
    let entry = format!("{prefix}{component}");
    let path = Path::new(&entry);
    let resolved = if path.is_absolute() {
        path.to_path_buf()
    } else {
        match cwd {
            Some(cwd) => Path::new(cwd).join(path),
            None => return false,
        }
    };
    missing(&resolved)
}

fn missing(path: &Path) -> bool {
    matches!(
        std::fs::symlink_metadata(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound
    )
}

#[cfg(test)]
mod tests {
    use super::{escapes_hold, native_spellings_absent};

    fn tree() -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("app/items/[slug]")).unwrap();
        std::fs::create_dir_all(root.path().join("app/other/[id/]")).unwrap();
        std::fs::create_dir_all(root.path().join("app/(group)/blog/[slug]")).unwrap();
        std::fs::create_dir_all(root.path().join("app/(twin")).unwrap();
        root
    }

    #[test]
    fn a_route_folder_with_no_windows_twin_keeps_the_escape() {
        let root = tree();
        let cwd = root.path().to_str();
        for text in [
            r"rg -n . app/items/\[slug\]/page.tsx",
            r"ls app/items/\[slug\]",
            r"cat 'notes.md' app/items/\[slug\]/page.tsx",
            r"ls app/docs/\[\[...slug\]\]",
            "rg -n . notes.md",
            r#"rg -n "\"" app/items/\[slug\]/page.tsx"#,
            r#"rg -n . app/items/\[slug\]/"page name.tsx" app/items/\[slug\]/a.tsx"#,
            r"nl app/\(group\)/blog/\[slug\]/page.tsx",
            r"ls app/\(group\)",
            r"find src \( -name '*.ts' -o -name '*.tsx' \) -print",
        ] {
            assert!(native_spellings_absent(text, cwd), "{text}");
        }
    }

    #[test]
    fn standalone_find_groups_are_not_windows_path_components() {
        let root = tree();
        let cwd = root.path().to_str();
        for text in [
            r"find src \( -name '*.ts' -o -name '*.tsx' \) -print",
            r"find . \( -name '*.py' -o -name '*.rst' \) -print",
        ] {
            assert!(native_spellings_absent(text, cwd), "{text}");
            assert!(escapes_hold(text, cwd, || false), "{text}");
        }
        assert!(native_spellings_absent(
            r"nl app/\(group\)/blog/\[slug\]/page.tsx",
            cwd
        ));
        assert!(!native_spellings_absent(
            r"find src \( -name x \) app/other/\[id\]/page.tsx",
            cwd
        ));
    }

    #[test]
    fn a_windows_twin_or_an_unresolved_prefix_keeps_the_review() {
        let root = tree();
        let cwd = root.path().to_str();
        for text in [
            r"rg -n . app/other/\[id\]/page.tsx",
            r"ls app/other/\[id\]",
            r"rg --path=app/items/\[slug\]/page.tsx",
            r"cat ~/app/items/\[slug\]/page.tsx",
            r"cat $ROOT/items/\[slug\]/page.tsx",
            r#"rg -n "\"" app/other/\[id\]/page.tsx"#,
            r#"rg -n '"' app/other/\[id\]/page.tsx"#,
            r#"rg -n \" app/other/\[id\]/page.tsx \""#,
            r#"rg -n . app/items/\[slug\]/"page name.tsx" app/other/\[id\]/page.tsx"#,
            r#"rg -n . app/items/\[slug\]/'a b'\"c app/other/\[id\]/page.tsx"#,
            r#"rg -n . app/items/\[slug\]/"a \" b" app/other/\[id\]/page.tsx"#,
            r"ls app/\(twin\)",
            r"nl app/\(twin\)/blog/\[slug\]/page.tsx",
            r"cat ~/app/\(group\)/page.tsx",
            r"cat app/\(group\)>app/other/\[id\]",
            r"cat app/\(group\)/page.tsx>>app/other/\[id\]",
            r"cat app/items/\[slug\]|cat app/other/\[id\]",
        ] {
            assert!(!native_spellings_absent(text, cwd), "{text}");
        }
        assert!(!native_spellings_absent(r"ls app/items/\[slug\]", None));
    }

    #[test]
    fn an_escaped_tilde_holds_only_while_the_folder_has_no_such_entry() {
        let root = tree();
        let cwd = root.path().to_str();
        let escaped = r"rg -n x \~/notes";
        assert!(escapes_hold(escaped, cwd, || true));
        assert!(!escapes_hold(escaped, cwd, || false));
        assert!(!escapes_hold(escaped, None, || true));
        assert!(!escapes_hold(escaped, Some("~/project"), || true));
        assert!(!escapes_hold(r"rg -n x \~/a\b", cwd, || true));
        assert!(escapes_hold(r"rg -n '\~/notes' docs", cwd, || false));
        std::fs::create_dir(root.path().join("~")).unwrap();
        assert!(!escapes_hold(escaped, cwd, || true));
    }

    #[test]
    fn a_peer_that_could_create_the_twin_keeps_the_review() {
        let root = tree();
        let cwd = root.path().to_str();
        let escaped = r"ls app/items/\[slug\]";
        assert!(escapes_hold(escaped, cwd, || true));
        assert!(!escapes_hold(escaped, cwd, || false));
        assert!(escapes_hold("rg -n . notes.md", cwd, || false));
        // `find`'s `\(` group names no path, so a peer cannot matter.
        assert!(escapes_hold(
            r"find . \( -name a -o -name b \) -print",
            cwd,
            || true
        ));
        assert!(!escapes_hold(r"ls app/other/\[id\]", cwd, || true));
    }
}
