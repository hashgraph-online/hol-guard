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
//! open it reads nothing at all. Anything this scan cannot resolve to one
//! entry (no working folder, an option value, a home or variable prefix, a
//! quote) keeps the review.

use std::path::Path;

/// Whether every word in `text` that holds a Git Bash bracket escape leaves
/// nothing for the Windows reading to open from `cwd`.
pub(in crate::pretool) fn native_spellings_absent(text: &str, cwd: Option<&str>) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let mut quote: Option<char> = None;
    let mut word_start = 0;
    let mut index = 0;
    while index < chars.len() {
        let value = chars[index];
        if let Some(closing) = quote {
            if value == closing {
                quote = None;
            }
            index += 1;
            continue;
        }
        match value {
            '\'' | '"' => quote = Some(value),
            _ if value.is_whitespace() => word_start = index + 1,
            '\\' if chars.get(index + 1) == Some(&'[')
                && crate::command_tokens::windows_backslash_escapes(&chars, index) =>
            {
                if !first_entry_missing(&chars[word_start..index], &chars[index + 1..], cwd) {
                    return false;
                }
                // Only the first entry of the Windows reading can be opened:
                // with it missing, nothing after it is reached.
                while index < chars.len() && !chars[index].is_whitespace() {
                    index += 1;
                }
                word_start = index + 1;
            }
            _ => {}
        }
        index += 1;
    }
    true
}

fn first_entry_missing(prefix: &[char], rest: &[char], cwd: Option<&str>) -> bool {
    let prefix: String = prefix.iter().collect();
    if prefix.is_empty()
        || prefix.starts_with(['-', '~'])
        || prefix.contains(['=', '$', '`', '\'', '"', '\\', '*', '?'])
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
    matches!(
        std::fs::symlink_metadata(resolved),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound
    )
}

#[cfg(test)]
mod tests {
    use super::native_spellings_absent;

    fn tree() -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!("winesc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("app/items/[slug]")).unwrap();
        std::fs::create_dir_all(root.join("app/other/[id/]")).unwrap();
        root
    }

    #[test]
    fn a_route_folder_with_no_windows_twin_keeps_the_escape() {
        let root = tree();
        let cwd = root.to_str();
        for text in [
            r"rg -n . app/items/\[slug\]/page.tsx",
            r"ls app/items/\[slug\]",
            r"cat 'notes.md' app/items/\[slug\]/page.tsx",
            r"ls app/docs/\[\[...slug\]\]",
            "rg -n . notes.md",
        ] {
            assert!(native_spellings_absent(text, cwd), "{text}");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_windows_twin_or_an_unresolved_prefix_keeps_the_review() {
        let root = tree();
        let cwd = root.to_str();
        for text in [
            r"rg -n . app/other/\[id\]/page.tsx",
            r"ls app/other/\[id\]",
            r"rg --path=app/items/\[slug\]/page.tsx",
            r"cat ~/app/items/\[slug\]/page.tsx",
            r"cat $ROOT/items/\[slug\]/page.tsx",
        ] {
            assert!(!native_spellings_absent(text, cwd), "{text}");
        }
        assert!(!native_spellings_absent(r"ls app/items/\[slug\]", None));
        let _ = std::fs::remove_dir_all(&root);
    }
}
