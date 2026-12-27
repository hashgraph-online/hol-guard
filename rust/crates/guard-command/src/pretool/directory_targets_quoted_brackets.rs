//! A `cd` operand whose directory name holds `[` or `]` inside quotes.
//!
//! Frameworks name dynamic route folders with brackets, such as
//! `app/items/[slug]`, so agents `cd` into them. Unquoted, `[slug]` is a
//! glob: it matches a one-letter entry named `s`, `l`, `u` or `g`, and with no
//! match the shell either keeps the word or stops, depending on its options.
//! The parser hands over the word without its quotes, so the directory proof
//! refuses every bracket it sees. Inside quotes the shell passes the name
//! through as typed, and the directory it names is the one the proof
//! resolves. This module reads the segment's own text to tell the two apart.

use crate::CommandSegmentV1;

/// The directory a `cd` segment's single operand names, proved as
/// [`super::verified_cwd_target`] proves it, with one more accepted spelling:
/// a name whose brackets the segment's text quotes. A `*`, `?` or backslash
/// still keeps the review, quoted or not.
///
/// PowerShell's `Set-Location -Path` reads brackets as a wildcard class even
/// inside quotes, so a Windows PowerShell host keeps the review, except that
/// a real Windows host takes the literal proof when no sibling name could
/// match the class (see [`powershell_wildcard_matches_nothing`]): the shell
/// then enters the named folder or fails to enter anything, whichever shell
/// reads the words.
pub(in crate::pretool) fn verified_segment_cwd_target(
    segment: &CommandSegmentV1,
    target: &str,
    context: super::super::PathContext<'_>,
) -> Option<String> {
    super::verified_cwd_target(target, context).or_else(|| {
        (target.contains(['[', ']'])
            && (!crate::powershell_reads::windows_powershell_host()
                || (cfg!(windows) && powershell_wildcard_matches_nothing(target, context)))
            && brackets_quoted(&segment.text))
        .then(|| super::verified_cwd_target_with(target, context, true))
        .flatten()
    })
}

/// Whether no existing sibling name matches a bracketed folder name read as a
/// PowerShell wildcard.
///
/// `Set-Location -Path 'app/items/[slug]'` reads `[slug]` as a class that
/// matches the one-letter names `s`, `l`, `u` and `g`, never the folder
/// literally named `[slug]`. With no such sibling the wildcard names nothing
/// and the command fails, so the folder the literal proof resolved is the only
/// place the command can enter. A class counts as one character, and `*` and
/// `?` keep their meaning, so the match reads more names than PowerShell would
/// and never fewer.
fn powershell_wildcard_matches_nothing(
    target: &str,
    context: super::super::PathContext<'_>,
) -> bool {
    use std::path::{Component, Path, PathBuf};
    if target.starts_with('~') {
        return false;
    }
    let Some(cwd) = context.cwd else {
        return false;
    };
    let mut directory = PathBuf::new();
    if !Path::new(target).is_absolute() {
        directory.push(cwd);
    }
    for component in Path::new(target).components() {
        let Component::Normal(part) = component else {
            directory.push(component.as_os_str());
            continue;
        };
        let name = part.to_string_lossy();
        if name.contains(['[', ']']) {
            let pattern = class_as_one_character(&name);
            let Ok(entries) = std::fs::read_dir(&directory) else {
                return false;
            };
            if entries.flatten().any(|entry| {
                let sibling = entry.file_name().to_string_lossy().to_ascii_lowercase();
                super::super::safe_reads::wildcard_matches(
                    pattern.to_ascii_lowercase().as_bytes(),
                    sibling.as_bytes(),
                )
            }) {
                return false;
            }
        }
        directory.push(part);
    }
    true
}

/// The wildcard with each `[...]` class standing for one character.
fn class_as_one_character(name: &str) -> String {
    let mut pattern = String::new();
    let mut in_class = false;
    for character in name.chars() {
        match (in_class, character) {
            (false, '[') => {
                in_class = true;
                pattern.push('?');
            }
            (true, ']') => in_class = false,
            (true, _) => {}
            (false, _) => pattern.push(character),
        }
    }
    pattern
}

/// Whether the shell passes every bracket in `segment` through as written:
/// all are quoted, and no PowerShell reads the words as a wildcard class.
pub(in crate::pretool) fn literal_brackets(segment: &CommandSegmentV1) -> bool {
    !crate::powershell_reads::windows_powershell_host() && brackets_quoted(&segment.text)
}

/// Whether every `[` and `]` in the text sits inside single or double
/// quotes. A backslash-escaped bracket outside quotes counts as unquoted;
/// the escape is rare and the directory proof refuses backslashes anyway.
///
/// An ANSI-C `$'...'` word ends at a different apostrophe than a plain
/// single-quoted one, because a backslash escapes `'` inside it, and a
/// `$"..."` word is translated before use. This scanner models neither, so a
/// segment that holds either keeps its review.
fn brackets_quoted(text: &str) -> bool {
    if text.contains("$'") || text.contains("$\"") {
        return false;
    }
    let mut quote = None;
    let mut escaped = false;
    for character in text.chars() {
        if escaped {
            escaped = false;
            if quote.is_none() && matches!(character, '[' | ']') {
                return false;
            }
            continue;
        }
        match (quote, character) {
            (None | Some('"'), '\\') => escaped = true,
            (None, '\'' | '"') => quote = Some(character),
            (Some(open), _) if open == character => quote = None,
            (None, '[' | ']') => return false,
            _ => {}
        }
    }
    quote.is_none()
}

#[cfg(all(test, windows))]
#[path = "directory_targets_quoted_brackets_windows_tests.rs"]
mod windows_tests;

#[cfg(test)]
mod tests {
    use super::brackets_quoted;

    #[test]
    fn only_quoted_brackets_are_literal() {
        for text in [
            r#"cd "app/items/[slug]/parts""#,
            "cd 'app/items/[slug]'",
            r#"cd app/items/"[slug]""#,
            "cd app/items",
        ] {
            assert!(brackets_quoted(text), "{text}");
        }
        for text in [
            "cd app/items/[slug]",
            r#"cd "app/items/"[slug]"#,
            r"cd app/items/\[slug\]",
            r#"cd "app/items/[slug]"#,
            // `$'a\'b'` is one word, so `[x]` is an unquoted glob class.
            r#"cd $'a\'b'[x]"'""#,
            r#"cd $"app/items/[slug]""#,
        ] {
            assert!(!brackets_quoted(text), "{text}");
        }
    }

    /// `Set-Location` reads a quoted `[slug]` as a wildcard class, so only a
    /// host where a POSIX shell runs the command takes the literal proof.
    #[cfg(unix)]
    #[test]
    fn powershell_hosts_keep_quoted_brackets_reviewed() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/pretool-cd-quoted-brackets-host")
            .join(format!("home-{}", std::process::id()));
        let page = root.join("site/app/items/[slug]/page.tsx");
        std::fs::create_dir_all(page.parent().unwrap()).unwrap();
        std::fs::create_dir_all(root.join("site/.git")).unwrap();
        std::fs::write(&page, "export default 1;\n").unwrap();
        let home = root.canonicalize().unwrap();
        let site = home.join("site");
        let (home_text, site_text) = (home.to_str().unwrap(), site.to_str().unwrap());
        let command = format!("cd \"{site_text}/app/items/[slug]\" && cat page.tsx");
        let action = || {
            let request = crate::CommandModelRequestV1 {
                command: command.clone(),
                dialect: "posix".to_owned(),
                transport: "shell_string".to_owned(),
                extraction_provenance: "guard-shell".to_owned(),
            };
            crate::pretool::evaluate_pre_tool_with_context(
                &request,
                Some(home_text),
                Some(site_text),
            )
            .unwrap()
            .minimum_action
        };
        let posix = crate::powershell_reads::with_posix_powershell_host(action);
        let windows = crate::powershell_reads::with_windows_powershell_reads(action);
        let _ = std::fs::remove_dir_all(&home);
        assert_eq!(posix, "allow");
        assert_ne!(windows, "allow");
    }
}
