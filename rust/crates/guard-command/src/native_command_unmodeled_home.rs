//! Plain output redirects into the home folder.
//!
//! `gh pr view 12 > /home/me/pr.json` reviews: the redirect names a literal
//! path, and the floor asks before anything is written. The same write
//! spelled `~/pr.json` or `$HOME/pr.json` reached an evaluation failure,
//! because the workspace projection refuses every home-relative target (the
//! sandbox cannot write there), and it blocked with no approval left to give.
//!
//! A home target is read here as the absolute path the shell expands it to,
//! but only when it is plain: an unquoted `~/`, `$HOME/` or `${HOME}/` prefix
//! followed by literal path characters, with no component that starts with a
//! dot, outside the folders that start programs on their own (`Library`,
//! `bin`, `Applications`), and not a credential name. Startup files, harness
//! and credential folders and launch agents keep the evaluation failure and
//! its block. `named_targets` reads a target that holds a variable. This
//! reading only decides whether the redirect shape is reviewable; the command
//! that runs is the raw text.
//!
//! A target wholly inside one pair of quotes is read as the bare path the
//! shell opens. `gh pr view 12 > "./pr.json"` blocked outright while the
//! unquoted spelling reached review, though both write the same file.

use std::sync::OnceLock;

use regex::Regex;

#[path = "native_command_unmodeled_named_targets.rs"]
mod named_targets;

/// A path the projection accepts as literal and absolute in place of the
/// home folder. It is never written: only the shape of the text is read.
const HOME_STAND_IN: &str = "/guard-home";

/// Folders directly under the home folder whose contents the system runs
/// without being asked: launch agents and login items under `Library`, and
/// the programs a shell finds on its `PATH`.
const LAUNCH_FOLDERS: &[&str] = &["library", "bin", "applications"];

/// `text` with every plain home redirect target replaced by an absolute
/// stand-in, or `None` when it has none. A home target that is not plain is
/// left as written, so the projection still refuses it.
pub(super) fn with_plain_home_targets(text: &str) -> Option<String> {
    let heredocs = crate::shell_structure::extract_heredocs(text);
    let masked = crate::shell_structure::mask_complete_heredocs(text, &heredocs);
    let redirects = crate::command_structure::extract_command_redirects(&masked, &heredocs);
    let mut chars: Vec<char> = text.chars().collect();
    let mut found = false;
    for redirect in redirects.iter().rev() {
        if !redirect.operator.contains('>') || redirect.end > chars.len() {
            continue;
        }
        let span: String = chars[redirect.start..redirect.end].iter().collect();
        let Some(rest) = span.strip_prefix(redirect.operator.as_str()) else {
            continue;
        };
        let target = rest.trim_start();
        // The reported target ends at its closing quote. The file the shell
        // opens for `"$OUT"/a.txt` is named by the whole word.
        let end = word_end(&chars, redirect.end);
        let path = if end == redirect.end {
            plain_target(target).or_else(|| named_targets::named_target(target, text))
        } else {
            let tail: String = chars[redirect.end..end].iter().collect();
            named_targets::named_target(&format!("{target}{tail}"), text)
        };
        let Some(path) = path else {
            continue;
        };
        let replacement = format!(
            "{}{}{path}",
            redirect.operator,
            &rest[..rest.len() - target.len()]
        );
        chars
            .splice(redirect.start..end, replacement.chars())
            .for_each(drop);
        found = true;
    }
    found.then(|| chars.into_iter().collect())
}

/// Where the shell word that reaches `from` ends.
fn word_end(chars: &[char], from: usize) -> usize {
    let mut quote = None;
    let mut at = from;
    while let Some(&character) = chars.get(at) {
        match quote {
            Some(open) if character == open => quote = None,
            Some(_) => {}
            None if matches!(character, '"' | '\'') => quote = Some(character),
            None if character.is_whitespace() || ";&|<>()".contains(character) => break,
            None => {}
        }
        at += 1;
    }
    at
}

/// The path the projection should read for `target`, or `None` to leave it
/// as written. A plain home target becomes the absolute stand-in. A target
/// wholly inside one pair of quotes becomes the bare path the shell opens,
/// when that path is literal: `"./pr.json"` and `'out.log'` open `./pr.json`
/// and `out.log`, and `"$HOME/notes.txt"` expands exactly as the unquoted
/// spelling does. Quotes keep `~` and, in single quotes, `$` literal, so those
/// spellings name a different file than the bare text would and stay as
/// written.
fn plain_target(target: &str) -> Option<String> {
    if let Some(relative) = plain_home_relative(target) {
        return Some(format!("{HOME_STAND_IN}/{relative}"));
    }
    let quote = target
        .chars()
        .next()
        .filter(|value| matches!(value, '"' | '\''))?;
    let inner = target.strip_prefix(quote)?.strip_suffix(quote)?;
    if inner.is_empty() || inner.contains(quote) || inner.starts_with('~') {
        return None;
    }
    if quote == '"' && inner.starts_with('$') {
        let relative = plain_home_relative(inner)?;
        return Some(format!("{HOME_STAND_IN}/{relative}"));
    }
    let literal = !inner.starts_with('-')
        && inner
            .chars()
            .all(|value| value.is_ascii_alphanumeric() || "._-/+@%,=:".contains(value));
    literal.then(|| inner.to_owned())
}

/// The part of `target` after a plain home prefix, or `None` when the target
/// is not a plain home path.
fn plain_home_relative(target: &str) -> Option<&str> {
    static HOME: OnceLock<Regex> = OnceLock::new();
    let prefix = HOME
        .get_or_init(|| Regex::new(r"^(?:~|\$HOME|\$\{HOME\})/").expect("home redirect prefix"))
        .find(target)?;
    let relative = &target[prefix.end()..];
    let components: Vec<&str> = relative.split('/').collect();
    let literal = relative
        .chars()
        .all(|value| value.is_ascii_alphanumeric() || "._-/+@%,=:".contains(value));
    let plain = literal
        && !relative.is_empty()
        && !relative.ends_with('/')
        && components
            .iter()
            .all(|component| !component.is_empty() && !component.starts_with('.'))
        && !LAUNCH_FOLDERS.contains(&components[0].to_ascii_lowercase().as_str())
        && !crate::pretool::sensitive_read_path_argument(relative)
        && !crate::pretool::sensitive_read_path_argument(target);
    plain.then_some(relative)
}

#[cfg(test)]
mod tests {
    use super::{plain_home_relative, plain_target, with_plain_home_targets};

    #[test]
    fn a_wholly_quoted_literal_target_is_read_as_the_path_the_shell_opens() {
        for (target, path) in [
            ("\"./pr.json\"", "./pr.json"),
            ("'out.log'", "out.log"),
            ("\"notes/today.md\"", "notes/today.md"),
            ("\"$HOME/notes.txt\"", "/guard-home/notes.txt"),
            ("\"${HOME}/work/pr.json\"", "/guard-home/work/pr.json"),
            ("~/notes.txt", "/guard-home/notes.txt"),
        ] {
            assert_eq!(plain_target(target).as_deref(), Some(path), "{target}");
        }
        for target in [
            "\"\"",
            "''",
            "\"~/notes.txt\"",
            "'~/notes.txt'",
            "'$HOME/notes.txt'",
            "\"$HOME/.zshrc\"",
            "\"$OUT\"",
            "\"$(cat name)\"",
            "\"a b.json\"",
            "\"a*b\"",
            "\"-n\"",
            "\"pr.json",
            "\"pr\".json",
            "\"a\"b\"",
            "'a'\"b\"",
            "pr.json",
        ] {
            assert_eq!(plain_target(target), None, "{target}");
        }
    }

    #[test]
    fn only_plain_home_targets_are_read_as_paths() {
        for (target, relative) in [
            ("~/notes.txt", "notes.txt"),
            ("$HOME/pr.json", "pr.json"),
            ("${HOME}/work/out.log", "work/out.log"),
            ("~/Downloads/report-2.csv", "Downloads/report-2.csv"),
        ] {
            assert_eq!(plain_home_relative(target), Some(relative), "{target}");
        }
        for target in [
            "~",
            "~/",
            "~/.zshrc",
            "~/.claude/settings.json",
            "~/work/.env",
            "~/work/../.profile",
            "~/Library/LaunchAgents/x.plist",
            "~/library/LaunchAgents/x.plist",
            "~/bin/tool",
            "~/Applications/x",
            "~/id_rsa",
            "~/credentials.json",
            "~/$(name)",
            "~/a*b",
            "\"$HOME/notes.txt\"",
            "'~/notes.txt'",
            "~other/notes.txt",
            "./notes.txt",
        ] {
            assert_eq!(plain_home_relative(target), None, "{target}");
        }
    }

    #[test]
    fn a_plain_home_redirect_is_rewritten_and_others_are_left() {
        assert_eq!(
            with_plain_home_targets("gh pr view 12 > ~/pr.json && echo x >> ~/.zshrc").as_deref(),
            Some("gh pr view 12 > /guard-home/pr.json && echo x >> ~/.zshrc")
        );
        assert_eq!(
            with_plain_home_targets("echo '> ~/notes.txt' > out.log"),
            None
        );
        assert_eq!(with_plain_home_targets("echo x >> ~/.zshrc"), None);
    }
}
