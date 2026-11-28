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
//! and credential folders, launch agents, quoted or computed targets keep the
//! evaluation failure and its block. This reading only decides whether the
//! redirect shape is reviewable; the command that runs is the raw text.

use std::sync::OnceLock;

use regex::Regex;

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
        let Some(relative) = plain_home_relative(target) else {
            continue;
        };
        let replacement = format!(
            "{}{}{HOME_STAND_IN}/{relative}",
            redirect.operator,
            &rest[..rest.len() - target.len()]
        );
        chars
            .splice(redirect.start..redirect.end, replacement.chars())
            .for_each(drop);
        found = true;
    }
    found.then(|| chars.into_iter().collect())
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
    use super::{plain_home_relative, with_plain_home_targets};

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
