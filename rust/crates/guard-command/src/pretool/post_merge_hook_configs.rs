//! The configuration files Git reads for one repository. `config.worktree`
//! counts only when the shared `config` turns `extensions.worktreeConfig` on.

use super::linux_box::{box_config, git_rejects};
use super::*;

pub(super) enum Counted {
    /// Git refuses the repository, so it runs no hook.
    Rejected,
    /// The files Git reads with their texts, the shared one first.
    Files(Vec<(PathBuf, String)>),
}

/// `directories` are the repository's Git directories, its shared one first
/// and the work tree's own last. `None` when what Git reads is unknown.
pub(super) fn counted_configs(directories: &[PathBuf]) -> Option<Counted> {
    let shared = directories.first()?.join("config");
    let text = read(&shared)?.unwrap_or_default();
    if git_rejects(&text) {
        return Some(Counted::Rejected);
    }
    let enabled = worktree_config(&text)?;
    let mut files = vec![(shared, text)];
    if enabled {
        let own = directories.last()?.join("config.worktree");
        if let Some(text) = read(&own)? {
            if git_rejects(&text) {
                return Some(Counted::Rejected);
            }
            files.push((own, text));
        }
    }
    Some(Counted::Files(files))
}

/// The text of a configuration file without the byte-order mark Git skips.
fn read(path: &Path) -> Option<Option<String>> {
    let Some(bytes) = box_config(path).ok()? else {
        return Some(None);
    };
    if bytes.contains(&0) {
        return None;
    }
    let text = String::from_utf8_lossy(&bytes);
    Some(Some(
        text.strip_prefix('\u{feff}').unwrap_or(&text).to_owned(),
    ))
}

/// `extensions.worktreeConfig` as Git reads it, the last value winning.
/// `None` when it cannot be read for certain.
fn worktree_config(text: &str) -> Option<bool> {
    crate::pretool::config_memo::parsed("worktree_config", text, read_worktree_config)
}

fn read_worktree_config(text: &str) -> Option<bool> {
    // Refuses the forms whose lines cannot be told apart.
    entries(text)?;
    let mut extensions = false;
    let mut enabled = false;
    for line in text.lines().map(str::trim) {
        if let Some(header) = line.strip_prefix('[') {
            extensions = header
                .split_once(']')?
                .0
                .trim()
                .eq_ignore_ascii_case("extensions");
            continue;
        }
        if !extensions {
            continue;
        }
        let (key, value) = match line.split_once('=') {
            Some((key, value)) => (key, Some(value)),
            None => (line, None),
        };
        let key = key.split(['#', ';']).next().unwrap_or_default().trim();
        if !key.eq_ignore_ascii_case("worktreeconfig") {
            continue;
        }
        enabled = match value {
            // A key with no `=` is true.
            None => true,
            Some(value) => boolean(value)?,
        };
    }
    Some(enabled)
}

fn boolean(value: &str) -> Option<bool> {
    let value = value.split(['#', ';']).next().unwrap_or_default().trim();
    let value = value
        .strip_prefix('"')
        .and_then(|inner| inner.strip_suffix('"'))
        .unwrap_or(value);
    match value.to_ascii_lowercase().as_str() {
        "true" | "yes" | "on" | "1" => Some(true),
        "false" | "no" | "off" | "0" | "" => Some(false),
        _ => None,
    }
}
