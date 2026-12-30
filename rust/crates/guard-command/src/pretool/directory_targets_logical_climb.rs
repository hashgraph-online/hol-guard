//! `cd ..` after a `cd` through a link.
//!
//! The shell keeps the path it was given. After `cd ~/current`, where
//! `current` links to `~/releases/7`, `cd ..` goes back to `~` and not to
//! `~/releases`. The directory proofs carry the resolved directory from one
//! `cd` to the next, so a climb out of it would be read in the wrong folder.

use super::super::PathContext;
use crate::CanonicalCommandV1;
use std::path::{Component, Path};

/// Whether a later `cd` of `model` climbs past the part of an earlier one that
/// its spelling and its resolved directory share.
///
/// `cd ~/current/src; cd ..` stays below the link and is the same folder read
/// either way. The order is what counts, not which `cd` succeeds, so this may
/// answer yes for a climb the shell takes from somewhere else.
pub(crate) fn climbs_through_a_link(model: &CanonicalCommandV1, context: PathContext<'_>) -> bool {
    // How far up a climb may still go, or `None` before any link.
    let mut room: Option<usize> = None;
    for segment in &model.segments {
        if segment.executable.as_deref() != Some("cd") {
            continue;
        }
        let Some(target) = segment.arguments.last() else {
            continue;
        };
        let climbs = Path::new(target)
            .components()
            .filter(|component| matches!(component, Component::ParentDir))
            .count();
        if climbs > 0 {
            if let Some(left) = room {
                let Some(left) = left.checked_sub(climbs) else {
                    return true;
                };
                room = Some(left);
            }
        }
        if let Some(shared) = shared_with_resolved(target, context) {
            room = Some(room.map_or(shared, |left| left.min(shared)));
        }
    }
    false
}

/// How many folders up from `target` its spelling still names the parent of
/// the directory it resolves to, or `None` when it does all the way up. A
/// relative target answers `None`: its proof refuses a link on the way.
fn shared_with_resolved(target: &str, context: PathContext<'_>) -> Option<usize> {
    let target = super::git_bash::drive_reading(target, context.cwd.map(Path::new));
    let tilde = super::home_variable::tilde_spelling(&target);
    let target = tilde.as_deref().unwrap_or(&target);
    let expanded;
    let spelled = if target.starts_with('~') {
        let Some(path) = super::super::read_paths::expand_home_read_path(target, context.home_dir)
        else {
            return Some(0);
        };
        expanded = path;
        Path::new(&expanded)
    } else {
        Path::new(target)
    };
    if !spelled.has_root() {
        return None;
    }
    let Ok(resolved) = std::fs::canonicalize(spelled) else {
        return Some(0);
    };
    let mut parents = resolved.ancestors().skip(1);
    for (shared, spelled) in spelled.ancestors().skip(1).enumerate() {
        let same = std::fs::canonicalize(spelled)
            .is_ok_and(|parent| parents.next() == Some(parent.as_path()));
        if !same {
            return Some(shared);
        }
    }
    None
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn climbs(root: &Path, command: &str) -> bool {
        let command = command.replace("ROOT", root.to_str().unwrap());
        let request = serde_json::from_value(serde_json::json!({ "command": command })).unwrap();
        let model = crate::parse_command(&request).unwrap();
        let context = PathContext {
            cwd: root.to_str(),
            home_dir: root.to_str(),
            ..Default::default()
        };
        climbs_through_a_link(&model, context)
    }

    #[test]
    fn a_climb_is_followed_only_below_the_last_link() {
        let root = std::env::temp_dir().join(format!("logical-climb-{}", std::process::id()));
        std::fs::create_dir_all(root.join("releases/7/src")).unwrap();
        let root = std::fs::canonicalize(root).unwrap();
        let _ = std::os::unix::fs::symlink(root.join("releases/7"), root.join("current"));
        for command in [
            "cd ROOT/current && ls; cd .. && ls",
            "cd ~/current && ls; cd .. && ls",
            "cd $HOME/current && ls; cd ../releases && ls",
            "cd ROOT/current/src && ls; cd ../.. && ls",
            "cd ROOT/current/src && ls; cd .. && ls; cd .. && ls",
            "cd ROOT/current && ls; cd ./src && ls; cd ../.. && ls",
            "cd ROOT/missing && ls; cd .. && ls",
        ] {
            assert!(climbs(&root, command), "{command}");
        }
        for command in [
            "cd ROOT/releases/7 && ls; cd .. && ls",
            "cd ROOT/current && ls; cd ROOT/releases && ls",
            "cd ROOT/current/src && ls; cd .. && ls",
            "cd .. && ls; cd ROOT/current && ls",
            "cd ./releases && ls; cd .. && ls",
        ] {
            assert!(!climbs(&root, command), "{command}");
        }
        std::fs::remove_dir_all(root).unwrap();
    }
}
