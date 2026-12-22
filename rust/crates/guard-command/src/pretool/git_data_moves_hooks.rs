//! The folder Git runs a workspace's hooks from, and what takes it away.

use std::path::{Component, Path, PathBuf};

pub(super) struct Hooks {
    folders: Vec<PathBuf>,
    /// Whether the command names a part of the path to one of them.
    mentioned: bool,
    /// Git's own entry, which says where the hooks are.
    git: PathBuf,
}

impl Hooks {
    pub(super) fn of(workspace: &Path, text: &str) -> Self {
        let root = workspace
            .canonicalize()
            .unwrap_or_else(|_| workspace.to_path_buf());
        let named = crate::pretool::post_merge_hook::hooks_folders(std::iter::once(&root));
        let mut folders: Vec<PathBuf> = named
            .iter()
            .filter_map(|folder| folder.canonicalize().ok())
            .collect();
        folders.extend(named);
        let mentioned = folders.iter().any(|folder| {
            let below = folder.strip_prefix(&root).unwrap_or(Path::new(""));
            // Git's own folder is looked for by its name, not by `hooks`.
            let own = below.components().any(super::is_dot_git);
            (own && super::names_git_folder(text))
                || (!own
                    && below.components().any(|part| {
                        matches!(part, Component::Normal(part)
                            if part.to_str().is_some_and(|part| text.contains(part)))
                    }))
        });
        let git = root.join(".git");
        Self {
            folders,
            mentioned,
            git,
        }
    }

    /// Whether moving one of `sources`, named from `place`, moves the hooks:
    /// their folder, a folder it is in or something in it.
    pub(super) fn any_taken(&self, sources: &[&str], place: Option<&Path>) -> bool {
        !self.folders.is_empty() && sources.iter().any(|source| self.taken(source, place))
    }

    fn taken(&self, source: &str, place: Option<&Path>) -> bool {
        // A name only the shell or the runner knows.
        let unknown = source.starts_with('~') || source.contains(['$', '`']);
        let Some(place) = place.filter(|_| !unknown && !source.contains("{}")) else {
            return self.mentioned;
        };
        let parts: Vec<&str> = source.split('/').collect();
        let plain = parts
            .iter()
            .position(|part| part.contains(['*', '?', '[', '{']))
            .unwrap_or(parts.len());
        let start = match (plain, source.starts_with('/')) {
            (0, _) => place.to_path_buf(),
            (1, true) => PathBuf::from("/"),
            _ => place.join(parts[..plain].join("/")),
        };
        let Ok(start) = start.canonicalize() else {
            return false;
        };
        let patterns: Vec<&str> = parts[plain..]
            .iter()
            .copied()
            .filter(|part| !part.is_empty())
            .collect();
        if patterns.is_empty() && start == self.git {
            return true;
        }
        self.folders.iter().any(|folder| {
            if start.starts_with(folder) {
                return true;
            }
            folder.strip_prefix(&start).is_ok_and(|below| {
                let names = below.components().map(|part| part.as_os_str());
                patterns
                    .iter()
                    .zip(names)
                    .all(|(pattern, name)| name.to_str().is_none_or(|name| may_name(pattern, name)))
            })
        })
    }
}

/// Whether the shell may turn `pattern` into `name`. A set or a brace counts
/// as anything from there on.
fn may_name(pattern: &str, name: &str) -> bool {
    if name.starts_with('.') && pattern.starts_with(['*', '?']) {
        return false;
    }
    fits(pattern.as_bytes(), name.as_bytes())
}

fn fits(pattern: &[u8], name: &[u8]) -> bool {
    match (pattern.split_first(), name.split_first()) {
        (None, None) => true,
        (Some((b'[' | b'{', _)), _) => true,
        (Some((b'*', rest)), None) => fits(rest, name),
        (Some((b'*', rest)), Some((_, shorter))) => fits(rest, name) || fits(pattern, shorter),
        (Some((b'?', rest)), Some((_, shorter))) => fits(rest, shorter),
        (Some((letter, rest)), Some((other, shorter))) => {
            letter.eq_ignore_ascii_case(other) && fits(rest, shorter)
        }
        _ => false,
    }
}
