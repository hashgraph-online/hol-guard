//! Which files below a sandbox root a sandboxed run may not change.
use crate::{pretool::linked_worktree_dirs, sandbox_write_protected};
use std::path::{Component, Path};

/// [`sandbox_write_protected`] for the paths of the sandbox root `root`. A root
/// that is itself such a folder, or lies in one, is loaded as a whole, and a
/// path below it no longer shows that, so nothing in it may change. The same
/// goes for the halves of `.github/workflows`.
///
/// Agents keep their linked worktrees in `<their folder>/worktrees`. Those are
/// ordinary projects, so for one of them only what follows its own folder
/// counts. The names alone do not show it: the repository has to know the
/// worktree, and the worktree the repository.
pub fn sandbox_write_rule(root: &Path) -> fn(&Path) -> bool {
    let worktree = root
        .ancestors()
        .find(|folder| kept_by_an_agent(folder) && linked_worktree_dirs(folder).is_some());
    let below = worktree
        .and_then(|folder| root.strip_prefix(folder).ok())
        .unwrap_or(root);
    let names: std::path::PathBuf = below
        .components()
        .filter(|part| matches!(part, Component::Normal(_)))
        .collect();
    if sandbox_write_protected(&names) {
        |_| true
    } else if below
        .file_name()
        .is_some_and(|name| name.eq_ignore_ascii_case(".github"))
    {
        |path| sandbox_write_protected(&Path::new(".github").join(path))
    } else {
        sandbox_write_protected
    }
}

/// Whether `folder` lies below a `worktrees` folder in a protected one.
fn kept_by_an_agent(folder: &Path) -> bool {
    folder.ancestors().skip(1).any(|above| {
        above
            .file_name()
            .is_some_and(|name| name.eq_ignore_ascii_case("worktrees"))
            && above
                .parent()
                .and_then(Path::file_name)
                .is_some_and(|name| sandbox_write_protected(Path::new(name)))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn whole(root: &Path) -> bool {
        let rule = sandbox_write_rule(root);
        assert!(rule(Path::new("AGENTS.md")), "{root:?}");
        rule(Path::new("notes.txt"))
    }

    #[test]
    fn a_root_in_a_protected_folder_is_protected_whole() {
        for (root, expected) in [
            ("/w/app/.vscode", true),
            ("/w/app/.claude/skills/one", true),
            ("/w/app/.github/workflows", true),
            ("/w/.vscode/.github", true),
            ("/w/app/.github", false),
            ("/w/app", false),
        ] {
            assert_eq!(whole(Path::new(root)), expected, "{root}");
        }
    }

    #[test]
    fn a_github_folder_as_the_root_keeps_its_workflows() {
        let rule = sandbox_write_rule(Path::new("/w/app/.github"));
        for (path, expected) in [
            ("workflows/build.yml", true),
            ("hooks/a.json", true),
            ("dependabot.yml", false),
            ("docs/workflows/build.yml", false),
        ] {
            assert_eq!(rule(Path::new(path)), expected, "{path}");
        }
        let rule = sandbox_write_rule(Path::new("/w/app"));
        assert!(!rule(Path::new("workflows/build.yml")));
    }

    #[test]
    fn a_worktree_is_a_project_only_when_its_repository_knows_it() {
        for folder in ["worktrees", "WorkTrees"] {
            known_only_by_its_repository(folder);
        }
    }

    fn known_only_by_its_repository(folder: &str) {
        let above = tempfile::Builder::new().prefix("rule").tempdir().unwrap();
        let above = fs::canonicalize(above.path()).unwrap();
        let app = above.join("app");
        let worktree = app.join(".claude").join(folder).join("one");
        fs::create_dir_all(worktree.join("docs")).unwrap();
        fs::create_dir_all(worktree.join(".vscode")).unwrap();
        // A folder that only has the right name.
        assert!(whole(&worktree));

        let admin = app.join(".git/worktrees/one");
        fs::create_dir_all(&admin).unwrap();
        let link = |path: &Path| path.to_str().unwrap().replace(r"\\?\", "");
        fs::write(worktree.join(".git"), format!("gitdir: {}\n", link(&admin))).unwrap();
        fs::write(admin.join("commondir"), "../..\n").unwrap();
        // The repository names another worktree.
        fs::write(admin.join("gitdir"), format!("{}\n", link(&app))).unwrap();
        assert!(whole(&worktree));

        let back = format!("{}\n", link(&worktree.join(".git")));
        fs::write(admin.join("gitdir"), back).unwrap();
        assert!(!whole(&worktree));
        assert!(!whole(&worktree.join("docs")));
        assert!(whole(&worktree.join(".vscode")));
    }
}
