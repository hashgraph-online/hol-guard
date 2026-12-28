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
/// counts. The names alone do not show it, and neither do two files that name
/// each other: a real repository has to have the worktree registered.
pub fn sandbox_write_rule(root: &Path) -> fn(&Path) -> bool {
    let worktree = root
        .ancestors()
        .find(|folder| kept_by_an_agent(folder) && registered(folder));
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

/// Whether a repository has `folder` as a linked worktree: they name each other,
/// the repository is one Git can open, and its entry says what is checked out.
fn registered(folder: &Path) -> bool {
    linked_worktree_dirs(folder).is_some_and(|(common, admin)| {
        head(&common)
            && head(&admin)
            && ["objects", "refs"].iter().all(|name| {
                common
                    .join(name)
                    .symlink_metadata()
                    .is_ok_and(|found| found.is_dir())
            })
    })
}

/// Whether the Git folder `git` has a `HEAD` that names a branch or a commit.
fn head(git: &Path) -> bool {
    let file = git.join("HEAD");
    let plain = |found: std::fs::Metadata| found.is_file() && found.len() <= 4096;
    file.symlink_metadata().is_ok_and(plain)
        && std::fs::read_to_string(file).is_ok_and(|text| {
            let text = text.trim_end();
            text.starts_with("ref: refs/")
                || (matches!(text.len(), 40 | 64) && text.bytes().all(|b| b.is_ascii_hexdigit()))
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

    fn git(folder: &Path, arguments: &[&str]) {
        let nowhere = folder.join("no-git-config");
        let status = std::process::Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
            .args(["-c", "commit.gpgsign=false"])
            .args(arguments)
            .current_dir(folder)
            .env("GIT_CONFIG_GLOBAL", nowhere)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "{arguments:?}");
    }

    fn plain(path: &Path) -> String {
        path.to_str().unwrap().replace(r"\\?\", "")
    }

    fn application() -> (tempfile::TempDir, std::path::PathBuf) {
        let above = tempfile::Builder::new().prefix("rule").tempdir().unwrap();
        let app = fs::canonicalize(above.path()).unwrap().join("app");
        fs::create_dir_all(&app).unwrap();
        (above, app)
    }

    #[test]
    fn a_worktree_git_made_is_a_project() {
        for folder in ["worktrees", "WorkTrees"] {
            let (_above, app) = application();
            git(&app, &["init", "--quiet"]);
            git(&app, &["commit", "--quiet", "--allow-empty", "-m", "one"]);
            let worktree = app.join(".claude").join(folder).join("one");
            let add = ["worktree", "add", "--quiet", "--detach"];
            git(&app, &[&add[..], &[plain(&worktree).as_str()]].concat());
            fs::create_dir_all(worktree.join("docs")).unwrap();
            fs::create_dir_all(worktree.join(".vscode")).unwrap();
            assert!(!whole(&worktree));
            assert!(!whole(&worktree.join("docs")));
            assert!(whole(&worktree.join(".vscode")));

            // The entry Git keeps for it is gone or says nothing.
            let entry = app.join(".git/worktrees/one/HEAD");
            fs::write(&entry, "nothing\n").unwrap();
            assert!(whole(&worktree));
            fs::remove_file(&entry).unwrap();
            assert!(whole(&worktree));
        }
    }

    #[test]
    fn files_that_only_name_each_other_make_no_worktree() {
        let (_above, app) = application();
        let worktree = app.join(".claude/worktrees/one");
        fs::create_dir_all(&worktree).unwrap();
        // A folder that only has the right name.
        assert!(whole(&worktree));

        let admin = app.join(".git/worktrees/one");
        fs::create_dir_all(&admin).unwrap();
        fs::write(
            worktree.join(".git"),
            format!("gitdir: {}\n", plain(&admin)),
        )
        .unwrap();
        fs::write(admin.join("commondir"), "../..\n").unwrap();
        // The other side names another worktree.
        fs::write(admin.join("gitdir"), format!("{}\n", plain(&app))).unwrap();
        assert!(whole(&worktree));

        let back = format!("{}\n", plain(&worktree.join(".git")));
        fs::write(admin.join("gitdir"), back).unwrap();
        assert!(linked_worktree_dirs(&worktree).is_some());
        assert!(whole(&worktree));
        // Nor does it with an entry but no repository around it.
        fs::write(admin.join("HEAD"), "ref: refs/heads/one\n").unwrap();
        assert!(whole(&worktree));
    }
}
