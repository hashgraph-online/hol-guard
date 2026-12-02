//! A `config.worktree` beside the repository's `config`: the sandbox reads
//! it for helpers as Git would, instead of keeping every command at review.
use super::write_denials_from;
use std::path::{Path, PathBuf};

fn workspace_write_denials(workspace: &Path, home: Option<&Path>) -> Option<Vec<PathBuf>> {
    let user = home.unwrap();
    write_denials_from(workspace, home, vec![user.join(".gitconfig")])
}

fn scratch(name: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("guard-wgcw-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("home")).unwrap();
    std::fs::create_dir_all(root.join("repo")).unwrap();
    root.canonicalize().unwrap()
}

#[test]
fn worktree_config_is_read_for_helpers_too() {
    let root = scratch("worktree");
    let (home, repo) = (root.join("home"), root.join("repo"));
    std::fs::create_dir_all(repo.join(".git")).unwrap();
    std::fs::write(repo.join(".git/config"), "[core]\n\tbare = false\n").unwrap();
    assert_eq!(workspace_write_denials(&repo, Some(&home)), Some(vec![]));
    // An empty one, as `git sparse-checkout` and per-worktree settings leave
    // behind, names no helper.
    let worktree = repo.join(".git/config.worktree");
    std::fs::write(&worktree, "").unwrap();
    assert_eq!(workspace_write_denials(&repo, Some(&home)), Some(vec![]));
    std::fs::write(&worktree, "[core]\n\tsparseCheckout = true\n").unwrap();
    assert_eq!(workspace_write_denials(&repo, Some(&home)), Some(vec![]));
    // A hook directory it names is denied like one in `config`.
    std::fs::write(&worktree, "[core]\n\thooksPath = h\n").unwrap();
    assert_eq!(
        workspace_write_denials(&repo, Some(&home)),
        Some(vec![repo.join("h")])
    );
    // An include it makes is not followed, so the command keeps the review.
    std::fs::write(&worktree, "[include]\n\tpath = /dev/null\n").unwrap();
    assert_eq!(workspace_write_denials(&repo, Some(&home)), None);
    // So does one this reader cannot read as plain text.
    std::fs::write(&worktree, "[core]\n\0").unwrap();
    assert_eq!(workspace_write_denials(&repo, Some(&home)), None);
    #[cfg(unix)]
    {
        std::fs::remove_file(&worktree).unwrap();
        std::fs::write(root.join("elsewhere"), "").unwrap();
        std::os::unix::fs::symlink(root.join("elsewhere"), &worktree).unwrap();
        assert_eq!(workspace_write_denials(&repo, Some(&home)), None);
    }
    let _ = std::fs::remove_dir_all(&root);
}
