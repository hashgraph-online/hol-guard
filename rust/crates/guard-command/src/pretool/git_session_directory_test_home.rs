//! A home with a small repository in it, for the tests of the session rule.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// `home/app`, a repository with `src/deep` and `lib`, beside
/// `home/.local/lib`.
pub(in crate::pretool) struct Home(pub PathBuf);

impl Home {
    pub fn new(label: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("guard-git-session-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("home")).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        let home = Self(fs::canonicalize(root).unwrap());
        for folder in [".local/lib", "app/src/deep", "app/lib"] {
            home.folder(folder);
        }
        home.repository("app");
        home
    }

    pub fn path(&self) -> PathBuf {
        self.0.join("home")
    }

    pub fn at(&self, name: &str) -> PathBuf {
        self.path().join(name)
    }

    /// A folder no other user can write, whatever the test's umask is.
    pub fn folder(&self, name: &str) {
        let folder = self.at(name);
        fs::create_dir_all(&folder).unwrap();
        for folder in folder.ancestors().take_while(|path| *path != self.0) {
            fs::set_permissions(folder, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    /// The records of a repository in `name`.
    pub fn repository(&self, name: &str) {
        let git = self.at(name).join(".git");
        fs::create_dir_all(&git).unwrap();
        fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(git.join("config"), "[core]\n\tbare = false\n").unwrap();
    }

    /// A worktree of `repository` in `name`, registered both ways.
    pub fn linked_worktree(&self, repository: &str, name: &str) -> PathBuf {
        self.folder(name);
        let root = self.at(name);
        let label = Path::new(name).file_name().unwrap();
        let record = self.at(repository).join(".git/worktrees").join(label);
        fs::create_dir_all(&record).unwrap();
        fs::write(record.join("commondir"), "../..\n").unwrap();
        let marker = root.join(".git");
        fs::write(record.join("gitdir"), format!("{}\n", marker.display())).unwrap();
        fs::write(&marker, format!("gitdir: {}\n", record.display())).unwrap();
        root
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
