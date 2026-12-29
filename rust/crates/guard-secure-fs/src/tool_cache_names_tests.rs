use super::own_cache_file_allowed;
use std::path::{Path, PathBuf};

fn allowed(path: &str) -> bool {
    allowed_in(Path::new("/guard-no-such-home"), path)
}

fn allowed_in(home: &Path, path: &str) -> bool {
    let names: Vec<String> = path.split('/').map(str::to_lowercase).collect();
    own_cache_file_allowed(&names, &home.join(path))
}

/// A home of its own, removed when the test ends or fails.
struct TemporaryHome(PathBuf);

impl TemporaryHome {
    fn new() -> Self {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("guard-tool-cache-{}-{stamp}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for TemporaryHome {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_file_in_a_repository_below_the_cache_keeps_the_repository_rule() {
    let home = TemporaryHome::new();
    let home = home.0.as_path();
    let file = ".cache/release-check/main/src/run.log";
    std::fs::create_dir_all(home.join(file).parent().unwrap()).unwrap();
    assert!(allowed_in(home, file));
    for folder in [
        ".cache",
        ".cache/release-check",
        ".cache/release-check/main",
        ".cache/release-check/main/src",
    ] {
        let marker = home.join(folder).join(".git");
        std::fs::write(&marker, "gitdir: elsewhere\n").unwrap();
        assert!(!allowed_in(home, file), "{folder}");
        std::fs::remove_file(&marker).unwrap();
    }
}

#[test]
fn text_a_tool_wrote_in_its_own_cache_is_read() {
    for path in [
        ".cache/release-check/run.log",
        ".cache/release-check/2026/run.log",
        ".cache/release-check/notes.md",
        ".cache/release-check/steps.sh",
        ".cache/release-check/collect.py",
    ] {
        assert!(allowed(path), "{path}");
    }
}

#[test]
fn a_store_a_state_file_or_a_fetched_cache_keeps_its_review() {
    for path in [
        ".cache/run.log",
        ".cache/release-check/session.json",
        ".cache/release-check/state.db",
        ".cache/release-check/token",
        ".cache/release-check/token.txt",
        ".cache/release-check/credentials.txt",
        ".cache/release-check/.private/run.log",
        ".cache/release-check/.run.log",
        ".cache/git/credential/socket",
        ".cache/huggingface/token.txt",
        ".cache/pip/http/page.txt",
        ".cache/uv/archive/setup.py",
        ".cache/claude/run.log",
        ".cache/codex/run.log",
        ".cache/release-check/cache/run.log",
        ".cache/release-check/.ssh/notes.md",
        ".config/.cache/release-check/run.log",
        ".codex/cache/run.log",
    ] {
        assert!(!allowed(path), "{path}");
    }
}
