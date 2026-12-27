//! A live workspace, a scratch directory and a journal to try a run on.
use super::*;
use std::sync::{Mutex, MutexGuard, PoisonError};

pub(super) struct Bench {
    pub(super) live: tempfile::TempDir,
    pub(super) scratch: tempfile::TempDir,
    pub(super) journal: tempfile::TempDir,
    _turn: MutexGuard<'static, ()>,
}

/// One bench at a time. Each syncs many small files, and all of them at once
/// slow the disk enough that tests elsewhere in this binary miss their own
/// deadlines.
static TURN: Mutex<()> = Mutex::new(());

pub(super) fn withheld(path: &Path) -> bool {
    path.components()
        .any(|part| part.as_os_str().eq_ignore_ascii_case(".env"))
}

pub(super) fn write(root: &Path, relative: &str, text: &str) {
    let path = root.join(relative);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

/// Every file below a root with its content, and every directory.
pub(super) fn tree(root: &Path) -> Vec<(String, Option<String>)> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            let name = path.strip_prefix(root).unwrap().to_string_lossy();
            let content = path.is_file().then(|| fs::read_to_string(&path).unwrap());
            found.push((name.replace('\\', "/"), content));
            if path.is_dir() {
                pending.push(path);
            }
        }
    }
    found.sort();
    found
}

pub(super) fn command(verb: &[&str], link: &Path, target: &Path) {
    let made = Command::new("cmd")
        .args(["/C", "mklink"])
        .args(verb)
        .arg(link)
        .arg(target)
        .output()
        .unwrap();
    assert!(made.status.success());
}

pub(super) fn crash() -> Hold {
    Hold::Io(std::io::Error::other("stopped by the test"))
}

impl Bench {
    pub(super) fn new(files: &[(&str, &str)]) -> Bench {
        let turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
        let bench = Bench {
            live: tempfile::tempdir().unwrap(),
            scratch: tempfile::tempdir().unwrap(),
            journal: tempfile::tempdir().unwrap(),
            _turn: turn,
        };
        for (path, text) in files {
            write(bench.live.path(), path, text);
        }
        bench
    }

    pub(super) fn try_stage(&self, budget: Budget) -> Result<Layer> {
        let roots = [self.live.path().to_path_buf()];
        Layer::stage(self.scratch.path(), &roots, &withheld, budget)
    }

    pub(super) fn stage(&self) -> (Layer, PathBuf) {
        let layer = self.try_stage(Budget::default()).unwrap();
        let copy = layer.inside(self.live.path()).unwrap();
        (layer, copy)
    }

    pub(super) fn copy_back(&self, layer: &Layer) -> std::result::Result<CopiedBack, Stopped> {
        layer.copy_back(self.journal.path(), &withheld)
    }

    pub(super) fn restore(&self, call: &str) -> Restored {
        let roots = [self.live.path().to_path_buf()];
        restore(self.journal.path(), call, &roots, &Budget::default()).unwrap()
    }

    /// Runs `change` on the copy and requires that nothing comes back.
    pub(super) fn refused(&self, change: impl FnOnce(&Path)) -> Hold {
        let (layer, copy) = self.stage();
        let before = tree(self.live.path());
        write(&copy, "ordinary.txt", "ordinary");
        change(&copy);
        let stopped = self.copy_back(&layer).unwrap_err();
        assert_eq!((stopped.applied, &stopped.call), (0, &None));
        assert_eq!(tree(self.live.path()), before);
        assert!(calls(self.journal.path()).unwrap().is_empty());
        stopped.hold
    }
}
