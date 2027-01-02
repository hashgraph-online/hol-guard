//! Works through the files of a tree on a few threads.
//!
//! Opening, checking and reading each of a few thousand small files is what
//! takes the time in a copy or a survey. The caller lists the tree on its own
//! thread, which settles every name, and hands over the files alone.
use crate::bound_fs::{self, Directory};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// Threads that read files, however many processors there are.
const MAX_READERS: usize = 8;
/// A thread is only started for at least this many files.
const FILES_PER_READER: usize = 32;

/// What `work` made of each file, in the order of `files`. The first error
/// stops the rest; of several, the one for the earliest file is returned.
pub(super) fn each<T: Send, E: Send + From<io::Error>>(
    files: &[PathBuf],
    work: impl Fn(&Path) -> Result<T, E> + Sync,
) -> Result<Vec<T>, E> {
    let next = AtomicUsize::new(0);
    let stop = AtomicBool::new(false);
    let share = || -> Result<Vec<(usize, T)>, (usize, E)> {
        let mut done = Vec::new();
        while !stop.load(Ordering::Relaxed) {
            let index = next.fetch_add(1, Ordering::Relaxed);
            let Some(file) = files.get(index) else {
                break;
            };
            match work(file) {
                Ok(made) => done.push((index, made)),
                Err(error) => {
                    stop.store(true, Ordering::Relaxed);
                    return Err((index, error));
                }
            }
        }
        Ok(done)
    };
    let readers = std::thread::available_parallelism()
        .map_or(1, usize::from)
        .min(MAX_READERS)
        .min(files.len() / FILES_PER_READER);
    let mut shares = std::thread::scope(|scope| {
        // A thread that cannot be started leaves its share to the others.
        let others: Vec<_> = (1..readers)
            .filter_map(|_| std::thread::Builder::new().spawn_scoped(scope, share).ok())
            .collect();
        let mut shares = vec![share()];
        shares.extend(others.into_iter().map(|other| {
            other.join().unwrap_or_else(|_| {
                let error = io::Error::other("a thread reading files failed");
                Err((usize::MAX, error.into()))
            })
        }));
        shares
    });
    shares.sort_by_key(|share| share.as_ref().err().map_or(usize::MAX, |error| error.0));
    let mut made = Vec::with_capacity(files.len());
    for share in shares {
        made.extend(share.map_err(|(_, error)| error)?);
    }
    made.sort_by_key(|(index, _)| *index);
    Ok(made.into_iter().map(|(_, made)| made).collect())
}

/// Bytes that several threads may still read between them.
pub(super) struct Bytes {
    used: AtomicUsize,
    max: usize,
}

impl Bytes {
    pub(super) fn new(used: usize, max: usize) -> Self {
        Self {
            used: AtomicUsize::new(used),
            max,
        }
    }

    /// Takes `size` bytes, or returns false when they do not fit.
    pub(super) fn take(&self, size: usize) -> bool {
        let before = self.used.fetch_add(size, Ordering::Relaxed);
        before.saturating_add(size) <= self.max
    }

    pub(super) fn used(self) -> usize {
        self.used.into_inner()
    }
}

/// The size and digest of the file `path` below `root`, or `None` when it
/// does not fit in `bytes`. One bound open refuses links, holds every folder
/// above the file and lets nobody write to it, so what was judged is what was
/// read. A file with a second name is an error.
pub(super) fn digest(
    root: &Directory,
    path: &Path,
    bytes: &Bytes,
) -> io::Result<Option<(u64, String)>> {
    let mut file = root.open_below(path)?;
    let len = file.metadata()?.len();
    match usize::try_from(len) {
        Ok(size) if bytes.take(size) => {
            bound_fs::digest_file(&mut file, size).map(|digest| Some((len, digest)))
        }
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(count: usize) -> Vec<PathBuf> {
        (0..count).map(|index| index.to_string().into()).collect()
    }

    #[test]
    fn every_file_is_answered_once_and_in_order() {
        for count in [0, 1, 31, 64, 1000] {
            let files = names(count);
            let made = each(&files, |file| Ok::<_, io::Error>(file.to_path_buf())).unwrap();
            assert_eq!(made, files, "{count}");
        }
    }

    #[test]
    fn one_failed_file_fails_them_all() {
        for failed in ["0", "500", "999"] {
            let error = each(&names(1000), |file| match file == Path::new(failed) {
                true => Err(io::Error::other(failed)),
                false => Ok(()),
            })
            .unwrap_err();
            assert_eq!(error.to_string(), failed);
        }
    }

    #[test]
    fn the_threads_share_one_byte_limit() {
        let bytes = Bytes::new(100, 1000);
        let taken = each(&names(1000), |_| Ok::<_, io::Error>(bytes.take(9))).unwrap();
        assert_eq!(taken.into_iter().filter(|taken| *taken).count(), 100);
    }

    #[test]
    fn a_link_on_the_way_or_a_second_name_is_never_read() {
        let folder = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(folder.path().join("a/b")).unwrap();
        std::fs::write(folder.path().join("a/b/one.txt"), "one").unwrap();
        std::fs::write(outside.path().join("other.txt"), "other").unwrap();
        let link = folder.path().join("a").join("away");
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(outside.path())
            .output()
            .unwrap();
        assert!(made.status.success());
        let root = Directory::open(folder.path()).unwrap();
        let bytes = Bytes::new(0, 100);
        let read = |path: &str| digest(&root, Path::new(path), &bytes);
        assert_eq!(read("a/b/one.txt").unwrap().unwrap().0, 3);
        assert!(read("a/away/other.txt").is_err());
        assert!(root.listed(Path::new("a/away"), 10).is_err());
        for path in ["../one.txt", "a/../a/b/one.txt", ".", ""] {
            assert!(read(path).is_err(), "{path}");
        }
        std::fs::hard_link(
            folder.path().join("a/b/one.txt"),
            folder.path().join("two.txt"),
        )
        .unwrap();
        assert!(read("a/b/one.txt").is_err());
        assert_eq!(root.listed(Path::new("a"), 10).unwrap().len(), 2);
        assert!(root.listed(Path::new("a"), 1).is_err());
    }
}
