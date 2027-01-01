//! Digests of the admitted files, read side by side.
//!
//! A sandboxed interpreter maps a few hundred files. Reading them one after another was the
//! longest step of a warm start. Each digest is bound to the identity the inspection saw: the
//! file is opened again without following a link, and must be that same file before and after
//! the read.
use super::mapping::{check, identity, Result};
use serde_json::Value;
use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::OnceLock;
use std::time::Instant;

/// How many threads read at most.
const READERS: usize = 8;
const CHUNK: usize = 256 * 1024;
const CHANGED: &str = "Executable mapping changed during inspection.";

/// The digest of each of `files`, in order. One file that changed refuses them all.
pub(super) fn digests(files: &[(&Path, &Value)], deadline: Instant) -> Result<Vec<String>> {
    let done: Vec<OnceLock<Result<String>>> = files.iter().map(|_| OnceLock::new()).collect();
    let next = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    let work = || {
        let mut buffer = vec![0u8; CHUNK];
        while !failed.load(Ordering::Relaxed) {
            let index = next.fetch_add(1, Ordering::Relaxed);
            let Some((path, seen)) = files.get(index) else {
                return;
            };
            let digest = digest(path, seen, &mut buffer, deadline);
            failed.fetch_or(digest.is_err(), Ordering::Relaxed);
            let _ = done[index].set(digest);
        }
    };
    let readers = std::thread::available_parallelism()
        .map_or(1, usize::from)
        .min(READERS)
        .min(files.len());
    std::thread::scope(|scope| {
        for _ in 1..readers {
            // Without a further thread the files are still all read, by the ones there are.
            if std::thread::Builder::new()
                .spawn_scoped(scope, work)
                .is_err()
            {
                break;
            }
        }
        work();
    });
    let mut digests = Vec::with_capacity(files.len());
    let mut skipped = false;
    for slot in done {
        match slot.into_inner() {
            Some(digest) => digests.push(digest?),
            None => skipped = true,
        }
    }
    if skipped {
        return Err(CHANGED);
    }
    Ok(digests)
}

fn digest(path: &Path, seen: &Value, buffer: &mut [u8], deadline: Instant) -> Result<String> {
    check(deadline)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| CHANGED)?;
    let before = file.metadata().map_err(|_| CHANGED)?;
    if identity(&before) != *seen {
        return Err(CHANGED);
    }
    let mut hasher = ring::digest::Context::new(&ring::digest::SHA256);
    let mut count = 0u64;
    loop {
        check(deadline)?;
        let size = file.read(buffer).map_err(|_| CHANGED)?;
        if size == 0 {
            break;
        }
        count += size as u64;
        if count > before.len() {
            return Err(CHANGED);
        }
        hasher.update(&buffer[..size]);
    }
    if count != before.len() || identity(&file.metadata().map_err(|_| CHANGED)?) != *seen {
        return Err(CHANGED);
    }
    Ok(hex::encode(hasher.finish()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(60)
    }

    #[test]
    fn every_file_gets_its_own_digest_in_order() {
        let root = tempfile::tempdir().unwrap();
        let files: Vec<_> = (0..40)
            .map(|index| {
                let path = root.path().join(format!("{index}.so"));
                std::fs::write(&path, format!("{index}").repeat(index * 9_000 + 1)).unwrap();
                let seen = identity(&std::fs::metadata(&path).unwrap());
                (path, seen)
            })
            .collect();
        let borrowed: Vec<_> = files.iter().map(|(p, seen)| (p.as_path(), seen)).collect();
        let expected: Vec<_> = files
            .iter()
            .map(|(path, _)| {
                let bytes = std::fs::read(path).unwrap();
                hex::encode(ring::digest::digest(&ring::digest::SHA256, &bytes))
            })
            .collect();
        assert_eq!(digests(&borrowed, soon()).unwrap(), expected);
        assert_eq!(digests(&[], soon()).unwrap(), Vec::<String>::new());
    }

    #[test]
    fn a_file_replaced_after_the_inspection_refuses_them_all() {
        let root = tempfile::tempdir().unwrap();
        let kept = root.path().join("kept.so");
        let other = root.path().join("other.so");
        std::fs::write(&kept, "kept").unwrap();
        std::fs::write(&other, "other").unwrap();
        let first = identity(&std::fs::metadata(&kept).unwrap());
        let second = identity(&std::fs::metadata(&other).unwrap());
        let files = [(kept.as_path(), &first), (other.as_path(), &second)];
        assert_eq!(digests(&files, soon()).unwrap().len(), 2);

        std::fs::write(root.path().join("new.so"), "other").unwrap();
        std::fs::rename(root.path().join("new.so"), &other).unwrap();
        assert_eq!(digests(&files, soon()), Err(CHANGED));

        std::fs::remove_file(&other).unwrap();
        std::os::unix::fs::symlink(&kept, &other).unwrap();
        let files = [(kept.as_path(), &first), (other.as_path(), &first)];
        assert_eq!(digests(&files, soon()), Err(CHANGED));
    }

    #[test]
    fn a_passed_deadline_gives_no_digest() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("a.so");
        std::fs::write(&path, "a").unwrap();
        let seen = identity(&std::fs::metadata(&path).unwrap());
        assert!(digests(&[(path.as_path(), &seen)], Instant::now()).is_err());
    }
}
