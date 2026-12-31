//! Stable no-follow copies with exact original identity and content digest.
use super::mapping_records::Record;
use super::plan::Result;
use std::fs::{File, Metadata, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::OnceLock;

/// How many threads copy at most.
const COPIERS: usize = 8;

pub(super) fn identity(metadata: &std::fs::Metadata) -> Result<[u64; 5]> {
    let nanos = metadata.mtime() as i128 * 1_000_000_000 + metadata.mtime_nsec() as i128;
    Ok([
        metadata.dev(),
        metadata.ino(),
        metadata.len(),
        u64::try_from(nanos).map_err(|_| "Invalid executable mapping identity.")?,
        metadata.mode() as u64,
    ])
}

/// Copies every record into `store` under its number, side by side, and returns what each copy
/// is. One refused record refuses them all. Every thread has ended when this returns, so what
/// the caller gives up afterwards no thread keeps.
pub(super) fn seal_all(records: &[Record], store: &Path) -> Result<Vec<Metadata>> {
    let done: Vec<OnceLock<Result<Metadata>>> = records.iter().map(|_| OnceLock::new()).collect();
    let next = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    let work = || {
        while !failed.load(Ordering::Relaxed) {
            let index = next.fetch_add(1, Ordering::Relaxed);
            let Some(record) = records.get(index) else {
                return;
            };
            let sealed = seal(record, &store.join(index.to_string())).and_then(|copy| {
                copy.metadata()
                    .map_err(|_| "Linux sealed mapping could not be verified.")
            });
            failed.fetch_or(sealed.is_err(), Ordering::Relaxed);
            let _ = done[index].set(sealed);
        }
    };
    let copiers = std::thread::available_parallelism()
        .map_or(1, usize::from)
        .min(COPIERS)
        .min(records.len());
    std::thread::scope(|scope| {
        for _ in 1..copiers {
            // Without a further thread the files are still all copied, by the ones there are.
            if std::thread::Builder::new()
                .spawn_scoped(scope, work)
                .is_err()
            {
                break;
            }
        }
        work();
    });
    let mut sealed = Vec::with_capacity(records.len());
    let mut skipped = false;
    for slot in done {
        match slot.into_inner() {
            Some(copy) => sealed.push(copy?),
            None => skipped = true,
        }
    }
    if skipped {
        return Err("Executable mapping copy failed.");
    }
    Ok(sealed)
}

pub(super) fn seal(record: &Record, destination: &Path) -> Result<File> {
    let mut source = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(&record.path)
        .map_err(|_| "Executable mapping changed before copying.")?;
    if identity(
        &source
            .metadata()
            .map_err(|_| "Executable mapping changed before copying.")?,
    )? != record.identity
    {
        return Err("Executable mapping changed before copying.");
    }
    let mut copy = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(destination)
        .map_err(|_| "Executable mapping copy could not be created.")?;
    let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
    let mut remaining = record.identity[2];
    let mut buffer = vec![0u8; 1024 * 1024];
    while remaining > 0 {
        let limit = remaining.min(buffer.len() as u64) as usize;
        let count = source
            .read(&mut buffer[..limit])
            .map_err(|_| "Executable mapping copy failed.")?;
        if count == 0 {
            return Err("Executable mapping was truncated.");
        }
        digest.update(&buffer[..count]);
        copy.write_all(&buffer[..count])
            .map_err(|_| "Executable mapping copy did not progress.")?;
        remaining -= count as u64;
    }
    let mut extra = [0u8; 1];
    if source
        .read(&mut extra)
        .map_err(|_| "Executable mapping content changed.")?
        != 0
        || identity(
            &source
                .metadata()
                .map_err(|_| "Executable mapping content changed.")?,
        )? != record.identity
        || hex::encode(digest.finish()) != record.digest
    {
        return Err("Executable mapping content changed.");
    }
    copy.set_permissions(std::fs::Permissions::from_mode(0o500))
        .map_err(|_| "Executable mapping could not be sealed.")?;
    Ok(copy)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(path: &Path, data: &[u8]) -> Record {
        std::fs::write(path, data).unwrap();
        Record {
            path: path.to_path_buf(),
            identity: identity(&std::fs::metadata(path).unwrap()).unwrap(),
            digest: hex::encode(ring::digest::digest(&ring::digest::SHA256, data)),
            aliases: vec![path.to_path_buf()],
        }
    }

    #[test]
    fn every_record_is_copied_under_its_own_number() {
        let root = tempfile::tempdir().unwrap();
        let store = root.path().join("store");
        std::fs::create_dir(&store).unwrap();
        let data: Vec<_> = (0..40usize)
            .map(|index| vec![index as u8; index * 9_000 + 1])
            .collect();
        let records: Vec<_> = data
            .iter()
            .enumerate()
            .map(|(index, data)| record(&root.path().join(format!("{index}.so")), data))
            .collect();
        let sealed = seal_all(&records, &store).unwrap();
        assert_eq!(sealed.len(), records.len());
        for (index, (copy, data)) in sealed.iter().zip(&data).enumerate() {
            let path = store.join(index.to_string());
            assert_eq!(&std::fs::read(&path).unwrap(), data);
            assert_eq!(copy.ino(), std::fs::metadata(&path).unwrap().ino());
            assert_eq!(copy.mode() & 0o7777, 0o500);
        }
    }

    #[test]
    fn one_changed_record_refuses_them_all() {
        let root = tempfile::tempdir().unwrap();
        let store = root.path().join("store");
        std::fs::create_dir(&store).unwrap();
        let mut records: Vec<_> = (0..12)
            .map(|index| record(&root.path().join(format!("{index}.so")), b"same bytes"))
            .collect();
        records[7].digest = "0".repeat(64);
        assert_eq!(
            seal_all(&records, &store).unwrap_err(),
            "Executable mapping content changed."
        );
    }
}
