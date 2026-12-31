//! One private lock and durable append per bounded evidence batch.

use super::*;
use std::io::{Seek, SeekFrom};

// A crash can leave either file without its final newline. Preserve that
// line for validation, but never let it consume the next complete record.
fn append_lines(file: &mut File, original: u64, lines: &[u8]) -> io::Result<()> {
    if original != 0 {
        file.seek(SeekFrom::End(-1))?;
        let mut tail = [0];
        file.read_exact(&mut tail)?;
        if tail != [b'\n'] {
            file.write_all(b"\n")?;
        }
    }
    file.write_all(lines)
}

impl NativeEvidenceJournal {
    pub(super) fn try_admit(
        &self,
        path: &Path,
        record: &EvidenceRecord,
        max_bytes: usize,
    ) -> io::Result<()> {
        let _lock = JournalLock::try_acquire(path)?;
        self.append_locked(path, &[record], max_bytes, File::sync_all)
    }

    pub(super) fn append_records(
        &self,
        path: &Path,
        records: &[&EvidenceRecord],
    ) -> Result<(), io::Error> {
        self.append_records_then(path, records, |file| file.sync_all())
    }

    pub(super) fn append_records_then(
        &self,
        path: &Path,
        records: &[&EvidenceRecord],
        sync_journal: impl FnOnce(&File) -> Result<(), io::Error>,
    ) -> Result<(), io::Error> {
        if records.is_empty() {
            return Ok(());
        }
        let _lock = JournalLock::acquire(path)?;
        self.append_locked(path, records, self.max_bytes, sync_journal)
    }

    fn append_locked(
        &self,
        path: &Path,
        records: &[&EvidenceRecord],
        max_bytes: usize,
        sync_journal: impl FnOnce(&File) -> Result<(), io::Error>,
    ) -> Result<(), io::Error> {
        let mut body = Vec::new();
        let mut previews = Vec::new();
        for record in records {
            body.extend_from_slice(&record.serialized());
            if let EvidenceRecord::CommandActivity(activity) = record {
                if let Some(preview) =
                    validated_sidecar_preview(activity.invocation_preview.as_deref())
                {
                    previews.extend_from_slice(&sidecar_line(&activity.record_id, &preview));
                }
            }
        }
        let mut file = open_journal_append(path)?;
        let original_size = file.metadata()?.len();
        // Open and verify both destinations before changing either. The same
        // lock covers previews, rollback and the journal's final fsync.
        let mut sidecar = if previews.is_empty() {
            None
        } else {
            let file = open_journal_append(&preview_sidecar_path(path))?;
            let original = file.metadata()?.len();
            Some((file, original))
        };
        // Leave space for the separator needed after a torn final line.
        let fits = |size: u64, len: usize| {
            size.saturating_add(len as u64)
                .saturating_add(u64::from(size != 0))
                <= max_bytes as u64
        };
        if !fits(original_size, body.len())
            || sidecar
                .as_ref()
                .is_some_and(|(_, size)| !fits(*size, previews.len()))
        {
            return Err(io::Error::other(
                "evidence admission exceeds recovery bound",
            ));
        }
        let appended = (|| {
            append_lines(&mut file, original_size, &body)?;
            if let Some((preview_file, original)) = sidecar.as_mut() {
                append_lines(preview_file, *original, &previews)?;
                preview_file.sync_all()?;
            }
            sync_journal(&file)
        })();
        if let Err(error) = appended {
            // A failed append has the same fate for every record. Preserve
            // any earlier journal/preview prefix and make rollback durable.
            let preview_rollback = sidecar
                .as_mut()
                .map(|(file, original)| file.set_len(*original).and_then(|()| file.sync_all()));
            let journal_rollback = file.set_len(original_size).and_then(|()| file.sync_all());
            journal_rollback?;
            if let Some(result) = preview_rollback {
                result?;
            }
            return Err(error);
        }
        Ok(())
    }
}
