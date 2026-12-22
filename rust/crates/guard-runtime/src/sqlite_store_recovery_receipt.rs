//! Share the last verified SQLite replacement with other Guard processes.

use std::io::{self, Read, Write};
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::evidence_recovery::RecoveredStore;
use super::quarantine::file_key;
use crate::hook_evidence_store_gate::open_storage_file;
use crate::store_quarantine_forensics::quarantine_id_is_valid;

const FILE_NAME: &str = "guard.db.recovery-receipt";
const MAX_BYTES: u64 = 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    quarantine_id: String,
    original: String,
    replacement: String,
}

/// Publish under the exclusive gate before removing the quarantine plan.
pub(super) fn publish(
    home: &Path,
    quarantine_id: &str,
    original: &str,
    replacement: &str,
) -> io::Result<()> {
    let receipt = Receipt {
        quarantine_id: quarantine_id.to_owned(),
        original: original.to_owned(),
        replacement: replacement.to_owned(),
    };
    let mut staged = tempfile::NamedTempFile::new_in(home)?;
    serde_json::to_writer(&mut staged, &receipt)?;
    staged.flush()?;
    staged.as_file().sync_all()?;
    staged.persist(home.join(FILE_NAME))?;
    Ok(())
}

/// Validate the identities under the storage gate. Health is checked separately.
pub(super) fn matches(path: &Path, original: &str) -> bool {
    let Some(home) = path.parent() else {
        return false;
    };
    let Ok(file) = open_storage_file(&home.join(FILE_NAME), false) else {
        return false;
    };
    if !file.metadata().is_ok_and(|metadata| metadata.is_file()) {
        return false;
    }
    let mut bytes = Vec::new();
    if file.take(MAX_BYTES + 1).read_to_end(&mut bytes).is_err() || bytes.len() as u64 > MAX_BYTES {
        return false;
    }
    serde_json::from_slice::<Receipt>(&bytes).is_ok_and(|receipt| {
        if !quarantine_id_is_valid(&receipt.quarantine_id) {
            return false;
        }
        let archived = home.join(format!("guard.db.corrupt-{}", receipt.quarantine_id));
        (receipt.original == original
            || RecoveredStore::from_key(original).is_some_and(|notice| notice.matches(&archived)))
            && RecoveredStore::from_key(&receipt.replacement)
                .is_some_and(|replacement| replacement.matches(path))
            && file_key(&archived).ok().flatten().as_deref() == Some(receipt.original.as_str())
    })
}
