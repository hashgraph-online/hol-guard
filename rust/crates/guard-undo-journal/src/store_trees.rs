//! Kept bytes that live in a cloned tree (see [`crate::trees`]), and
//! removing a call's directories without waiting on every unlink.

use std::collections::HashMap;
use std::fs::File;
use std::path::{Path, PathBuf};

use super::{CallWriter, Journal, BLOBS};
use crate::dropped;
use crate::record::{is_call_id, is_digest, Prior};
use crate::trees;

/// Where a kept regular file's bytes are.
#[derive(Clone, Debug)]
pub(crate) struct BlobRef {
    blobs: PathBuf,
    name: String,
}

impl BlobRef {
    /// Opens the bytes without following a link anywhere under the call's
    /// blob directory.
    pub(crate) fn open(&self) -> Option<File> {
        trees::open(&self.blobs, &self.name)
    }
}

impl Journal {
    /// Where a kept regular file's bytes are: a blob file, or a file in a
    /// kept tree. `None` for a name no capture writes.
    pub(crate) fn blob(&self, digest: &str, call: &str, blob: &str) -> Option<BlobRef> {
        let named = trees::parse(blob).is_some();
        (named && is_digest(digest) && is_call_id(call)).then(|| BlobRef {
            blobs: self.sessions.join(digest).join(call).join(BLOBS),
            name: blob.to_owned(),
        })
    }
}

impl CallWriter {
    /// The session directory this call is written in.
    pub(crate) fn session_dir(&self) -> PathBuf {
        self.done
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| self.done.clone())
    }

    /// Removes a directory of this call. A call that kept whole trees can
    /// hold many files, so it is moved aside and removed in the background
    /// (see [`crate::dropped`]).
    pub(crate) fn discard_dir(&self, dir: &Path) {
        dropped::set_aside(dir, &self.session_dir());
    }

    /// Points every kept file named in `moved` at its new blob name.
    pub(crate) fn rename_blobs(&mut self, moved: &HashMap<String, String>) {
        for kept in &mut self.record.entries {
            if let Prior::File { blob, .. } = &mut kept.prior {
                if let Some(name) = moved.get(blob) {
                    blob.clone_from(name);
                }
            }
        }
    }

    /// A fresh tree blob name and the path to clone it to.
    pub(crate) fn new_tree(&mut self) -> (String, PathBuf) {
        let name = trees::tree_name(self.next_blob);
        self.next_blob += 1;
        self.holds_tree = true;
        let path = self.blobs.join(&name);
        (name, path)
    }
}
