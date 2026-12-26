//! Protected native document reads. These host-only values cannot be supplied
//! as JSON authority. A root still needs an explicit app/workspace grant.
use crate::{ContextDocument, RuntimeError};
use guard_secure_fs::{
    classify_project_document, contains_symlink_component, credential_directory_path,
    credential_named_path, read_bounded,
};
use sha2::{Digest, Sha256};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

/// A project's main module can pass 64 KiB; the file is still read whole,
/// scanned for secrets whole and split into small documents.
const MAX_FILE_BYTES: usize = 262_144;
const CHUNK_BYTES: usize = 4_096;

#[derive(Clone)]
pub struct SourceRoot {
    path: PathBuf,
    #[cfg(unix)]
    identity: (u64, u64),
    #[cfg(windows)]
    identity: guard_cigar_artifacts::host::FileId,
}

pub struct AdmittedFile {
    pub source_id: String,
    pub relative_path: String,
    pub sha256: String,
    pub documents: Vec<ContextDocument>,
}

impl SourceRoot {
    pub fn inspect(path: &Path) -> Result<Self, RuntimeError> {
        if !path.is_absolute()
            || path
                .components()
                .any(|part| matches!(part, Component::ParentDir))
            || credential_directory_path(path)
            || contains_symlink_component(path)
        {
            return Err(RuntimeError::ScopeDenied);
        }
        let canonical = guard_cigar_artifacts::host::is_canonical(path)
            .map_err(|_| RuntimeError::ScopeDenied)?;
        let metadata = std::fs::symlink_metadata(path).map_err(|_| RuntimeError::ScopeDenied)?;
        if !metadata.is_dir() || !canonical || contains_symlink_component(path) {
            return Err(RuntimeError::ScopeDenied);
        }
        #[cfg(unix)]
        let identity = {
            use std::os::unix::fs::MetadataExt;
            (metadata.dev(), metadata.ino())
        };
        #[cfg(windows)]
        let identity =
            guard_cigar_artifacts::host::node_id(path).map_err(|_| RuntimeError::ScopeDenied)?;
        Ok(Self {
            path: path.to_path_buf(),
            identity,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Compare a saved project with the same path after a restart.
    pub fn identity_digest(&self) -> String {
        format!("{:x}", Sha256::digest(format!("{:?}", self.identity)))
    }

    pub fn revalidate(&self) -> Result<(), RuntimeError> {
        let observed = Self::inspect(&self.path)?;
        if self.identity != observed.identity {
            return Err(RuntimeError::ContextStale);
        }
        Ok(())
    }

    /// No globbing, recursion, locator dereference, external path or symlink.
    /// Secret scans are native and failures never send partial text to the SDK.
    pub fn read(&self, relative: &str) -> Result<AdmittedFile, RuntimeError> {
        validate_relative(relative)?;
        self.revalidate()?;
        // The decision names the file by its canonical spelling, which on
        // Windows carries the `\\?\` prefix the stored root may leave off.
        let root = std::fs::canonicalize(&self.path).map_err(|_| RuntimeError::ScopeDenied)?;
        let decision = classify_project_document(relative, &self.path);
        let selected = decision
            .resolved_path
            .filter(|_| decision.allowed)
            .filter(|path| path.starts_with(&root))
            .ok_or(RuntimeError::ScopeDenied)?;
        let read = read_bounded(&selected, MAX_FILE_BYTES)
            .map_err(|_| RuntimeError::ArtifactUnreadable)?;
        self.revalidate()?;
        let text = String::from_utf8(read.bytes).map_err(|_| RuntimeError::RequestInvalid)?;
        if text.is_empty()
            || text
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        {
            return Err(RuntimeError::RequestInvalid);
        }
        let scan = guard_scanner::scan_text(
            &text,
            true,
            false,
            MAX_FILE_BYTES,
            Some(Instant::now() + Duration::from_millis(100)),
        );
        if scan.budget_exhausted || scan.bytes_scanned != text.len() || !scan.matches.is_empty() {
            return Err(RuntimeError::ScopeDenied);
        }
        let source_id = format!("source:{:x}", Sha256::digest(relative.as_bytes()));
        let documents = split(&source_id, relative, &text)?;
        Ok(AdmittedFile {
            source_id,
            relative_path: relative.into(),
            sha256: read.sha256,
            documents,
        })
    }
}

pub(super) fn validate_relative(relative: &str) -> Result<(), RuntimeError> {
    let path = Path::new(relative);
    if relative.is_empty()
        || relative.len() > 1024
        || path
            .components()
            .any(|part| !matches!(part, Component::Normal(_)))
        || relative.contains('\\')
        || relative.contains(':')
        || credential_named_path(path)
        || credential_directory_path(path)
    {
        return Err(RuntimeError::ScopeDenied);
    }
    Ok(())
}

/// Cuts a file into documents of at most `CHUNK_BYTES`. Cuts fall where a
/// section starts (a definition, heading, row, key or message), packing whole
/// sections together; a section too big for one document is cut at line ends.
fn split(
    source_id: &str,
    relative: &str,
    text: &str,
) -> Result<Vec<ContextDocument>, RuntimeError> {
    let starts: Vec<usize> = guard_cigar_native::sections(relative, text)
        .sections
        .iter()
        .map(|section| section.line)
        .collect();
    let mut documents = Vec::new();
    let (mut chunk, mut block) = (String::new(), String::new());
    let (mut chunk_start, mut block_start) = (1_u32, 1_u32);
    let mut next = starts.iter().peekable();
    let mut line = 1_u32;
    let mut flush_block =
        |block: &mut String, block_start: u32, documents: &mut Vec<ContextDocument>| {
            if !chunk.is_empty() && chunk.len() + block.len() > CHUNK_BYTES {
                documents.push(document(
                    source_id,
                    documents.len(),
                    std::mem::take(&mut chunk),
                    chunk_start,
                ));
            }
            if chunk.is_empty() {
                chunk_start = block_start;
            }
            chunk.push_str(block);
            block.clear();
        };
    for piece in text.split_inclusive('\n') {
        if piece.len() > CHUNK_BYTES {
            return Err(RuntimeError::ResourceLimit);
        }
        let mut cut = false;
        while next.peek().is_some_and(|start| **start <= line as usize) {
            cut |= next.next().is_some_and(|start| *start == line as usize);
        }
        if (cut && !block.is_empty()) || block.len() + piece.len() > CHUNK_BYTES {
            flush_block(&mut block, block_start, &mut documents);
            block_start = line;
        }
        block.push_str(piece);
        line = line.checked_add(1).ok_or(RuntimeError::ResourceLimit)?;
    }
    flush_block(&mut block, block_start, &mut documents);
    if !chunk.is_empty() {
        documents.push(document(source_id, documents.len(), chunk, chunk_start));
    }
    Ok(documents)
}

fn document(source: &str, index: usize, text: String, start_line: u32) -> ContextDocument {
    ContextDocument {
        id: format!("doc:{}:{index}", &source[7..]),
        text,
        start_line,
    }
}

#[cfg(test)]
#[path = "source_tests.rs"]
mod tests;
