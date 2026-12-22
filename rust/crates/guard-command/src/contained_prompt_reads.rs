//! Session read grants from the user's own prompt.
//!
//! A path the user writes in a prompt, such as `/srv/data/report.csv` or
//! `~/datasets/run-1`, is something they asked the agent to look at. Once
//! that prompt is sent, a contained run of the same session may read it,
//! read-only, without a review. Nothing is granted to write.
//!
//! The grant never reaches the secret class or the places a workspace root
//! may not be: a path with a hidden component (`~/.config`, `.ssh`), the
//! Guard home, a credential-named file, the home folder itself, a filesystem
//! or temporary root, and anything inside or above the workspace (which the
//! run already reads, or which would expose its siblings) are dropped. The
//! sandbox backends check each path again when they compile a profile, and
//! their credential denials still apply inside a granted directory.
//!
//! The grants live in the Guard home, one small file per session:
//! `contained-prompt-reads-v1/<sha256 of harness and session>.json`. A file
//! that is missing, linked, shared, oversized, damaged or older than
//! `MAX_AGE` grants nothing.

use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// The grant directory inside the Guard home.
pub const GRANTS_DIR: &str = "contained-prompt-reads-v1";
/// The schema of one session's grant file.
pub const SCHEMA: &str = "guard.contained-prompt-reads.v1";
/// The most paths one session holds; the oldest go first.
pub const MAX_ROOTS: usize = 16;
/// How long a session's grants last after its latest prompt.
pub const MAX_AGE_SECONDS: u64 = 12 * 60 * 60;
const MAX_FILE_BYTES: u64 = 16 * 1024;
const MAX_PROMPT_BYTES: usize = 64 * 1024;
const MAX_SESSION_BYTES: usize = 256;
/// Stale grant files removed per record, so the directory stays small
/// without one prompt paying for a long sweep.
const PRUNE_LIMIT: usize = 64;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Grants {
    schema: String,
    recorded_unix: u64,
    roots: Vec<PathBuf>,
}

/// The paths `prompt` names that a contained run of the session may read:
/// absolute or `~/` paths that exist and pass [`admissible`], in order,
/// without repeats, at most [`MAX_ROOTS`].
pub fn roots_in(
    prompt: &str,
    workspace: &Path,
    home: Option<&Path>,
    guard_home: Option<&Path>,
) -> Vec<PathBuf> {
    let prompt = &prompt[..floor_char_boundary(prompt, MAX_PROMPT_BYTES)];
    let mut roots: Vec<PathBuf> = Vec::new();
    for word in prompt.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\'' | '`' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | ',' | ';' | '='
            )
    }) {
        let word = word.trim_end_matches(['.', ':', '!', '?']);
        if !(word.starts_with('/') || word.starts_with("~/")) {
            continue;
        }
        if let Some(root) = admissible(Path::new(word), workspace, home, guard_home) {
            if !roots.contains(&root) {
                roots.push(root);
            }
        }
        if roots.len() == MAX_ROOTS {
            break;
        }
    }
    roots
}

/// The canonical path a session may read for `path` as written, or `None`.
pub fn admissible(
    path: &Path,
    workspace: &Path,
    home: Option<&Path>,
    guard_home: Option<&Path>,
) -> Option<PathBuf> {
    let written = match path.strip_prefix("~") {
        Ok(rest) if path.to_str()?.starts_with("~/") => home?.join(rest),
        Ok(_) => return None,
        Err(_) => path.to_path_buf(),
    };
    if !written.is_absolute() || hidden_or_parent(&written) {
        return None;
    }
    let root = written.canonicalize().ok()?;
    let workspace = workspace.canonicalize().ok()?;
    let text = root.to_str()?;
    let in_guard_home = guard_home
        .and_then(|guard| guard.canonicalize().ok())
        .is_some_and(|guard| root.starts_with(&guard) || guard.starts_with(&root));
    (!hidden_or_parent(&root)
        && !in_guard_home
        && !root.starts_with(&workspace)
        && !workspace.starts_with(&root)
        && !crate::workspace_roots::workspace_is_broad_or_sensitive_for_home(&root, home)
        && !crate::secret_path_probe::is_request_secret_path(text, None, home)
        && !guard_secure_fs::credential_named_path(&root)
        && !secret_class(text))
    .then_some(root)
}

/// Whether the box's own secret class withholds `path`.
fn secret_class(path: &str) -> bool {
    static CLASS: std::sync::LazyLock<Option<regex::RegexSet>> = std::sync::LazyLock::new(|| {
        regex::RegexSet::new(crate::credential_patterns::patterns()).ok()
    });
    CLASS.as_ref().is_none_or(|class| class.is_match(path))
}

/// The recorded grants that still pass [`admissible`] when a backend
/// compiles a profile, by their canonical form. The rest are dropped, so the
/// run meets an ordinary error there instead of failing whole.
pub fn rechecked(
    granted: &[PathBuf],
    workspace: &Path,
    home: Option<&Path>,
    guard_home: Option<&Path>,
) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    for root in granted.iter().take(MAX_ROOTS) {
        if let Some(root) = admissible(root, workspace, home, guard_home) {
            if !roots.contains(&root) {
                roots.push(root);
            }
        }
    }
    roots
}

/// Whether any component of `path` is hidden or climbs to a parent.
fn hidden_or_parent(path: &Path) -> bool {
    path.components().any(|part| match part {
        Component::Normal(name) => name.to_string_lossy().starts_with('.'),
        Component::ParentDir => true,
        _ => false,
    })
}

/// The grant file of `session` in `harness` under `guard_home`, or `None`
/// for an empty or oversized session id.
pub fn grant_path(guard_home: &Path, harness: &str, session: &str) -> Option<PathBuf> {
    if session.is_empty() || session.len() > MAX_SESSION_BYTES || harness.is_empty() {
        return None;
    }
    let mut digest = Sha256::new();
    digest.update(harness.as_bytes());
    digest.update([0]);
    digest.update(session.as_bytes());
    Some(
        guard_home
            .join(GRANTS_DIR)
            .join(format!("{}.json", hex::encode(digest.finalize()))),
    )
}

/// The paths granted to `session`, as recorded; the backends check each one
/// again before it reaches a profile.
pub fn granted(guard_home: &Path, harness: &str, session: &str) -> Vec<PathBuf> {
    grant_path(guard_home, harness, session)
        .and_then(|path| current(&path, now()))
        .map(|grants| grants.roots)
        .unwrap_or_default()
}

/// Add `roots` to the grants of `session`, keeping the newest
/// [`MAX_ROOTS`], and restart its age. Nothing is written for no roots.
pub fn record(
    guard_home: &Path,
    harness: &str,
    session: &str,
    roots: &[PathBuf],
) -> std::io::Result<()> {
    if roots.is_empty() {
        return Ok(());
    }
    let path = grant_path(guard_home, harness, session)
        .ok_or_else(|| std::io::Error::other("invalid session"))?;
    let directory = guard_home.join(GRANTS_DIR);
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&directory)?;
    let time = now();
    prune(&directory, time);
    let mut kept = current(&path, time)
        .map(|grants| grants.roots)
        .unwrap_or_default();
    kept.retain(|root| !roots.contains(root));
    kept.extend(roots.iter().cloned());
    let excess = kept.len().saturating_sub(MAX_ROOTS);
    kept.drain(..excess);
    let grants = Grants {
        schema: SCHEMA.to_owned(),
        recorded_unix: time,
        roots: kept,
    };
    let mut text = serde_json::to_vec(&grants).map_err(std::io::Error::other)?;
    text.push(b'\n');
    let staged = directory.join(format!(
        ".{}.{}",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("grant"),
        std::process::id()
    ));
    let _ = std::fs::remove_file(&staged);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let written = options.open(&staged).and_then(|mut file| {
        file.write_all(&text)?;
        file.sync_all()
    });
    match written.and_then(|()| std::fs::rename(&staged, &path)) {
        Ok(()) => Ok(()),
        Err(error) => {
            let _ = std::fs::remove_file(&staged);
            Err(error)
        }
    }
}

fn current(path: &Path, time: u64) -> Option<Grants> {
    let text = crate::contained_entry::read_private(path, MAX_FILE_BYTES)?;
    let grants: Grants = serde_json::from_str(&text).ok()?;
    (grants.schema == SCHEMA
        && grants.recorded_unix <= time
        && time - grants.recorded_unix <= MAX_AGE_SECONDS
        && grants.roots.len() <= MAX_ROOTS
        && grants.roots.iter().all(|root| root.is_absolute()))
    .then_some(grants)
}

fn prune(directory: &Path, time: u64) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten().take(PRUNE_LIMIT * 4) {
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        let old = metadata
            .modified()
            .ok()
            .and_then(|modified| modified.duration_since(UNIX_EPOCH).ok())
            .is_some_and(|modified| time.saturating_sub(modified.as_secs()) > MAX_AGE_SECONDS);
        if metadata.is_file() && old {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

fn floor_char_boundary(text: &str, index: usize) -> usize {
    if index >= text.len() {
        return text.len();
    }
    (0..=index)
        .rev()
        .find(|&at| text.is_char_boundary(at))
        .unwrap_or(0)
}

#[cfg(test)]
#[path = "contained_prompt_reads_tests.rs"]
mod tests;
