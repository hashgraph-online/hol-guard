//! The git outbox of an egress session (GSB-T090, T095, T097).
//!
//! Every push a box makes goes through the broker's outbox. A push to a
//! code-host remote arrives on the credential route the remote's host is
//! pinned for. A push to a repository on this machine, outside the
//! workspace, arrives under the outbox's own name: the box's Git
//! configuration puts `https://outbox.hol-guard.invalid/<id>.git` in place
//! of the remote as the workspace names it, and the box itself cannot write
//! there.
//!
//! The pinned remotes are the workspace's own, read on the host when the
//! session opens. The outbox needs a git binary the person's account cannot
//! have planted; without one the session has no outbox, and a push is
//! refused the way it was before the broker had one.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use guard_egress_broker::{Outbox, OutboxConfig, PinnedRemote, Remote};

/// Where the staging repositories live, under the Guard home.
const OUTBOX_DIR: &str = "egress-outbox";
/// The most remotes one session pins in its outbox.
const MAX_REMOTES: usize = 32;
/// Numbers each outbox this resident builds, so a session's replacement
/// never shares a staging directory with the outbox it replaces.
static GENERATION: AtomicU64 = AtomicU64::new(0);
/// The longest remote the box's Git configuration rewrites.
pub(crate) const MAX_LOCAL_REMOTE_BYTES: usize = 1024;

/// An outbox for one session.
pub(crate) struct Built {
    pub outbox: Arc<Outbox>,
    /// Each local remote's outbox id and the text the workspace names it
    /// by, for the box's `insteadOf` lines.
    pub local: Vec<(String, String)>,
}

/// The directory every session's staging repositories live under.
pub(crate) fn root(guard_home: &Path) -> PathBuf {
    guard_home.join(OUTBOX_DIR)
}

/// Remove what an earlier resident left under [`root`]. Its held pushes
/// were in memory and are gone with it, so its staged objects serve no one.
pub(crate) fn clear(guard_home: &Path) {
    let _ = std::fs::remove_dir_all(root(guard_home));
}

/// The outbox for a session keyed `key` over `remotes`, the workspace's
/// remote URLs. `ssh_hosts` are the code hosts whose SSH remotes the box
/// reaches over HTTPS.
pub(crate) fn build(
    guard_home: &Path,
    key: &[u8; 32],
    workspace: &Path,
    remotes: &[String],
    ssh_hosts: &[String],
    protected: Vec<String>,
) -> Option<Built> {
    let git = crate::guard_store_egress_credentials::system_git()?;
    let mut pinned: Vec<PinnedRemote> = Vec::new();
    let mut local = Vec::new();
    for remote in remotes {
        let Some(pin) = pin(remote, workspace, ssh_hosts) else {
            continue;
        };
        if matches!(pin.remote, Remote::Local { .. }) && local_text(remote) {
            local.push((pin.id.clone(), remote.clone()));
        }
        if !pinned.contains(&pin) && pinned.len() < MAX_REMOTES {
            pinned.push(pin);
        }
    }
    local.retain(|(id, _)| pinned.iter().any(|pin| &pin.id == id));
    let generation = GENERATION.fetch_add(1, Ordering::Relaxed);
    let key: String = key.iter().map(|b| format!("{b:02x}")).collect();
    let staging = root(guard_home).join(format!("{key}-{generation}"));
    let outbox = Outbox::new(
        OutboxConfig {
            staging,
            git,
            remotes: pinned,
            protected,
        },
        Some(Arc::new(
            guard_command::pretool::document_holds_literal_secret,
        )),
    );
    Some(Built {
        outbox: Arc::new(outbox),
        local,
    })
}

/// The pinned remote a workspace remote names, if the outbox can carry it.
fn pin(remote: &str, workspace: &Path, ssh_hosts: &[String]) -> Option<PinnedRemote> {
    if remote.starts_with('/') {
        return local(Path::new(remote), workspace);
    }
    if let Some((user_host, path)) = remote.split_once(':') {
        // `git@host:owner/name`, the scp form, which is no URL.
        if let Some(host) = user_host.strip_prefix("git@") {
            if !path.starts_with('/') && !remote.contains("://") {
                return ssh_hosts
                    .iter()
                    .any(|h| h.eq_ignore_ascii_case(host))
                    .then(|| PinnedRemote::https(host, &format!("/{path}")))
                    .flatten();
            }
        }
    }
    let url = url::Url::parse(remote).ok()?;
    let host = url.host_str();
    match url.scheme() {
        "https" if url.port().is_none() => PinnedRemote::https(host?, url.path()),
        "ssh" | "git+ssh" | "ssh+git"
            if url.username() == "git" && matches!(url.port(), None | Some(22)) =>
        {
            let host = host?;
            ssh_hosts
                .iter()
                .any(|h| h.eq_ignore_ascii_case(host))
                .then(|| PinnedRemote::https(host, url.path()))
                .flatten()
        }
        "file" if host.is_none() || host == Some("") => local(&url.to_file_path().ok()?, workspace),
        _ => None,
    }
}

/// A bare or non-bare repository directory outside the workspace.
fn local(path: &Path, workspace: &Path) -> Option<PinnedRemote> {
    let resolved = std::fs::canonicalize(path).ok()?;
    let workspace = std::fs::canonicalize(workspace).unwrap_or_else(|_| workspace.to_owned());
    if !resolved.is_dir() || resolved.starts_with(&workspace) {
        return None;
    }
    let is_repository = resolved.join("HEAD").is_file() || resolved.join(".git").exists();
    is_repository
        .then(|| PinnedRemote::local(&resolved))
        .flatten()
}

/// A remote the box's Git configuration can name in a quoted value: short,
/// printable, and free of the characters a quoted value would escape.
pub(crate) fn local_text(remote: &str) -> bool {
    !remote.is_empty()
        && remote.len() <= MAX_LOCAL_REMOTE_BYTES
        && remote
            .chars()
            .all(|c| !c.is_control() && c != '"' && c != '\\')
}

#[cfg(test)]
#[path = "guard_store_egress_outbox_tests.rs"]
mod tests;
