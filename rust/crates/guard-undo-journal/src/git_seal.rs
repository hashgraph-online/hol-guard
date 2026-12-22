//! Git entries a sealed snapshot leaves out.
//!
//! A repository's object store is most of its entries: tens of thousands of
//! loose objects and packs that can hold gigabytes. Git never rewrites an
//! object in place; it only adds new ones and, when collecting garbage,
//! removes old ones. The contained run's sandbox seals the existing ones: it
//! denies removing, rewriting or changing the mode of a loose object or a
//! pack file, and removing or renaming the directories that hold them, while
//! still letting Git add new objects. A run therefore cannot lose an object
//! the snapshot would have kept, so a sealed snapshot does not keep them.
//!
//! The seal covers the objects, not the directories around them. A loose
//! object directory keeps its mode, and any entry in it that is not a
//! regular file named for a hex object id is kept, because a run can still
//! change those. Only the sealed object files themselves are left out.
//!
//! Remote-tracking refs and their reflogs are left out as well. A fetch
//! rebuilds the current remote-tracking refs from the remote, but not the
//! reflog history that sat behind them: undo does not bring those entries
//! back, so a run that deletes them loses that history. A repository that
//! has followed many remote branches can hold tens of thousands of them.
//!
//! Only the repository directory a snapshot names is sealed: `.git` at the
//! root of a workspace, or the root itself for a linked worktree's shared
//! directory. A repository nested deeper is kept whole.

use crate::at::Kind;

/// Where the sealed repository directory sits under a snapshot's root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GitSeal {
    /// Nothing is sealed.
    Off,
    /// `.git` directly under the root: a workspace's own repository.
    Checkout,
    /// The root itself: a linked worktree's shared `.git`.
    Shared,
}

/// Pack files the sandbox seals. A `.keep` file is not one: a fetch adds
/// one while it takes in a pack and removes it after.
const SEALED_PACK_EXTENSIONS: &[&[u8]] = &[b"pack", b"idx", b"rev", b"bitmap"];

impl GitSeal {
    /// Whether the walk leaves out `path`, relative to the root, of `kind`.
    pub(crate) fn left_out(self, path: &[u8], kind: Kind) -> bool {
        let rest = match self {
            GitSeal::Off => return false,
            GitSeal::Checkout => match path.strip_prefix(b".git/".as_slice()) {
                Some(rest) => rest,
                None => return false,
            },
            GitSeal::Shared => path,
        };
        match kind {
            Kind::Dir => rest == b"refs/remotes" || rest == b"logs/refs/remotes",
            Kind::File => sealed_pack(rest) || loose_object(rest),
            Kind::Link | Kind::Other => false,
        }
    }

    /// Whether `path` is a loose object directory, relative to the root.
    /// One the run created holds only objects the run added, which a
    /// restore must not remove, so a walk after the run leaves it out. One
    /// that existed is kept, with its mode.
    pub(crate) fn is_loose_directory(self, path: &[u8], kind: Kind) -> bool {
        let rest = match self {
            GitSeal::Off => return false,
            GitSeal::Checkout => match path.strip_prefix(b".git/".as_slice()) {
                Some(rest) => rest,
                None => return false,
            },
            GitSeal::Shared => path,
        };
        kind == Kind::Dir && loose_directory(rest)
    }
}

fn hex(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.iter().all(u8::is_ascii_hexdigit)
}

/// `objects/<two hex digits>`, a directory of loose objects.
fn loose_directory(path: &[u8]) -> bool {
    path.strip_prefix(b"objects/".as_slice())
        .is_some_and(|name| name.len() == 2 && hex(name))
}

/// `objects/<two hex digits>/<hex digits>`, a loose object file. The
/// sandbox's rule matches this shape for any file type, and the walk calls
/// this only for a regular file.
fn loose_object(path: &[u8]) -> bool {
    let Some(rest) = path.strip_prefix(b"objects/".as_slice()) else {
        return false;
    };
    let mut parts = rest.split(|byte| *byte == b'/');
    matches!(
        (parts.next(), parts.next(), parts.next()),
        (Some(dir), Some(name), None) if dir.len() == 2 && hex(dir) && hex(name)
    )
}

/// `objects/pack/pack-<hex>.<sealed extension>`.
fn sealed_pack(path: &[u8]) -> bool {
    let Some(name) = path.strip_prefix(b"objects/pack/pack-".as_slice()) else {
        return false;
    };
    let Some(dot) = name.iter().position(|byte| *byte == b'.') else {
        return false;
    };
    let (digest, extension) = (&name[..dot], &name[dot + 1..]);
    hex(digest) && SEALED_PACK_EXTENSIONS.contains(&extension)
}

#[cfg(test)]
#[path = "git_seal_tests.rs"]
mod tests;
